#!/usr/bin/env python3
"""
ZeroTrust E2EE Blind Storage Relay Server (Hardened v4)
零知识端到端加密盲存储中继服务端（Python 3.10+ 纯标准库，零第三方依赖）。

核心安全与架构特性 (v4)：
1. 读 Body 前置鉴权护栏 (Pre-Auth Guard)：
   - 在调用 rfile.read() 之前完成路由、Content-Length 边界、可选准入密钥 (X-ZT-Relay-Key)、
     Vault-Id / Auth-Token 正则与已有令牌比对、以及双键限流检查，彻底阻断未认证大包内存消耗。
2. 反向代理真实源 IP 提取 + 双键限流 (real_ip, vault_id)：
   - 仅当连接对端位于 ZT_TRUSTED_PROXIES（默认 127.0.0.1,::1）时解析 X-Real-IP / X-Forwarded-For
     （自右向左跳过受信任代理），并将暴力枚举限流严格隔离至 (real_ip, vault_id) 维度。
3. 有界并发与固定分片锁池：
   - 使用固定 64 槽 RLock 分片池替代无界字典，使用有界 ThreadPoolExecutor 替代无界线程派生。
4. 存储配额、最小文件权限与 O(1) 版本索引：
   - 强制 0700 目录 / 0600 文件原子落盘（紧凑 JSON），执行 ZT_MAX_VAULTS 与 ZT_MAX_VAULT_BYTES 配额；
   - 维护 {vault_dir}/index.json 实现 O(1) 版本列举，并自动对存量 v3 金库目录惰性重建索引；
   - 兼容 V3 (ZT_ENVELOPE_V3)、Auth V1/V2 与 Notes V1 全部加密信封格式，且 500 错误绝不泄露内部堆栈。
"""

import concurrent.futures
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
import re
import socket
import sys
import tempfile
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from typing import Any, Dict, List, Optional, Set, Tuple

BIND_HOST = os.environ.get("ZT_BIND_HOST", "127.0.0.1")
PORT = int(os.environ.get("ZT_PORT", "8088"))
STORAGE_DIR = os.environ.get("ZT_STORAGE_DIR", "/opt/zerotrust_relay/storage")
ALLOW_LEGACY_UNSCOPED = os.environ.get("ZT_ALLOW_LEGACY_UNSCOPED", "0") == "1"
MAX_BODY_BYTES = int(os.environ.get("ZT_MAX_BODY_BYTES", str(16 * 1024 * 1024)))
MAX_SNAPSHOTS = int(os.environ.get("ZT_MAX_SNAPSHOTS", "3"))
MAX_VERSIONS = int(os.environ.get("ZT_MAX_VERSIONS", "300"))
SOCKET_TIMEOUT_SEC = int(os.environ.get("ZT_SOCKET_TIMEOUT_SEC", "30"))
AUTH_FAILURE_LIMIT = int(os.environ.get("ZT_AUTH_FAILURE_LIMIT", "10"))
AUTH_FAILURE_WINDOW_SEC = int(os.environ.get("ZT_AUTH_FAILURE_WINDOW_SEC", "60"))
AUTH_BLOCK_SEC = int(os.environ.get("ZT_AUTH_BLOCK_SEC", "300"))
RELAY_ADMISSION_KEY = os.environ.get("ZT_RELAY_ADMISSION_KEY", "").strip()
TRUSTED_PROXIES: Set[str] = {
    ip.strip().lower()
    for ip in os.environ.get("ZT_TRUSTED_PROXIES", "127.0.0.1,::1").split(",")
    if ip.strip()
}
TRUST_X_REAL_IP = os.environ.get("ZT_TRUST_X_REAL_IP", "0") == "1"
MAX_WORKERS = max(1, int(os.environ.get("ZT_MAX_WORKERS", "32")))
MAX_VAULTS = int(os.environ.get("ZT_MAX_VAULTS", "200"))
MAX_VAULT_BYTES = int(os.environ.get("ZT_MAX_VAULT_BYTES", str(134217728)))  # 128 MiB

MAX_RATE_TRACKER_ENTRIES = 4096
LOCK_STRIPE_COUNT = 64
GLOBAL_IP_FAILURE_MULTIPLIER = 5

HEX_TOKEN_RE = re.compile(r"\A[0-9a-f]{32,64}\Z")
VERSION_ID_RE = re.compile(r"\Av_[0-9]{8}_[0-9]{6}_[0-9]{3}(?:_[0-9]+)?\Z")
SCOPED_VAULT_NAME_RE = re.compile(r"\A(auth|notes)_([0-9a-f]{32,64})(?:\.(?:json|token))?\Z")
CONTENT_LENGTH_RE = re.compile(r"\A[0-9]+\Z")

_LOCK_STRIPES: List[threading.RLock] = [threading.RLock() for _ in range(LOCK_STRIPE_COUNT)]
_QUOTA_LOCK = threading.Lock()
_LAST_VID_LOCK = threading.Lock()
_LAST_VID_SEQ: Dict[str, Tuple[str, int]] = {}

AUTH_RATE_LOCK = threading.Lock()
_AUTH_FAILURES: Dict[Tuple[str, str], List[float]] = {}
_AUTH_BLOCKED_UNTIL: Dict[Tuple[str, str], float] = {}

TIMEZONE_BEIJING = timezone(timedelta(hours=8))

LEGACY_AUTH_VAULT_FILE = os.path.join(STORAGE_DIR, "latest_vault_packet.json")
LEGACY_NOTES_VAULT_FILE = os.path.join(STORAGE_DIR, "latest_notes_packet.json")


def _ensure_dir_0700(path: str) -> None:
    os.makedirs(path, mode=0o700, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def prepare_storage() -> None:
    """Check the configured service volume before announcing a healthy listener."""
    if os.environ.get("ZT_REQUIRE_ADMISSION_KEY") == "1" and not RELAY_ADMISSION_KEY:
        raise ValueError("ZT_RELAY_ADMISSION_KEY is required by this deployment")
    _ensure_dir_0700(STORAGE_DIR)
    if os.name == "posix" and os.stat(STORAGE_DIR).st_mode & 0o777 != 0o700:
        raise PermissionError("Storage directory must have mode 0700")
    with tempfile.TemporaryFile(dir=STORAGE_DIR):
        pass


def _get_vault_lock(vault_key: str) -> threading.RLock:
    digest = hashlib.sha256(vault_key.encode("utf-8")).digest()
    stripe_idx = int.from_bytes(digest[:4], "big") % LOCK_STRIPE_COUNT
    return _LOCK_STRIPES[stripe_idx]


def _legacy_vault_file(prefix: str) -> str:
    filename = "latest_notes_packet.json" if prefix == "notes" else "latest_vault_packet.json"
    return os.path.join(STORAGE_DIR, filename)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _atomic_write_text(path: str, text: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        _ensure_dir_0700(parent)
    tmp_path = f"{path}.{threading.get_ident()}.tmp"
    raw = text.encode("utf-8")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass
        raise


def _atomic_write_json(path: str, data: dict) -> None:
    compact = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    _atomic_write_text(path, compact)


def _atomic_copy_file_0600(src_path: str, dst_path: str) -> None:
    parent = os.path.dirname(os.path.abspath(dst_path))
    if parent:
        _ensure_dir_0700(parent)
    tmp_path = f"{dst_path}.{threading.get_ident()}.bak.tmp"
    try:
        os.remove(tmp_path)
    except OSError:
        pass
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with open(src_path, "rb") as src_f, os.fdopen(fd, "wb") as dst_f:
            while True:
                chunk = src_f.read(65536)
                if not chunk:
                    break
                dst_f.write(chunk)
            dst_f.flush()
            os.fsync(dst_f.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, dst_path)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass
        raise


def _rotate_and_atomic_write_json_unlocked(path: str, data: dict) -> None:
    if os.path.exists(path) and MAX_SNAPSHOTS > 0:
        for idx in range(MAX_SNAPSHOTS - 1, 0, -1):
            src = f"{path}.bak.{idx}"
            dst = f"{path}.bak.{idx + 1}"
            if os.path.exists(src):
                os.replace(src, dst)
        _atomic_copy_file_0600(path, f"{path}.bak.1")
    _atomic_write_json(path, data)


def rotate_and_atomic_write_json(path: str, data: dict, acquire_lock: bool = True) -> None:
    if acquire_lock:
        vault_lock = _get_vault_lock(os.path.abspath(path))
        with vault_lock:
            _rotate_and_atomic_write_json_unlocked(path, data)
    else:
        _rotate_and_atomic_write_json_unlocked(path, data)


def reset_rate_limiter() -> None:
    with AUTH_RATE_LOCK:
        _AUTH_FAILURES.clear()
        _AUTH_BLOCKED_UNTIL.clear()


def _prune_rate_tracker_locked(now: float, cutoff: float) -> None:
    if len(_AUTH_FAILURES) > MAX_RATE_TRACKER_ENTRIES:
        stale = [k for k, arr in _AUTH_FAILURES.items() if not arr or arr[-1] < cutoff]
        for k in stale:
            del _AUTH_FAILURES[k]
        while len(_AUTH_FAILURES) > MAX_RATE_TRACKER_ENTRIES:
            non_global = next((k for k in _AUTH_FAILURES if k[1] != "_ip_global_"), None)
            victim = non_global if non_global is not None else min(
                _AUTH_FAILURES,
                key=lambda k: _AUTH_FAILURES[k][-1] if _AUTH_FAILURES[k] else 0.0,
            )
            del _AUTH_FAILURES[victim]

    if len(_AUTH_BLOCKED_UNTIL) > MAX_RATE_TRACKER_ENTRIES:
        expired = [k for k, until in _AUTH_BLOCKED_UNTIL.items() if until <= now]
        for k in expired:
            del _AUTH_BLOCKED_UNTIL[k]
        while len(_AUTH_BLOCKED_UNTIL) > MAX_RATE_TRACKER_ENTRIES:
            non_global = next((k for k in _AUTH_BLOCKED_UNTIL if k[1] != "_ip_global_"), None)
            victim = non_global if non_global is not None else min(
                _AUTH_BLOCKED_UNTIL,
                key=lambda k: _AUTH_BLOCKED_UNTIL[k],
            )
            del _AUTH_BLOCKED_UNTIL[victim]


def _is_rate_limited(real_ip: str, vault_id: str, now: Optional[float] = None) -> int:
    if AUTH_FAILURE_LIMIT <= 0:
        return 0
    ts = time.monotonic() if now is None else now
    with AUTH_RATE_LOCK:
        max_retry = 0
        for check_key in ((real_ip, vault_id), (real_ip, "_ip_global_")):
            blocked_until = _AUTH_BLOCKED_UNTIL.get(check_key, 0.0)
            if blocked_until > ts:
                max_retry = max(max_retry, max(1, int(blocked_until - ts) + 1))
            elif check_key in _AUTH_BLOCKED_UNTIL:
                del _AUTH_BLOCKED_UNTIL[check_key]
        return max_retry


def _record_failure_bucket_locked(key: Tuple[str, str], limit: int, ts: float, cutoff: float) -> None:
    attempts = [t for t in _AUTH_FAILURES.get(key, []) if t >= cutoff]
    attempts.append(ts)
    _AUTH_FAILURES.pop(key, None)
    if len(attempts) >= limit:
        _AUTH_BLOCKED_UNTIL.pop(key, None)
        _AUTH_BLOCKED_UNTIL[key] = ts + AUTH_BLOCK_SEC
    else:
        _AUTH_FAILURES[key] = attempts


def _record_auth_failure(real_ip: str, vault_id: str, now: Optional[float] = None) -> None:
    if AUTH_FAILURE_LIMIT <= 0:
        return
    ts = time.monotonic() if now is None else now
    cutoff = ts - AUTH_FAILURE_WINDOW_SEC
    global_limit = max(AUTH_FAILURE_LIMIT * GLOBAL_IP_FAILURE_MULTIPLIER, AUTH_FAILURE_LIMIT)
    with AUTH_RATE_LOCK:
        _prune_rate_tracker_locked(ts, cutoff)
        _record_failure_bucket_locked((real_ip, vault_id), AUTH_FAILURE_LIMIT, ts, cutoff)
        _record_failure_bucket_locked((real_ip, "_ip_global_"), global_limit, ts, cutoff)


def _clear_auth_failures(real_ip: str, vault_id: str) -> None:
    key = (real_ip, vault_id)
    with AUTH_RATE_LOCK:
        _AUTH_FAILURES.pop(key, None)
        _AUTH_BLOCKED_UNTIL.pop(key, None)


def _normalize_valid_ip(candidate: str) -> Optional[str]:
    clean = (candidate or "").strip().lower()
    if clean.startswith("[") and clean.endswith("]") and len(clean) > 2:
        clean = clean[1:-1]
    if not clean or len(clean) > 64:
        return None
    try:
        return ipaddress.ip_address(clean).compressed
    except ValueError:
        return None


def _get_header_list(headers: Any, name: str) -> List[str]:
    get_all = getattr(headers, "get_all", None)
    if callable(get_all):
        vals = get_all(name) or []
        return [str(v) for v in vals if v is not None]
    val = headers.get(name) if headers is not None else None
    return [str(val)] if val else []


def extract_real_client_ip(remote_ip: str, headers: Any) -> str:
    peer = _normalize_valid_ip(remote_ip) or "unknown"
    if peer not in TRUSTED_PROXIES:
        return peer

    xff_headers = _get_header_list(headers, "X-Forwarded-For")
    if xff_headers:
        parts = [
            p.strip()
            for hdr in xff_headers
            for p in hdr.split(",")
            if p.strip()
        ]
        valid_ips = [ip for ip in (_normalize_valid_ip(p) for p in parts) if ip is not None]
        for ip in reversed(valid_ips):
            if ip not in TRUSTED_PROXIES:
                return ip
        if valid_ips:
            return valid_ips[0]

    if TRUST_X_REAL_IP:
        x_real_headers = _get_header_list(headers, "X-Real-IP")
        for raw_ip in reversed(x_real_headers):
            ip = _normalize_valid_ip(raw_ip)
            if ip is not None:
                return ip

    return peer


def _count_distinct_scoped_vaults() -> int:
    if not os.path.isdir(STORAGE_DIR):
        return 0
    seen: Set[str] = set()
    try:
        for entry in os.listdir(STORAGE_DIR):
            m = SCOPED_VAULT_NAME_RE.match(entry)
            if m:
                seen.add(f"{m.group(1)}_{m.group(2)}")
    except OSError:
        return 0
    return len(seen)


def _compute_dir_bytes(dir_path: str) -> int:
    if not os.path.isdir(dir_path):
        return 0
    total = 0
    try:
        for entry in os.scandir(dir_path):
            if entry.is_file(follow_symlinks=False):
                try:
                    total += entry.stat(follow_symlinks=False).st_size
                except OSError:
                    continue
    except OSError:
        return 0
    return total


def _compute_root_vault_bytes(vault_file: str) -> int:
    total = 0
    candidates = [vault_file] + [f"{vault_file}.bak.{i}" for i in range(1, max(0, MAX_SNAPSHOTS) + 1)]
    for path in candidates:
        try:
            total += os.lstat(path).st_size
        except OSError:
            continue
    return total


def _compute_vault_total_bytes(vault_dir: str, vault_file: str) -> int:
    return _compute_dir_bytes(vault_dir) + _compute_root_vault_bytes(vault_file)


def _parse_version_id_parts(version_id: str) -> Tuple[str, int]:
    parts = version_id.split("_")
    # v_YYYYMMDD_HHMMSS_mmm or v_YYYYMMDD_HHMMSS_mmm_NNNN
    if len(parts) >= 4:
        base = "_".join(parts[:4])
        if len(parts) >= 5 and parts[4].isdigit():
            return base, int(parts[4])
        return base, 0
    return version_id, 0


def _validate_packet_schema(packet: dict, allow_auth_v1_v2: bool, allow_notes_v1: bool) -> Tuple[bool, str]:
    for ts_key in ("timestamp", "clientTime"):
        if ts_key in packet and packet[ts_key] is not None:
            val = packet[ts_key]
            if not isinstance(val, int) or isinstance(val, bool) or val < 0:
                return False, f"Invalid {ts_key} field"
    magic = packet.get("magic")
    if magic == "ZT_ENVELOPE_V3":
        version = packet.get("version")
        ciphertext = packet.get("ciphertext")
        salt = packet.get("salt")
        kdf = packet.get("kdf")
        if (
            version == 3
            and isinstance(version, int)
            and not isinstance(version, bool)
            and isinstance(ciphertext, str)
            and bool(ciphertext.strip())
            and isinstance(salt, str)
            and bool(salt.strip())
            and isinstance(kdf, dict)
        ):
            return True, ""
        return False, "Malformed ZT_ENVELOPE_V3 payload (requires version=3, kdf object, salt, ciphertext)"

    is_auth_backup = (
        isinstance(packet.get("ciphertext"), str)
        and bool(packet["ciphertext"].strip())
        and isinstance(packet.get("salt"), str)
        and bool(packet["salt"].strip())
    )
    is_notes_sync = (
        isinstance(packet.get("payload"), str)
        and bool(packet["payload"].strip())
        and isinstance(packet.get("checksum"), str)
        and bool(packet["checksum"].strip())
    )

    if allow_auth_v1_v2 and is_auth_backup:
        return True, ""
    if allow_notes_v1 and is_notes_sync:
        return True, ""

    return False, "Invalid encrypted packet structure"


def _scan_versions_from_disk(vault_dir: str) -> List[Dict[str, Any]]:
    if not os.path.isdir(vault_dir):
        return []
    all_files = [
        f for f in os.listdir(vault_dir)
        if f.startswith("v_") and f.endswith(".json") and VERSION_ID_RE.match(f[:-5])
    ]
    all_files.sort(key=lambda name: _parse_version_id_parts(name[:-5]), reverse=True)
    versions_meta: List[Dict[str, Any]] = []
    for fname in all_files:
        fpath = os.path.join(vault_dir, fname)
        v_id = fname[:-5]
        try:
            size_bytes = os.path.getsize(fpath)
            with open(fpath, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not _valid_record(data, v_id):
                continue
            versions_meta.append({
                "versionId": v_id,
                "serverTime": data.get("serverTime", 0),
                "clientTime": data.get("clientTime", 0),
                "sizeBytes": size_bytes,
            })
        except Exception:
            continue
    return versions_meta


def _valid_record(data: Any, version_id: str) -> bool:
    if not isinstance(data, dict) or data.get("versionId", version_id) != version_id:
        return False
    packet = data.get("packet", data)
    return isinstance(packet, dict) and _validate_packet_schema(packet, True, True)[0]


def _index_stamp(vault_dir: str, versions: list, omitted: Optional[set] = None) -> str:
    """Check the index and file metadata without reading every encrypted version."""
    files = []
    with os.scandir(vault_dir) as entries:
        for entry in entries:
            if not entry.name.endswith(".json") or not VERSION_ID_RE.fullmatch(entry.name[:-5]):
                continue
            if omitted and entry.name[:-5] in omitted:
                continue
            info = entry.stat()
            files.append((entry.name, info.st_size, info.st_mtime_ns))
    return sha256_hex(json.dumps([sorted(files), versions], sort_keys=True, separators=(",", ":")))


def _load_or_rebuild_index(vault_dir: str) -> List[Dict[str, Any]]:
    """Caller holds the vault lock. Reconcile old, incomplete or out-of-date indexes lazily."""
    if not os.path.isdir(vault_dir):
        return []
    index_path = os.path.join(vault_dir, "index.json")
    try:
        with open(index_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        versions = raw.get("versions") if isinstance(raw, dict) else None
        if isinstance(versions, list) and all(
            isinstance(item, dict) and isinstance(item.get("versionId"), str)
            and VERSION_ID_RE.fullmatch(item["versionId"]) for item in versions
        ) and raw.get("stamp") == _index_stamp(vault_dir, versions):
            return versions
    except (OSError, ValueError, RecursionError):
        pass
    rebuilt = _scan_versions_from_disk(vault_dir)
    try:
        _save_index(vault_dir, rebuilt)
    except OSError:
        pass
    return rebuilt


def _save_index(vault_dir: str, versions: List[Dict[str, Any]], omitted: Optional[set] = None) -> None:
    index = {"version": 1, "versions": versions, "stamp": _index_stamp(vault_dir, versions, omitted)}
    _atomic_write_json(os.path.join(vault_dir, "index.json"), index)


class _AuthContext:
    __slots__ = (
        "prefix",
        "vault_id",
        "incoming_token_hash",
        "is_legacy_unscoped",
        "vault_exists",
        "vault_dir",
        "vault_file",
        "real_ip",
    )

    def __init__(
        self,
        prefix: str,
        vault_id: str,
        incoming_token_hash: str,
        is_legacy_unscoped: bool,
        vault_exists: bool,
        vault_dir: str,
        vault_file: str,
        real_ip: str,
    ) -> None:
        self.prefix = prefix
        self.vault_id = vault_id
        self.incoming_token_hash = incoming_token_hash
        self.is_legacy_unscoped = is_legacy_unscoped
        self.vault_exists = vault_exists
        self.vault_dir = vault_dir
        self.vault_file = vault_file
        self.real_ip = real_ip


class BlindRelayHandler(http.server.BaseHTTPRequestHandler):
    timeout = SOCKET_TIMEOUT_SEC
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        super().setup()
        self._headers_sent = False
        self._req_deadline = time.monotonic() + float(SOCKET_TIMEOUT_SEC)
        try:
            self.connection.settimeout(float(SOCKET_TIMEOUT_SEC))
        except OSError:
            pass

    def handle_one_request(self) -> None:
        # HTTP/1.1 Keep-Alive 复用连接会多次调用 handle_one_request()，必须逐请求重置响应状态与超时截止时间
        self._headers_sent = False
        self._req_deadline = time.monotonic() + float(SOCKET_TIMEOUT_SEC)
        try:
            self.connection.settimeout(float(SOCKET_TIMEOUT_SEC))
        except OSError:
            pass
        super().handle_one_request()

    def version_string(self) -> str:
        return "ZeroTrust-Relay"

    def _real_client_ip(self) -> str:
        raw_ip = str(self.client_address[0]) if self.client_address and len(self.client_address) >= 1 else "unknown"
        return extract_real_client_ip(raw_ip, self.headers)

    def log_message(self, fmt: str, *args) -> None:
        # 仅记录脱敏状态行，绝不输出敏感 Header
        super().log_message(fmt, *args)

    def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
        try:
            phrase = HTTPStatus(int(code)).phrase
        except Exception:
            phrase = "Request Error"
        self._send_response(int(code), {"error": phrase}, close_conn=True)

    def _send_response(
        self,
        status: int,
        payload: dict,
        extra_headers: Optional[Dict[str, str]] = None,
        close_conn: bool = False,
    ) -> None:
        if getattr(self, "_headers_sent", False):
            return
        if close_conn:
            self.close_connection = True
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        try:
            self._headers_sent = True
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            if close_conn:
                self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
            if close_conn:
                try:
                    self.connection.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                if getattr(self, "command", "") == "POST":
                    try:
                        self.connection.settimeout(0.05)
                        drained = 0
                        while drained < 65536:
                            chunk = self.connection.recv(4096)
                            if not chunk:
                                break
                            drained += len(chunk)
                    except (TimeoutError, BlockingIOError, OSError):
                        pass
        except (BrokenPipeError, ConnectionResetError, OSError):
            self.close_connection = True

    def _send_error_tuple(self, err: Tuple[Any, ...], close_conn: bool = False) -> None:
        status = int(err[0])
        msg = str(err[1])
        headers = err[2] if len(err) > 2 else None
        self._send_response(status, {"error": msg}, extra_headers=headers, close_conn=close_conn)

    def _check_admission_key(self) -> Optional[Tuple[Any, ...]]:
        if not RELAY_ADMISSION_KEY:
            return None
        real_ip = self._real_client_ip()
        retry_after = _is_rate_limited(real_ip, "_admission_")
        if retry_after > 0:
            return (429, "Too many authentication failures", {"Retry-After": str(retry_after)})

        provided = (self.headers.get("X-ZT-Relay-Key") or "").strip()
        if not provided:
            _record_auth_failure(real_ip, "_admission_")
            return (401, "Missing X-ZT-Relay-Key header")
        if not hmac.compare_digest(provided, RELAY_ADMISSION_KEY):
            _record_auth_failure(real_ip, "_admission_")
            return (403, "Invalid X-ZT-Relay-Key")
        _clear_auth_failures(real_ip, "_admission_")
        return None

    def _read_expected_token_hash(self, prefix: str, vault_id: str) -> Optional[str]:
        token_in_dir = os.path.join(STORAGE_DIR, f"{prefix}_{vault_id}", "vault.token")
        token_root = os.path.join(STORAGE_DIR, f"{prefix}_{vault_id}.token")
        for path in (token_in_dir, token_root):
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as tf:
                    return tf.read().strip()
        return None

    def _pre_authenticate(
        self,
        prefix: str,
        allow_unscoped: bool,
        allow_create: bool,
    ) -> Tuple[Optional[_AuthContext], Optional[Tuple[Any, ...]]]:
        """
        读 Body 前置鉴权检查：
        - 校验可选准入密钥 X-ZT-Relay-Key；
        - 校验 X-ZT-Vault-Id / X-ZT-Auth-Token 格式与双键 (real_ip, vault_id) 限流；
        - 若金库已存在，使用常量时间比对验证 Token；
        - 若金库尚不存在且允许创建，提前校验 ZT_MAX_VAULTS 配额（但暂不写盘，待 Body 合法后再落盘绑定）。
        """
        admission_err = self._check_admission_key()
        if admission_err is not None:
            return None, admission_err

        vault_id = (self.headers.get("X-ZT-Vault-Id") or "").strip().lower()
        auth_token = (self.headers.get("X-ZT-Auth-Token") or "").strip().lower()
        real_ip = self._real_client_ip()

        if not vault_id and not auth_token:
            if allow_unscoped and ALLOW_LEGACY_UNSCOPED:
                legacy_file = _legacy_vault_file(prefix)
                return (
                    _AuthContext(
                        prefix=prefix,
                        vault_id="",
                        incoming_token_hash="",
                        is_legacy_unscoped=True,
                        vault_exists=os.path.exists(legacy_file),
                        vault_dir="",
                        vault_file=legacy_file,
                        real_ip=real_ip,
                    ),
                    None,
                )
            return None, (401, "Missing X-ZT-Vault-Id and X-ZT-Auth-Token headers")

        if not vault_id or not auth_token:
            rate_vid = vault_id if HEX_TOKEN_RE.match(vault_id) else "_malformed_"
            retry_after = _is_rate_limited(real_ip, rate_vid)
            if retry_after > 0:
                return None, (429, "Too many authentication failures", {"Retry-After": str(retry_after)})
            _record_auth_failure(real_ip, rate_vid)
            return None, (401, "Missing X-ZT-Vault-Id or X-ZT-Auth-Token header")

        rate_vid = vault_id if HEX_TOKEN_RE.match(vault_id) else "_malformed_"
        retry_after = _is_rate_limited(real_ip, rate_vid)
        if retry_after > 0:
            return None, (429, "Too many authentication failures", {"Retry-After": str(retry_after)})

        if not HEX_TOKEN_RE.match(vault_id) or not HEX_TOKEN_RE.match(auth_token):
            _record_auth_failure(real_ip, rate_vid)
            return None, (400, "Malformed X-ZT-Vault-Id or X-ZT-Auth-Token format")

        vault_dir = os.path.join(STORAGE_DIR, f"{prefix}_{vault_id}")
        vault_file = os.path.join(STORAGE_DIR, f"{prefix}_{vault_id}.json")
        incoming_token_hash = sha256_hex(f"ZT_SERVER_TOKEN_HASH_V1:{auth_token}")
        vault_lock = _get_vault_lock(f"scoped:{prefix}_{vault_id}")

        with vault_lock:
            expected_hash = self._read_expected_token_hash(prefix, vault_id)
            if expected_hash is not None:
                if not hmac.compare_digest(expected_hash, incoming_token_hash):
                    _record_auth_failure(real_ip, vault_id)
                    return None, (403, "Vault authentication token mismatch")
                _clear_auth_failures(real_ip, vault_id)
                vault_exists = True
            elif allow_create:
                if MAX_VAULTS > 0 and _count_distinct_scoped_vaults() >= MAX_VAULTS:
                    return None, (507, "Relay vault count quota exceeded")
                vault_exists = False
            else:
                return None, (404, "Vault not initialized yet")

        return (
            _AuthContext(
                prefix=prefix,
                vault_id=vault_id,
                incoming_token_hash=incoming_token_hash,
                is_legacy_unscoped=False,
                vault_exists=vault_exists,
                vault_dir=vault_dir,
                vault_file=vault_file,
                real_ip=real_ip,
            ),
            None,
        )

    def _bind_vault_if_needed_locked(self, ctx: _AuthContext) -> Optional[Tuple[Any, ...]]:
        """
        在持有金库 stripe 锁的上下文中完成首次 Token 绑定与复核（防止并发竞态）。
        新金库仅写入 {vault_dir}/vault.token (0600)，不修改任何存量根目录 .token 文件。
        """
        if ctx.is_legacy_unscoped:
            return None

        expected_hash = self._read_expected_token_hash(ctx.prefix, ctx.vault_id)
        if expected_hash is not None:
            if not hmac.compare_digest(expected_hash, ctx.incoming_token_hash):
                _record_auth_failure(ctx.real_ip, ctx.vault_id)
                return (403, "Vault authentication token mismatch")
            _clear_auth_failures(ctx.real_ip, ctx.vault_id)
            return None

        with _QUOTA_LOCK:
            if MAX_VAULTS > 0 and _count_distinct_scoped_vaults() >= MAX_VAULTS:
                return (507, "Relay vault count quota exceeded")
            _ensure_dir_0700(STORAGE_DIR)
            _ensure_dir_0700(ctx.vault_dir)
            token_in_dir = os.path.join(ctx.vault_dir, "vault.token")
            _atomic_write_text(token_in_dir, ctx.incoming_token_hash)

        _clear_auth_failures(ctx.real_ip, ctx.vault_id)
        return None

    def _handle_pull(self, prefix: str, empty_msg: str) -> None:
        ctx, err = self._pre_authenticate(prefix=prefix, allow_unscoped=True, allow_create=False)
        if err is not None:
            if err[0] == 404:
                self._send_response(404, {"status": "empty", "message": empty_msg})
            else:
                self._send_error_tuple(err)
            return

        assert ctx is not None
        lock_key = os.path.abspath(ctx.vault_file) if ctx.is_legacy_unscoped else f"scoped:{ctx.prefix}_{ctx.vault_id}"
        vault_lock = _get_vault_lock(lock_key)
        with vault_lock:
            if not os.path.exists(ctx.vault_file):
                self._send_response(404, {"status": "empty", "message": empty_msg})
                return
            with open(ctx.vault_file, "r", encoding="utf-8") as f:
                data = json.load(f)
        self._send_response(200, {"status": "ok", "packet": data})

    def _handle_list_versions(self, query_str: str, prefix: str = "auth") -> None:
        ctx, err = self._pre_authenticate(prefix=prefix, allow_unscoped=False, allow_create=False)
        if err is not None:
            if err[0] == 404:
                self._send_response(
                    200,
                    {
                        "status": "ok",
                        "totalVersions": 0,
                        "maxVersions": MAX_VERSIONS,
                        "versions": [],
                    },
                )
                return
            self._send_error_tuple(err)
            return

        params = urllib.parse.parse_qs(query_str)
        limit = 10
        try:
            if "limit" in params and params["limit"]:
                limit = max(1, min(100, int(params["limit"][0])))
        except ValueError:
            limit = 10

        assert ctx is not None
        dir_lock = _get_vault_lock(f"scoped:{ctx.prefix}_{ctx.vault_id}")
        with dir_lock:
            versions_all = _load_or_rebuild_index(ctx.vault_dir)
            total_versions = len(versions_all)
            selected = versions_all[:limit]

        self._send_response(
            200,
            {
                "status": "ok",
                "totalVersions": total_versions,
                "maxVersions": MAX_VERSIONS,
                "versions": selected,
            },
        )

    def _handle_get_version(self, version_id: str, prefix: str = "auth") -> None:
        if not VERSION_ID_RE.match(version_id):
            self._send_response(400, {"error": "Invalid version ID format"})
            return

        ctx, err = self._pre_authenticate(prefix=prefix, allow_unscoped=False, allow_create=False)
        if err is not None:
            self._send_error_tuple(err)
            return

        assert ctx is not None
        target_file = os.path.join(ctx.vault_dir, f"{version_id}.json")
        if not os.path.exists(target_file):
            self._send_response(404, {"error": f"Version {version_id} not found"})
            return

        try:
            with open(target_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not _valid_record(data, version_id):
                raise ValueError("Invalid version record")
        except (FileNotFoundError, ValueError, RecursionError):
            self._send_response(404, {"error": "Version unavailable"})
            return

        self._send_response(
            200,
            {
                "status": "ok",
                "versionId": data.get("versionId", version_id),
                "serverTime": data.get("serverTime"),
                "clientTime": data.get("clientTime"),
                "packet": data.get("packet", data),
            },
        )

    def _handle_push_version(self, ctx: _AuthContext, packet: dict) -> None:
        packet_bytes_len = len(json.dumps(packet, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        dir_lock = _get_vault_lock(f"scoped:{ctx.prefix}_{ctx.vault_id}")
        with dir_lock:
            now_dt = datetime.now(TIMEZONE_BEIJING)
            now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
            raw_ts = packet.get("timestamp") if packet.get("timestamp") is not None else packet.get("clientTime")
            client_time = (
                raw_ts
                if isinstance(raw_ts, int) and not isinstance(raw_ts, bool) and raw_ts >= 0
                else now_ms
            )
            raw_base = f"v_{now_dt.strftime('%Y%m%d_%H%M%S')}_{now_dt.microsecond // 1000:03d}"

            # 预先校验单条体积与未初始化金库字节配额（未超限前不提前创建目录/vault.token）
            preliminary_overhead = 128 + len(f"{raw_base}_9999")
            if MAX_VAULT_BYTES > 0 and packet_bytes_len + preliminary_overhead > MAX_VAULT_BYTES:
                self._send_response(507, {"error": "Vault storage byte quota exceeded"})
                return
            if MAX_VAULT_BYTES > 0 and not os.path.isdir(ctx.vault_dir):
                projected_base = _compute_vault_total_bytes(ctx.vault_dir, ctx.vault_file)
                # 预留 vault.token + index.json + 单份 latest json 开销
                if projected_base + (packet_bytes_len * 2) + preliminary_overhead + 256 > MAX_VAULT_BYTES:
                    self._send_response(507, {"error": "Vault storage byte quota exceeded"})
                    return

            bind_err = self._bind_vault_if_needed_locked(ctx)
            if bind_err is not None:
                self._send_error_tuple(bind_err)
                return

            _ensure_dir_0700(ctx.vault_dir)

            # 加载或惰性重建索引（确保兼容存量无 index.json 目录）
            index_entries = _load_or_rebuild_index(ctx.vault_dir)

            # 严格单调 versionId 分配（在持锁状态下计算时间 + 冷启动从 index_entries 恢复高水位）
            vid_key = os.path.abspath(ctx.vault_dir)
            with _LAST_VID_LOCK:
                if vid_key not in _LAST_VID_SEQ and index_entries:
                    _LAST_VID_SEQ[vid_key] = _parse_version_id_parts(index_entries[0]["versionId"])
                last_base, last_suffix = _LAST_VID_SEQ.get(vid_key, ("", 0))
                base_version_id = last_base if last_base and raw_base < last_base else raw_base
                suffix = (last_suffix + 1) if base_version_id == last_base else 0
                version_id = base_version_id if suffix == 0 else f"{base_version_id}_{suffix:04d}"
                while os.path.exists(os.path.join(ctx.vault_dir, f"{version_id}.json")):
                    suffix += 1
                    version_id = f"{base_version_id}_{suffix:04d}"

            record = {
                "versionId": version_id,
                "serverTime": now_ms,
                "clientTime": client_time,
                "packet": packet,
            }
            record_text = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
            record_size = len(record_text.encode("utf-8"))

            # 计算待写入后的总占空间，必要时先按环形策略淘汰最旧版本及最旧 .bak 快照以避免永久 507 锁死
            prune_vids: List[str] = []
            prune_backups: List[str] = []
            kept_entries = list(index_entries)
            if MAX_VERSIONS > 0 and len(kept_entries) >= MAX_VERSIONS:
                for item in kept_entries[MAX_VERSIONS - 1:]:
                    prune_vids.append(item.get("versionId", ""))
                kept_entries = kept_entries[:MAX_VERSIONS - 1]

            if MAX_VAULT_BYTES > 0:
                if record_size + packet_bytes_len > MAX_VAULT_BYTES:
                    self._send_response(507, {"error": "Vault storage byte quota exceeded"})
                    return
                reclaim_bytes = 0
                for pvid in prune_vids:
                    try:
                        reclaim_bytes += os.lstat(os.path.join(ctx.vault_dir, f"{pvid}.json")).st_size
                    except OSError:
                        pass
                current_total = _compute_vault_total_bytes(ctx.vault_dir, ctx.vault_file)
                projected_total = current_total - reclaim_bytes + record_size + packet_bytes_len
                # 若仍超配额，优先淘汰最旧的历史版本与多余 .bak 快照以释放配额
                while projected_total > MAX_VAULT_BYTES and kept_entries:
                    oldest = kept_entries.pop()
                    old_vid = oldest.get("versionId", "")
                    prune_vids.append(old_vid)
                    try:
                        projected_total -= os.lstat(os.path.join(ctx.vault_dir, f"{old_vid}.json")).st_size
                    except OSError:
                        pass
                if projected_total > MAX_VAULT_BYTES:
                    for bidx in range(MAX_SNAPSHOTS, 0, -1):
                        bpath = f"{ctx.vault_file}.bak.{bidx}"
                        if os.path.exists(bpath):
                            try:
                                sz = os.lstat(bpath).st_size
                                prune_backups.append(bpath)
                                projected_total -= sz
                            except OSError:
                                pass
                        if projected_total <= MAX_VAULT_BYTES:
                            break
                if projected_total > MAX_VAULT_BYTES:
                    self._send_response(507, {"error": "Vault storage byte quota exceeded"})
                    return

            with _LAST_VID_LOCK:
                if len(_LAST_VID_SEQ) >= MAX_RATE_TRACKER_ENTRIES:
                    _LAST_VID_SEQ.pop(next(iter(_LAST_VID_SEQ)))
                _LAST_VID_SEQ[vid_key] = (base_version_id, suffix)

            final_file = os.path.join(ctx.vault_dir, f"{version_id}.json")
            _atomic_write_text(final_file, record_text)
            size_bytes = os.path.getsize(final_file)

            new_meta = {
                "versionId": version_id,
                "serverTime": now_ms,
                "clientTime": client_time,
                "sizeBytes": size_bytes,
            }
            kept_entries = [item for item in kept_entries if item.get("versionId") != version_id]
            kept_entries.insert(0, new_meta)
            kept_entries.sort(key=lambda x: _parse_version_id_parts(x["versionId"]), reverse=True)

            # Do not discard any usable history until both replacement files are durable.
            try:
                _save_index(ctx.vault_dir, kept_entries, set(prune_vids))
            except OSError:
                os.remove(final_file)
                raise
            obsolete = [os.path.join(ctx.vault_dir, f"{vid}.json") for vid in prune_vids]
            for old_path in obsolete + prune_backups:
                try:
                    os.remove(old_path)
                except OSError:
                    pass
            total_versions = len(kept_entries)

            # 同锁内无嵌套旋转写入单库最新文件，以便旧版 /pull 客户端兼容且避免 AB-BA 死锁
            try:
                rotate_and_atomic_write_json(ctx.vault_file, packet, acquire_lock=False)
            except Exception:
                pass

        self._send_response(
            200,
            {
                "status": "ok",
                "message": "已成功创建全新云端加密快照版本",
                "versionId": version_id,
                "serverTime": now_ms,
                "clientTime": client_time,
                "sizeBytes": size_bytes,
                "totalVersions": total_versions,
                "maxVersions": MAX_VERSIONS,
            },
        )

    def _read_json_body(self, content_length: int) -> Tuple[Optional[dict], Optional[Tuple[int, str]]]:
        chunks: List[bytes] = []
        remaining_bytes = content_length
        deadline = getattr(self, "_req_deadline", time.monotonic() + float(SOCKET_TIMEOUT_SEC))
        try:
            while remaining_bytes > 0:
                left_sec = deadline - time.monotonic()
                if left_sec <= 0:
                    return None, (408, "Request body read deadline exceeded")
                try:
                    self.connection.settimeout(max(0.05, left_sec))
                except OSError:
                    pass
                chunk = self.rfile.read(min(65536, remaining_bytes))
                if not chunk:
                    return None, (400, "Incomplete request body")
                chunks.append(chunk)
                remaining_bytes -= len(chunk)
            raw_bytes = b"".join(chunks)
            packet = json.loads(raw_bytes.decode("utf-8"))
            if not isinstance(packet, dict):
                return None, (400, "JSON root must be an object")
            return packet, None
        except TimeoutError:
            return None, (408, "Request body timeout")
        except Exception:
            return None, (400, "Invalid JSON payload")

    def do_GET(self) -> None:
        self._req_deadline = time.monotonic() + float(SOCKET_TIMEOUT_SEC)
        try:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/")

            if path.startswith("/api/sync"):
                subpath = path[len("/api/sync"):]
            else:
                subpath = path

            if subpath == "/notes/pull":
                self._handle_pull("notes", "No notes vault stored yet")
            elif subpath == "/pull":
                self._handle_pull("auth", "No authenticator vault stored yet")
            elif subpath in ("/v2/versions", "/v2/auth/versions"):
                self._handle_list_versions(parsed.query, prefix="auth")
            elif subpath.startswith("/v2/versions/"):
                version_id = subpath[len("/v2/versions/"):]
                self._handle_get_version(version_id, prefix="auth")
            elif subpath.startswith("/v2/auth/versions/"):
                version_id = subpath[len("/v2/auth/versions/"):]
                self._handle_get_version(version_id, prefix="auth")
            elif subpath == "/v2/notes/versions":
                self._handle_list_versions(parsed.query, prefix="notes")
            elif subpath.startswith("/v2/notes/versions/"):
                version_id = subpath[len("/v2/notes/versions/"):]
                self._handle_get_version(version_id, prefix="notes")
            elif path in ("/health", "/api/sync/health", "/api/sync/notes/health"):
                # Opt-in only. Never resolve a vault, initialize a token or touch storage here.
                probe = {}
                if self.headers.get("X-ZT-Probe") == "admission":
                    admission = "not_required"
                    if RELAY_ADMISSION_KEY:
                        admission = "required"
                        if self.headers.get("X-ZT-Relay-Key"):
                            err = self._check_admission_key()
                            if err is not None:
                                self._send_error_tuple(err)
                                return
                            admission = "accepted"
                    probe["admission"] = admission
                self._send_response(
                    200,
                    {
                        "status": "healthy",
                        **probe,
                        "service": "ZeroTrust Blind Storage Relay",
                        "version": 4,
                        "e2ee_security": "Zero-Knowledge Scoped Versioned Authenticated Ciphertext",
                        "max_versions_per_vault": MAX_VERSIONS,
                    },
                )
            else:
                self._send_response(404, {"error": "Not Found"})
        except Exception:
            self._send_response(500, {"error": "Internal server error"})

    def do_POST(self) -> None:
        self._req_deadline = time.monotonic() + float(SOCKET_TIMEOUT_SEC)
        try:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/")

            if path.startswith("/api/sync"):
                subpath = path[len("/api/sync"):]
            else:
                subpath = path

            if subpath in ("/v2/versions", "/v2/auth/versions"):
                prefix, is_versioned, allow_unscoped = "auth", True, False
                allow_auth_v1_v2, allow_notes_v1 = True, True
            elif subpath == "/v2/notes/versions":
                prefix, is_versioned, allow_unscoped = "notes", True, False
                allow_auth_v1_v2, allow_notes_v1 = True, True
            elif subpath == "/notes/push":
                prefix, is_versioned, allow_unscoped = "notes", False, True
                allow_auth_v1_v2, allow_notes_v1 = False, True
            elif subpath == "/push":
                prefix, is_versioned, allow_unscoped = "auth", False, True
                allow_auth_v1_v2, allow_notes_v1 = True, True
            else:
                self._send_response(404, {"error": "Not Found"}, close_conn=True)
                return

            # 1. Pre-Auth Guard Step 1: 严格拒绝 Transfer-Encoding、重复或非纯数字 Content-Length（在读 Body 之前！）
            if _get_header_list(self.headers, "Transfer-Encoding"):
                self._send_response(400, {"error": "Transfer-Encoding is not supported"}, close_conn=True)
                return

            cl_headers = _get_header_list(self.headers, "Content-Length")
            if not cl_headers:
                self._send_response(411, {"error": "Missing Content-Length header"}, close_conn=True)
                return
            if len(cl_headers) > 1 or not CONTENT_LENGTH_RE.match(cl_headers[0].strip()):
                self._send_response(400, {"error": "Invalid Content-Length"}, close_conn=True)
                return
            content_length = int(cl_headers[0].strip())

            if content_length <= 0 or content_length > MAX_BODY_BYTES:
                self._send_response(
                    413,
                    {"error": f"Payload size must be between 1 and {MAX_BODY_BYTES} bytes"},
                    close_conn=True,
                )
                return

            # 2. Pre-Auth Guard Step 2: 准入密钥 + 鉴权头 + 双键限流 + 配额检查（在读 Body 之前！）
            ctx, err = self._pre_authenticate(
                prefix=prefix,
                allow_unscoped=allow_unscoped,
                allow_create=True,
            )
            if err is not None:
                self._send_error_tuple(err, close_conn=True)
                return

            assert ctx is not None
            if MAX_VAULT_BYTES > 0 and content_length > MAX_VAULT_BYTES:
                self._send_response(507, {"error": "Vault storage byte quota exceeded"}, close_conn=True)
                return

            # 3. 鉴权通过后才允许消费请求体
            packet, body_err = self._read_json_body(content_length)
            if body_err is not None:
                self._send_error_tuple(body_err, close_conn=True)
                return

            assert packet is not None
            valid_schema, schema_err = _validate_packet_schema(
                packet,
                allow_auth_v1_v2=allow_auth_v1_v2,
                allow_notes_v1=allow_notes_v1,
            )
            if not valid_schema:
                self._send_response(400, {"error": schema_err})
                return

            if is_versioned:
                self._handle_push_version(ctx, packet)
                return

            # 单库 /push 或 /notes/push
            lock_key = os.path.abspath(ctx.vault_file) if ctx.is_legacy_unscoped else f"scoped:{ctx.prefix}_{ctx.vault_id}"
            vault_lock = _get_vault_lock(lock_key)
            with vault_lock:
                if MAX_VAULT_BYTES > 0 and not ctx.is_legacy_unscoped:
                    projected = _compute_vault_total_bytes(ctx.vault_dir, ctx.vault_file) + len(
                        json.dumps(packet, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    )
                    if projected > MAX_VAULT_BYTES:
                        for bidx in range(MAX_SNAPSHOTS, 0, -1):
                            bpath = f"{ctx.vault_file}.bak.{bidx}"
                            if os.path.exists(bpath):
                                try:
                                    sz = os.lstat(bpath).st_size
                                    os.remove(bpath)
                                    projected -= sz
                                except OSError:
                                    pass
                            if projected <= MAX_VAULT_BYTES:
                                break
                        if projected > MAX_VAULT_BYTES:
                            self._send_response(507, {"error": "Vault storage byte quota exceeded"})
                            return
                bind_err = self._bind_vault_if_needed_locked(ctx)
                if bind_err is not None:
                    self._send_error_tuple(bind_err)
                    return
                rotate_and_atomic_write_json(ctx.vault_file, packet, acquire_lock=False)

            msg = (
                "全密文笔记包已安全持久化至云端盲中继节点"
                if prefix == "notes"
                else "全密文 2FA 金库已安全持久化至云端盲中继节点"
            )
            self._send_response(
                200,
                {
                    "status": "ok",
                    "message": msg,
                    "timestamp": packet.get("timestamp"),
                },
            )
        except Exception:
            self._send_response(500, {"error": "Internal server error"})


class ThreadingBlindRelayServer(http.server.HTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        RequestHandlerClass: type,
        max_workers: Optional[int] = None,
    ) -> None:
        self._max_workers = max(1, max_workers if max_workers is not None else MAX_WORKERS)
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=self._max_workers,
            thread_name_prefix="zt-relay",
        )
        self._concurrency_sem = threading.BoundedSemaphore(self._max_workers * 4)
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._concurrency_sem.acquire(blocking=False):
            try:
                self.shutdown_request(request)
            except Exception:
                pass
            return
        try:
            self._executor.submit(self._process_request_worker, request, client_address)
        except RuntimeError:
            self._concurrency_sem.release()
            self.shutdown_request(request)

    def _process_request_worker(self, request: Any, client_address: Any) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            try:
                self.shutdown_request(request)
            finally:
                self._concurrency_sem.release()

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            self._executor.shutdown(wait=True)


if __name__ == "__main__":
    os.umask(0o077)
    prepare_storage()
    server = ThreadingBlindRelayServer((BIND_HOST, PORT), BlindRelayHandler)
    print(
        f"ZeroTrust Blind Relay v4 running on {BIND_HOST}:{PORT} "
        f"(legacy_unscoped={ALLOW_LEGACY_UNSCOPED}, max_workers={MAX_WORKERS}, "
        f"max_vaults={MAX_VAULTS}, admission_key={'enabled' if RELAY_ADMISSION_KEY else 'disabled'})...",
        file=sys.stderr,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
