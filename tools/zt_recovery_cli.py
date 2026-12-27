#!/usr/bin/env python3
"""Recover a ZeroTrustSuite export using its known sync key or single-note passphrase."""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import getpass
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlsplit
import warnings

try:
    from argon2.low_level import Type, hash_secret_raw
    from argon2.exceptions import HashingError
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes, hmac as crypto_hmac
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    HAS_CRYPTO = False
else:
    HAS_CRYPTO = True

NAMES = {"auth": "authenticator", "notes": "secure-notes"}
MAX_BYTES = 16 * 1024 * 1024
VERSION_ID = re.compile(r"v_[0-9]{8}_[0-9]{6}_[0-9]{3}(?:_[0-9]+)?")
V3 = "ZT_ENVELOPE_V3"
LEGACY_AUTH = "ZT_AUTH_ENCRYPTED_BACKUP_V1"


class RecoveryError(Exception):
    """Only static, non-sensitive diagnostics may be shown in the terminal."""


def require(condition, message="备份格式或参数无效"):
    if not condition:
        raise RecoveryError(message)


def check_dependencies():
    require(sys.version_info >= (3, 10), "需要 Python 3.10 或更高版本")
    require(HAS_CRYPTO and hasattr(AESGCM, "decrypt_into"),
            "需要 cryptography 和 argon2-cffi，请运行 python3 -m pip install -r tools/requirements.txt")


def wipe(data: bytearray) -> None:
    data[:] = b"\0" * len(data)


@contextmanager
def prompt(label):
    # Never fall back to echoing input on a non-interactive terminal.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        secret = bytearray(getpass.getpass(label), "utf-8")
    try:
        require(secret, "输入不能为空")
        yield secret
    finally:
        wipe(secret)


def bounded_read(stream):
    data = stream.read(MAX_BYTES + 1)
    require(0 < len(data) <= MAX_BYTES, "文件或中继响应为空，或超过 16 MiB")
    return data


def _unique_pairs(pairs):
    obj = {}
    for name, value in pairs:
        require(name not in obj, "JSON 字段重复")
        obj[name] = value
    return obj


def _json(data):
    def reject_constant(_):
        raise RecoveryError("非法 JSON 常量")

    try:
        result = json.loads(data, object_pairs_hook=_unique_pairs, parse_constant=reject_constant)
    except (ValueError, RecursionError, UnicodeError):
        raise RecoveryError("无法读取 JSON") from None
    require(isinstance(result, (list, dict)))
    stack = [(result, 1)]
    while stack:
        item, depth = stack.pop()
        require(depth <= 32, "JSON 嵌套过深")
        children = item.values() if isinstance(item, dict) else item
        stack.extend((child, depth + 1) for child in children if isinstance(child, (list, dict)))
    return result


def parse_envelope(data: bytes) -> dict:
    require(0 < len(data) <= MAX_BYTES, "备份为空或超过 16 MiB")
    raw = data.decode("utf-8-sig").strip()
    if raw.startswith("-----BEGIN "):
        lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        head = re.fullmatch(r"-----BEGIN ([A-Z0-9 _-]+)-----", lines[0].strip())
        require(head and lines[-1].strip() == f"-----END {head[1]}-----", "备份头尾不匹配")
        start = 1
        while start < len(lines) - 1:
            current = lines[start].strip()
            if current.startswith("{"):
                break
            start += 1
            if not current:
                break
            require(re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}:.*", current))
        raw = "\n".join(lines[start:-1]).strip()
    require(raw.startswith("{") and raw.endswith("}"))
    return _json(raw)


def _b64(value, legacy=False):
    require(isinstance(value, str) and value)
    if legacy:
        value = "".join(value.split())
    if "=" not in value:
        value += "=" * (-len(value) % 4)
    try:
        return base64.b64decode(value, validate=True)
    except ValueError:
        raise RecoveryError("无效的 Base64 数据") from None


def integer(value, minimum=0, maximum=2**63 - 1):
    require(type(value) is int and minimum <= value <= maximum, "数值参数不在受支持的范围内")
    return value


def _v3_parts(obj):
    require(integer(obj.get("version")) == 3)
    wire = obj.get("namespace")
    require(isinstance(wire, str))
    ns = next((n for n, name in NAMES.items() if name == wire.strip().lower()), None)
    require(ns, "未知的应用命名空间")
    kdf = obj.get("kdf")
    require(isinstance(kdf, dict) and kdf.get("alg") == "argon2id")
    memory = integer(kdf.get("m"), 1024, 131072)
    iterations = integer(kdf.get("t"), 1, 8)
    lanes = integer(kdf.get("p"), 1, 8)
    require(memory * iterations <= 524288, "Argon2 工作量超过限制")
    salt = _b64(obj.get("salt"))
    seq, timestamp = integer(obj.get("seq")), integer(obj.get("timestamp"))
    prev, device = obj.get("prevHash"), obj.get("deviceId")
    require(isinstance(prev, str) and (prev == "genesis" or re.fullmatch("[a-fA-F0-9]{64}", prev)))
    require(isinstance(device, str) and len(device.encode("utf-16-le")) <= 256)
    require(all(ord(c) >= 32 and ord(c) != 127 for c in device))
    aad = (f"ZT_ENV_V3|{wire}|alg=argon2id,m={memory},t={iterations},p={lanes}"
           f"|{obj['salt']}|{seq}|{prev}|{timestamp}|{device}").encode()
    return ns, salt, _b64(obj.get("ciphertext")), aad, (memory, iterations, lanes)


def _legacy_parts(obj):
    if obj.get("magic") == LEGACY_AUTH:
        integer(obj.get("version", 1), 1, 2)
        ns, frame = "auth", _b64(obj.get("ciphertext"), legacy=True)
    elif "payload" in obj and "checksum" in obj:
        ns = "notes"
        payload = obj["payload"]
        checksum = obj["checksum"]
        require(isinstance(payload, str) and isinstance(checksum, str))
        actual = hashlib.sha256(payload.encode()).hexdigest()
        require(hmac.compare_digest(actual, checksum.lower().strip()), "旧版记事包校验失败")
        obj = _json(_b64(payload, legacy=True))
        require(isinstance(obj, dict))
        frame = _b64(obj.get("cipher"), legacy=True)
    else:
        raise RecoveryError("未知的备份格式")
    # The outer legacy deletion markers are unauthenticated. Only return the inner bytes.
    return ns, _b64(obj.get("salt"), legacy=True), frame, None, (65536, 3, 4)


@contextmanager
def open_backup(data: bytes, secret: bytearray, namespace=None):
    """Yield the namespace and exact Android plaintext, wiping our buffers on exit."""
    check_dependencies()
    require(secret, "密钥不能为空")
    obj = parse_envelope(data)
    parts = _v3_parts(obj) if obj.get("magic") == V3 else _legacy_parts(obj)
    ns, salt, frame, aad, (memory, iterations, lanes) = parts
    require(namespace is None or ns == namespace, "备份与应用命名空间不匹配")
    require(16 <= len(salt) <= 64 and len(frame) >= 29)
    require(frame[0] == (2 if aad is not None else 1), "不支持的加密帧")
    try:
        key = bytearray(hash_secret_raw(bytes(secret), salt, iterations, memory, lanes, 32, Type.ID, version=19))
    except HashingError:
        raise RecoveryError("密钥派生失败，请检查可用内存和备份参数") from None
    try:
        clear = bytearray(len(frame) - 29)
        try:
            try:
                AESGCM(key).decrypt_into(frame[1:13], memoryview(frame)[13:], aad, clear)
            except InvalidTag:
                raise RecoveryError("认证失败，请核对密钥和备份完整性") from None
            yield ns, clear
        finally:
            wipe(clear)
    finally:
        wipe(key)


def _active_notes(rows, expired=()):
    now = int(time.time() * 1000)
    expired = set(expired)
    live = []
    for note in rows:
        identifier = note.get("id", "")
        require(isinstance(identifier, str))
        if 0 < integer(note.get("expiresAt", 0), -(2**63)) <= now:
            if identifier:
                expired.add(identifier)
        else:
            live.append(note)
    return [row for row in live if row.get("id", "") not in expired], expired


def _visible_payload(ns, clear):
    """Keep legacy byte-for-byte output when no timed note needs to be removed."""
    payload = _json(clear)
    field = "accounts" if ns == "auth" else "notes"
    rows = payload.get(field) if isinstance(payload, dict) else payload
    require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows),
            "解密成功，但内容不是所选应用的金库")
    if ns == "auth":
        return rows, None
    meta = payload if isinstance(payload, dict) else {}
    removed, expired = meta.get("deleted_ids", []), meta.get("expired_ids", [])
    for ids in (removed, expired):
        require(isinstance(ids, list) and all(isinstance(value, str) for value in ids))
    live, expired = _active_notes(rows, set(expired).intersection(removed))
    if len(live) == len(rows):
        return rows, None
    if isinstance(payload, list):
        return live, live
    payload.update(notes=live, deleted_ids=sorted(set(removed) | expired), expired_ids=sorted(expired))
    return live, payload


def records(ns, clear):
    return _visible_payload(ns, clear)[0]


def _hmac(key, message, algorithm):
    mac = crypto_hmac.HMAC(key, algorithm)
    mac.update(message)
    return bytearray(mac.finalize())


def totp(account, now):
    """Return current code, seconds remaining, and optional next code."""
    digits = integer(account.get("digits", 6), 6, 8)
    period = integer(account.get("period", 30), 5, 300)
    name = str(account.get("algorithm", "SHA1")).upper().removeprefix("HMAC").replace("-", "")
    algorithm = {"SHA1": hashes.SHA1, "SHA256": hashes.SHA256, "SHA512": hashes.SHA512}.get(name)
    value = account.get("secretKey")
    require(algorithm and isinstance(value, str) and value)
    encoded = "".join(value.upper().replace("-", "").split()).rstrip("=")
    require(encoded and re.fullmatch("[A-Z2-7]+", encoded))
    key = bytearray(base64.b32decode(encoded + "=" * (-len(encoded) % 8)))

    def code(step):
        mac = _hmac(key, step.to_bytes(8, "big"), algorithm())
        try:
            offset = mac[-1] & 15
            number = int.from_bytes(memoryview(mac)[offset:offset + 4], "big") & 0x7fffffff
            return str(number % 10**digits).zfill(digits)
        finally:
            wipe(mac)

    try:
        step, elapsed = divmod(int(now), period)
        left = period - elapsed
        return code(step), left, code(step + 1) if left <= 5 else None
    finally:
        wipe(key)


def show_totp(rows, watch):
    active = [row for row in rows if not row.get("isTrashed")
              and str(row.get("otpType", "TOTP")).upper() == "TOTP"]
    require(active, "没有启用中的 TOTP 账号")
    require(not watch or sys.stdout.isatty(), "持续显示需要交互终端")
    while True:
        if watch:
            print("\033[2J\033[H", end="")
        now = time.time()
        for index, row in enumerate(active, 1):
            # Do not let labels move the terminal cursor or replace previous lines.
            label = " / ".join(str(row[field]) for field in ("issuer", "name") if row.get(field))
            label = "".join(c if c.isprintable() else " " for c in label)[:120]
            try:
                current, left, upcoming = totp(row, now)
                suffix = f"  下一组 {upcoming}" if upcoming else ""
                print(f"{index}. {label}  {current}  {left}s{suffix}")
            except (ValueError, RecoveryError):
                print(f"{index}. {label}  无效的 TOTP 参数", file=sys.stderr)
        if not watch:
            return
        time.sleep(max(0.05, 1 - time.time() % 1))


def relay_headers(key, ns, admission=None):
    headers = {"Accept": "application/json", "User-Agent": "ZeroTrustSuite-Recovery/3.1"}
    for kind, header in (("VaultId", "X-ZT-Vault-Id"), ("AuthToken", "X-ZT-Auth-Token")):
        tag = f"ZT-BlindRelay-{kind}-v1:{NAMES[ns]}".encode()
        digest = _hmac(key, tag, hashes.SHA256())
        try:
            headers[header] = digest.hex()
        finally:
            wipe(digest)
    if admission:
        require(all(32 <= n < 127 for n in admission), "准入密钥应使用可打印 ASCII 字符")
        headers["X-ZT-Relay-Key"] = bytes(admission)
    return headers


def _endpoint(url):
    require(url and not any(c.isspace() or ord(c) < 32 or c in "\\?#" for c in url),
            "请输入不含查询参数的中继根地址")
    parts = urlsplit(url)
    require(parts.hostname and parts.username is None and parts.password is None,
            "中继地址不能包含凭据")
    if parts.scheme == "http":
        try:
            local = ipaddress.ip_address(parts.hostname).is_loopback
        except ValueError:
            local = parts.hostname == "localhost"
        require(local, "仅本机回环地址可使用 HTTP")
    else:
        require(parts.scheme == "https", "中继地址必须使用 HTTPS")
    prefix = parts.path.rstrip("/")
    if prefix.endswith(("/auth", "/notes")):
        prefix = prefix.rsplit("/", 1)[0]
    require(not prefix.startswith("//") and parts.port != 0, "中继地址无效")
    return parts, prefix


def relay_get(url, ns, key, admission=None, *, version=None, listing=False):
    """One authenticated GET with default TLS verification, no redirects and no proxy."""
    parts, prefix = _endpoint(url)
    scope = "/notes" if ns == "notes" else ""
    if listing or version is not None:
        require(version is None or VERSION_ID.fullmatch(version), "版本号格式无效")
        suffix = "?limit=100" if listing else "/" + version
        path = f"{prefix}/v2{scope}/versions{suffix}"
    else:
        path = f"{prefix}{scope}/pull"
    client = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    conn = client(parts.hostname, parts.port, timeout=15)
    headers = relay_headers(key, ns, admission)
    try:
        conn.request("GET", path, headers=headers)
        with conn.getresponse() as response:
            require(response.status == 200, f"中继请求失败（HTTP {response.status}），未跟随重定向")
            obj = _json(bounded_read(response))
    finally:
        headers.clear()
        conn.close()
    require(isinstance(obj, dict), "中继响应无效")
    if listing:
        versions = obj.get("versions")
        require(isinstance(versions, list), "版本列表不完整")
        require(versions or not obj.get("totalVersions"), "版本列表不完整")
        for item in versions:
            require(isinstance(item, dict) and isinstance(item.get("versionId"), str)
                    and VERSION_ID.fullmatch(item["versionId"]), "版本号格式无效")
        return versions
    if version is not None:
        require(obj.get("versionId") == version, "返回的版本与请求不符")
    require(isinstance(obj.get("packet"), dict), "中继未返回加密数据包")
    return json.dumps(obj["packet"], ensure_ascii=False, separators=(",", ":")).encode()


def create_private(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not path.parent.is_symlink(), "输出目录不能是符号链接")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise RecoveryError("输出文件已存在，请选择新的输出位置") from None
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def export_markdown(rows, directory, include_locked=False):
    if include_locked:
        answer = input("将解锁的隐私内容写入明文文件。输入 EXPORT 继续：")
        require(answer.strip() == "EXPORT", "已取消明文导出")
    live, _ = _active_notes(rows)
    chosen = [note for note in live if include_locked or not note.get("isLocked", False)]
    targets = [directory / f"note-{i:04d}.md" for i in range(1, len(chosen) + 1)]
    require(not any(p.exists() or p.is_symlink() for p in targets), "输出文件已存在，请选择新目录")
    for target, note in zip(targets, chosen):
        lines = ["---"]
        for name in ("id", "title", "category", "tags", "createdAt", "updatedAt", "isChecklist",
                     "isPinned", "isArchived", "isTrashed", "isLocked", "expiresAt"):
            if name in note:
                lines.append(f"{name}: {json.dumps(note[name], ensure_ascii=False)}")
        lines.extend(["---", ""])
        if note.get("isChecklist") and note.get("checklistItems"):
            for item in note["checklistItems"]:
                require(isinstance(item, dict))
                status = "x" if item.get("isChecked") else " "
                lines.append(f"- [{status}] {item.get('text', '')}")
        else:
            lines.append(str(note.get("content", "")))
        buf = bytearray("\n".join(lines) + "\n", "utf-8")
        try:
            create_private(target, buf)
        finally:
            wipe(buf)
    return len(chosen)


def build_parser():
    parser = argparse.ArgumentParser(description="用已有密钥在本机恢复 ZeroTrustSuite 备份",
                                     allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    decrypt = commands.add_parser("decrypt-backup", help="验证备份，可选导出明文 JSON")
    decrypt.add_argument("file", type=Path)
    decrypt.add_argument("--namespace", choices=NAMES)
    decrypt.add_argument("--out", type=Path, help="明文 JSON 输出目录")
    codes = commands.add_parser("totp", help="在终端显示动态码")
    codes.add_argument("file", type=Path)
    codes.add_argument("--watch", action="store_true", help="每秒刷新，按 Ctrl+C 退出")
    markdown = commands.add_parser("export-markdown", help="将记事导出为明文 Markdown")
    markdown.add_argument("file", type=Path)
    markdown.add_argument("--out", type=Path, required=True)
    markdown.add_argument("--include-locked", action="store_true", help="再次确认后包含私密记事")
    pull = commands.add_parser("pull-relay", help="从自己的中继读取并在本机验证备份")
    pull.add_argument("--url", required=True)
    pull.add_argument("--namespace", required=True, choices=NAMES)
    pull.add_argument("--relay-key-prompt", action="store_true")
    versions = pull.add_mutually_exclusive_group()
    versions.add_argument("--version", help="选择一个历史版本号")
    versions.add_argument("--list-versions", action="store_true", help="仅列出最近 100 个版本的元数据")
    pull.add_argument("--out", type=Path, help="保存已验证的加密包，供离线使用")
    return parser


def pull(args, key, admission=None):
    result = relay_get(args.url, args.namespace, key, admission,
                       version=args.version, listing=args.list_versions)
    if args.list_versions:
        for meta in result:
            print(meta["versionId"], integer(meta.get("serverTime", 0)), integer(meta.get("sizeBytes", 0)))
        print(f"共列出 {len(result)} 个版本，元数据由中继提供", file=sys.stderr)
        return
    with open_backup(result, key, args.namespace) as (ns, clear):
        rows = records(ns, clear)
        print(f"已在本机验证 {ns} 备份，共 {len(rows)} 项")
        if args.out:
            create_private(args.out, result)
            print("已保存加密包")


def run(args):
    check_dependencies()
    if args.command == "pull-relay":
        _endpoint(args.url)
        require(not (args.list_versions and args.out), "仅列出版本时不写文件")
        with prompt("同步密钥：") as key:
            if args.relay_key_prompt:
                with prompt("中继准入密钥：") as admission:
                    pull(args, key, admission)
            else:
                pull(args, key)
        return

    with args.file.open("rb") as stream:
        data = bounded_read(stream)
    ns = {"totp": "auth", "export-markdown": "notes"}.get(args.command, getattr(args, "namespace", None))
    if args.command == "decrypt-backup" and args.out:
        print("即将导出明文金库，可能包含密钥或私密记事。请确认目录安全。", file=sys.stderr)
    with prompt("同步密钥或独立口令：") as key, open_backup(data, key, ns) as (name, clear):
        wipe(key)
        rows, filtered = _visible_payload(name, clear)
        if args.command == "totp":
            show_totp(rows, args.watch)
        elif args.command == "export-markdown":
            count = export_markdown(rows, args.out, args.include_locked)
            print(f"已导出 {count} 篇明文 Markdown")
        else:
            print(f"已验证 {name} 备份，共 {len(rows)} 项")
            if args.out:
                target = args.out / f"{name}.json"
                if filtered is None:
                    create_private(target, clear)
                else:
                    data = bytearray(json.dumps(filtered, ensure_ascii=False, separators=(",", ":")), "utf-8")
                    try:
                        create_private(target, data)
                    finally:
                        wipe(data)
                    print("已跳过到期记事")
                print("已保存明文 JSON")


def _configure_utf8_stdio():
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", "") or "").lower().replace("_", "-")
        if encoding != "utf-8" and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, OSError, ValueError):
                pass


def main(argv=None):
    _configure_utf8_stdio()
    args = build_parser().parse_args(argv)
    try:
        run(args)
        return 0
    except RecoveryError as error:
        print(f"恢复未完成。{error}", file=sys.stderr)
    except (getpass.GetPassWarning, EOFError):
        print("请在支持隐藏输入的交互终端中运行。", file=sys.stderr)
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        return 130
    except (OSError, http.client.HTTPException, ValueError, TypeError, OverflowError):
        print("无法读取或写入数据。请检查文件、参数及中继连接。", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
