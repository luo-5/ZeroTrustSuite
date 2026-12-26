import concurrent.futures
import json
import os
import socket
import stat
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

import tokyo_sync_relay as relay


class TestTokyoSyncRelay(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.orig_storage = relay.STORAGE_DIR
        self.orig_legacy_auth = relay.LEGACY_AUTH_VAULT_FILE
        self.orig_legacy_notes = relay.LEGACY_NOTES_VAULT_FILE
        self.orig_allow_legacy = relay.ALLOW_LEGACY_UNSCOPED
        self.orig_max_versions = relay.MAX_VERSIONS
        self.orig_failure_limit = relay.AUTH_FAILURE_LIMIT
        self.orig_admission_key = relay.RELAY_ADMISSION_KEY
        self.orig_trusted_proxies = set(relay.TRUSTED_PROXIES)
        self.orig_max_vaults = relay.MAX_VAULTS
        self.orig_max_vault_bytes = relay.MAX_VAULT_BYTES
        self.orig_max_body_bytes = relay.MAX_BODY_BYTES

        relay.STORAGE_DIR = self.tmpdir.name
        relay.LEGACY_AUTH_VAULT_FILE = os.path.join(self.tmpdir.name, "latest_vault_packet.json")
        relay.LEGACY_NOTES_VAULT_FILE = os.path.join(self.tmpdir.name, "latest_notes_packet.json")
        relay.ALLOW_LEGACY_UNSCOPED = False
        relay.MAX_VERSIONS = 300
        relay.AUTH_FAILURE_LIMIT = 4
        relay.RELAY_ADMISSION_KEY = ""
        relay.TRUSTED_PROXIES = {"127.0.0.1", "::1"}
        relay.MAX_VAULTS = 200
        relay.MAX_VAULT_BYTES = 134217728
        relay.MAX_BODY_BYTES = 16 * 1024 * 1024
        self.orig_trust_x_real_ip = relay.TRUST_X_REAL_IP
        relay.TRUST_X_REAL_IP = False
        relay._LAST_VID_SEQ.clear()
        relay.reset_rate_limiter()

        self.server = relay.ThreadingBlindRelayServer(("127.0.0.1", 0), relay.BlindRelayHandler, max_workers=8)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        relay.STORAGE_DIR = self.orig_storage
        relay.LEGACY_AUTH_VAULT_FILE = self.orig_legacy_auth
        relay.LEGACY_NOTES_VAULT_FILE = self.orig_legacy_notes
        relay.ALLOW_LEGACY_UNSCOPED = self.orig_allow_legacy
        relay.MAX_VERSIONS = self.orig_max_versions
        relay.AUTH_FAILURE_LIMIT = self.orig_failure_limit
        relay.RELAY_ADMISSION_KEY = self.orig_admission_key
        relay.TRUSTED_PROXIES = self.orig_trusted_proxies
        relay.MAX_VAULTS = self.orig_max_vaults
        relay.MAX_VAULT_BYTES = self.orig_max_vault_bytes
        relay.MAX_BODY_BYTES = self.orig_max_body_bytes
        relay.TRUST_X_REAL_IP = self.orig_trust_x_real_ip
        relay._LAST_VID_SEQ.clear()
        relay.reset_rate_limiter()
        self.tmpdir.cleanup()

    def _request(self, method: str, path: str, body: dict = None, headers: dict = None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=data, method=method)
        if body is not None:
            req.add_header("Content-Type", "application/json")
        if headers:
            for k, v in headers.items():
                req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            try:
                raw = e.read().decode("utf-8")
                parsed = json.loads(raw) if raw else {}
                return e.code, dict(e.headers), parsed
            finally:
                e.close()

    def _send_headers_only_post(self, path: str, headers: dict) -> tuple:
        """
        向服务器仅发送 HTTP POST 请求头（不发送任何 Body 字节且不关闭写半部），
        证明服务端在调用 rfile.read() 消费请求体前已通过 Pre-Auth Guard 立即返回响应。
        """
        lines = [f"POST {path} HTTP/1.1", f"Host: 127.0.0.1:{self.port}"]
        for k, v in headers.items():
            lines.append(f"{k}: {v}")
        raw_head = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")

        with socket.create_connection(("127.0.0.1", self.port), timeout=2.0) as sock:
            sock.settimeout(2.0)
            sock.sendall(raw_head)
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
        raw_resp = b"".join(chunks).decode("utf-8", errors="replace")
        head_part, _, body_part = raw_resp.partition("\r\n\r\n")
        status_line = head_part.splitlines()[0]
        status_code = int(status_line.split(" ")[1])
        return status_code, json.loads(body_part) if body_part.strip() else {}

    def _make_v3_packet(self, namespace: str = "authenticator", seq: int = 1) -> dict:
        return {
            "magic": "ZT_ENVELOPE_V3",
            "version": 3,
            "namespace": namespace,
            "kdf": {"alg": "argon2id", "m": 65536, "t": 3, "p": 4},
            "salt": "AAAAAAAAAAAAAAAAAAAAAA==",
            "seq": seq,
            "prevHash": "genesis",
            "timestamp": 1700000000000 + seq,
            "deviceId": "Pixel-9",
            "ciphertext": "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        }

    def test_health_endpoints_report_v4(self) -> None:
        for path in ("/health", "/api/sync/health", "/api/sync/notes/health"):
            status, _, data = self._request("GET", path)
            self.assertEqual(status, 200)
            self.assertEqual(data["status"], "healthy")
            self.assertEqual(data["version"], 4)
            self.assertEqual(
                data["e2ee_security"],
                "Zero-Knowledge Scoped Versioned Authenticated Ciphertext",
            )

    def test_optional_health_probe_never_creates_vault_state(self) -> None:
        headers = {"X-ZT-Probe": "admission"}
        path = "/api/sync/notes/health"
        self.assertEqual(self._request("GET", path, headers=headers)[2]["admission"], "not_required")
        relay.RELAY_ADMISSION_KEY = os.urandom(12).hex()
        self.assertNotIn("admission", self._request("GET", path)[2])
        self.assertEqual(self._request("GET", path, headers=headers)[2]["admission"], "required")
        headers["X-ZT-Relay-Key"] = "invalid"
        self.assertEqual(self._request("GET", path, headers=headers)[0], 403)
        headers["X-ZT-Relay-Key"] = relay.RELAY_ADMISSION_KEY
        status, _, info = self._request("GET", path, headers=headers)
        self.assertEqual((status, info["admission"]), (200, "accepted"))
        self.assertNotIn(relay.RELAY_ADMISSION_KEY, json.dumps(info))
        self.assertEqual(os.listdir(self.tmpdir.name), [])

    def test_default_legacy_unscoped_disabled_and_explicit_enable_isolated(self) -> None:
        # 1. 安全默认 ALLOW_LEGACY_UNSCOPED=False：无头请求必须返回 401
        legacy_payload = {"payload": "legacy-secret", "checksum": "sum-legacy"}
        status, _, _ = self._request("POST", "/api/sync/notes/push", body=legacy_payload)
        self.assertEqual(status, 401)
        status, _, _ = self._request("GET", "/api/sync/notes/pull")
        self.assertEqual(status, 401)

        # 2. 显式开启 ALLOW_LEGACY_UNSCOPED=True 时保持历史兼容且与 Scoped 金库严格隔离
        relay.ALLOW_LEGACY_UNSCOPED = True
        status, _, _ = self._request("POST", "/api/sync/notes/push", body=legacy_payload)
        self.assertEqual(status, 200)

        vid_a = "a" * 64
        tok_a = "1" * 64
        scoped_headers_a = {"X-ZT-Vault-Id": vid_a, "X-ZT-Auth-Token": tok_a}
        status, _, _ = self._request("GET", "/api/sync/notes/pull", headers=scoped_headers_a)
        self.assertEqual(status, 404)

        # bind_on_create=False 的失败 pull 不应提前绑定 tok_a，改用 tok_b 仍可首次绑定 push
        tok_b = "2" * 64
        scoped_headers_b = {"X-ZT-Vault-Id": vid_a, "X-ZT-Auth-Token": tok_b}
        status, _, _ = self._request(
            "POST",
            "/api/sync/notes/push",
            body={"payload": "scoped-secret", "checksum": "sum-scoped"},
            headers=scoped_headers_b,
        )
        self.assertEqual(status, 200)

        status, _, pulled = self._request("GET", "/api/sync/notes/pull", headers=scoped_headers_b)
        self.assertEqual(status, 200)
        self.assertEqual(pulled["packet"]["payload"], "scoped-secret")

        status, _, legacy_pulled = self._request("GET", "/api/sync/notes/pull")
        self.assertEqual(status, 200)
        self.assertEqual(legacy_pulled["packet"]["payload"], "legacy-secret")

    def test_pre_auth_guard_rejects_413_401_403_before_reading_body(self) -> None:
        vid = "d" * 64
        good_tok = "1" * 64
        bad_tok = "9" * 64
        # 先初始化金库
        status, _, _ = self._request(
            "POST",
            "/api/sync/push",
            body={"ciphertext": "enc", "salt": "salt"},
            headers={"X-ZT-Vault-Id": vid, "X-ZT-Auth-Token": good_tok},
        )
        self.assertEqual(status, 200)

        # 1. 413：宣称超大 Content-Length 但未发送任何 Body 字节，服务端必须在读 Body 前立即返回 413
        status, _ = self._send_headers_only_post(
            "/api/sync/push",
            {
                "Content-Length": str(relay.MAX_BODY_BYTES + 1024),
                "X-ZT-Vault-Id": vid,
                "X-ZT-Auth-Token": good_tok,
            },
        )
        self.assertEqual(status, 413)

        # 2. 401：缺少认证头且宣称 1MB Body 但不发 Body，服务端必须在读 Body 前立即返回 401
        status, _ = self._send_headers_only_post(
            "/api/sync/v2/versions",
            {"Content-Length": "1048576"},
        )
        self.assertEqual(status, 401)

        # 3. 403：错误 Auth-Token 且宣称 1MB Body 但不发 Body，服务端必须在读 Body 前立即返回 403
        status, _ = self._send_headers_only_post(
            "/api/sync/v2/versions",
            {
                "Content-Length": "1048576",
                "X-ZT-Vault-Id": vid,
                "X-ZT-Auth-Token": bad_tok,
            },
        )
        self.assertEqual(status, 403)

    def test_auth_token_mismatch_and_xff_dual_key_rate_limiting_isolation(self) -> None:
        vid_victim = "b" * 64
        tok_victim = "3" * 64
        bad_tok = "4" * 64
        vid_other = "e" * 64
        tok_other = "5" * 64

        attacker_ip = "198.51.100.77"
        victim_ip = "203.0.113.42"

        # 初始化 victim 与 other 两个金库
        st, _, _ = self._request(
            "POST",
            "/api/sync/push",
            body={"ciphertext": "enc-victim", "salt": "salt-v"},
            headers={
                "X-ZT-Vault-Id": vid_victim,
                "X-ZT-Auth-Token": tok_victim,
                "X-Forwarded-For": victim_ip,
            },
        )
        self.assertEqual(st, 200)
        st, _, _ = self._request(
            "POST",
            "/api/sync/push",
            body={"ciphertext": "enc-other", "salt": "salt-o"},
            headers={
                "X-ZT-Vault-Id": vid_other,
                "X-ZT-Auth-Token": tok_other,
                "X-Forwarded-For": attacker_ip,
            },
        )
        self.assertEqual(st, 200)

        # 攻击者经由本地反代 (127.0.0.1) 对 victim 金库连续发送 4 次错误 Token -> 触发 429
        for _ in range(4):
            status, _, _ = self._request(
                "GET",
                "/api/sync/pull",
                headers={
                    "X-ZT-Vault-Id": vid_victim,
                    "X-ZT-Auth-Token": bad_tok,
                    "X-Forwarded-For": f"10.99.99.99, {attacker_ip}",
                },
            )
            self.assertEqual(status, 403)

        status, hdrs, _ = self._request(
            "GET",
            "/api/sync/pull",
            headers={
                "X-ZT-Vault-Id": vid_victim,
                "X-ZT-Auth-Token": bad_tok,
                # 即使攻击者伪造不同左侧 XFF 仍解析出最右侧非信任代理 IP (attacker_ip)
                "X-Forwarded-For": f"8.8.8.8, {attacker_ip}",
            },
        )
        self.assertEqual(status, 429)
        self.assertIn("Retry-After", hdrs)

        # 1. 合法用户 (victim_ip) 访问同一金库 vid_victim 不受攻击者限流影响
        status, _, pulled = self._request(
            "GET",
            "/api/sync/pull",
            headers={
                "X-ZT-Vault-Id": vid_victim,
                "X-ZT-Auth-Token": tok_victim,
                "X-Forwarded-For": victim_ip,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(pulled["packet"]["ciphertext"], "enc-victim")

        # 2. 合法用户认证成功后，绝不能清空攻击者 (attacker_ip, vid_victim) 的 429 封禁！
        status, _, _ = self._request(
            "GET",
            "/api/sync/pull",
            headers={
                "X-ZT-Vault-Id": vid_victim,
                "X-ZT-Auth-Token": tok_victim,
                "X-Forwarded-For": attacker_ip,
            },
        )
        self.assertEqual(status, 429)

        # 3. 同一攻击者 IP 访问其他独立金库 vid_other 时按 (real_ip, vault_id) 隔离不受误伤
        status, _, pulled_other = self._request(
            "GET",
            "/api/sync/pull",
            headers={
                "X-ZT-Vault-Id": vid_other,
                "X-ZT-Auth-Token": tok_other,
                "X-Forwarded-For": attacker_ip,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(pulled_other["packet"]["ciphertext"], "enc-other")

    def test_relay_admission_key_enforcement(self) -> None:
        relay.RELAY_ADMISSION_KEY = "super-secret-relay-key-2026"
        vid = "f" * 64
        tok = "6" * 64
        base_headers = {"X-ZT-Vault-Id": vid, "X-ZT-Auth-Token": tok}

        # /health 保持可用
        st, _, _ = self._request("GET", "/health")
        self.assertEqual(st, 200)

        # 缺少 X-ZT-Relay-Key -> 401（在读 Body 前拒绝）
        st, _ = self._send_headers_only_post(
            "/api/sync/v2/versions",
            {"Content-Length": "4096", **base_headers},
        )
        self.assertEqual(st, 401)

        # 错误 X-ZT-Relay-Key -> 403
        st, _, _ = self._request(
            "POST",
            "/api/sync/v2/versions",
            body=self._make_v3_packet(),
            headers={**base_headers, "X-ZT-Relay-Key": "wrong-key"},
        )
        self.assertEqual(st, 403)

        # 正确 X-ZT-Relay-Key -> 200
        st, _, data = self._request(
            "POST",
            "/api/sync/v2/versions",
            body=self._make_v3_packet(),
            headers={**base_headers, "X-ZT-Relay-Key": "super-secret-relay-key-2026"},
        )
        self.assertEqual(st, 200)
        self.assertIn("versionId", data)

    def test_v3_envelope_push_pull_versioning_and_malformed_v3_rejection(self) -> None:
        vid = "1" * 64
        tok = "a" * 64
        headers = {"X-ZT-Vault-Id": vid, "X-ZT-Auth-Token": tok}

        # 合法 V3 推送到版本库与单库 /notes/push
        v3_notes = self._make_v3_packet(namespace="secure-notes", seq=1)
        st, _, push_res = self._request("POST", "/api/sync/v2/notes/versions", body=v3_notes, headers=headers)
        self.assertEqual(st, 200)
        v_id = push_res["versionId"]

        st, _, fetched = self._request("GET", f"/api/sync/v2/notes/versions/{v_id}", headers=headers)
        self.assertEqual(st, 200)
        self.assertEqual(fetched["packet"]["magic"], "ZT_ENVELOPE_V3")
        self.assertEqual(fetched["packet"]["seq"], 1)

        st, _, pulled = self._request("GET", "/api/sync/notes/pull", headers=headers)
        self.assertEqual(st, 200)
        self.assertEqual(pulled["packet"]["magic"], "ZT_ENVELOPE_V3")

        # 单库 /notes/push 也支持 V3
        v3_notes_2 = self._make_v3_packet(namespace="secure-notes", seq=2)
        st, _, _ = self._request("POST", "/api/sync/notes/push", body=v3_notes_2, headers=headers)
        self.assertEqual(st, 200)

        # 畸形 V3（缺少 kdf dict 或 version != 3）必须严格拒绝 400，不得回落到 V1/V2 通过
        bad_v3_no_kdf = dict(v3_notes)
        del bad_v3_no_kdf["kdf"]
        st, _, _ = self._request("POST", "/api/sync/v2/notes/versions", body=bad_v3_no_kdf, headers=headers)
        self.assertEqual(st, 400)

        bad_v3_wrong_ver = dict(v3_notes)
        bad_v3_wrong_ver["version"] = 2
        st, _, _ = self._request("POST", "/api/sync/v2/notes/versions", body=bad_v3_wrong_ver, headers=headers)
        self.assertEqual(st, 400)

        bad_v3_kdf_str = dict(v3_notes)
        bad_v3_kdf_str["kdf"] = "argon2id"
        st, _, _ = self._request("POST", "/api/sync/v2/versions", body=bad_v3_kdf_str, headers=headers)
        self.assertEqual(st, 400)

    def test_lazy_index_reconstruction_and_legacy_root_token_compatibility(self) -> None:
        vid = "7" * 64
        tok = "8" * 64
        headers = {"X-ZT-Vault-Id": vid, "X-ZT-Auth-Token": tok}

        # 模拟现网存量 v3 金库目录：仅有根目录 legacy .token 与 3 个 v_*.json，无 index.json 和 vault.token
        vault_dir = os.path.join(relay.STORAGE_DIR, f"auth_{vid}")
        os.makedirs(vault_dir, exist_ok=True)
        root_token_path = os.path.join(relay.STORAGE_DIR, f"auth_{vid}.token")
        with open(root_token_path, "w", encoding="utf-8") as f:
            f.write(relay.sha256_hex(f"ZT_SERVER_TOKEN_HASH_V1:{tok}"))

        legacy_vids = [
            "v_20261110_100000_001",
            "v_20261111_100000_002",
            "v_20261112_100000_003",
        ]
        for idx, lvid in enumerate(legacy_vids, start=1):
            with open(os.path.join(vault_dir, f"{lvid}.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "versionId": lvid,
                        "serverTime": 1700000000000 + idx,
                        "clientTime": 1700000000000 + idx,
                        "packet": {"ciphertext": f"old-{idx}", "salt": "s"},
                    },
                    f,
                    indent=2,
                )

        index_path = os.path.join(vault_dir, "index.json")
        self.assertFalse(os.path.exists(index_path))

        # 首次 list 自动通过 legacy root .token 鉴权并惰性生成 index.json (0600)
        st, _, listed = self._request("GET", "/api/sync/v2/versions?limit=10", headers=headers)
        self.assertEqual(st, 200)
        self.assertEqual(listed["totalVersions"], 3)
        self.assertEqual([v["versionId"] for v in listed["versions"]], list(reversed(legacy_vids)))
        self.assertTrue(os.path.exists(index_path))
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(index_path).st_mode), 0o600)
        # 确认存量根目录 .token 未被删除
        self.assertTrue(os.path.exists(root_token_path))

        # 继续推送新版本后，新版本出现在 index.json 顶部
        st, _, pushed = self._request(
            "POST",
            "/api/sync/v2/versions",
            body=self._make_v3_packet(seq=4),
            headers=headers,
        )
        self.assertEqual(st, 200)
        self.assertEqual(pushed["totalVersions"], 4)

        st, _, listed2 = self._request("GET", "/api/sync/v2/versions?limit=10", headers=headers)
        self.assertEqual(st, 200)
        self.assertEqual(listed2["totalVersions"], 4)
        self.assertEqual(listed2["versions"][0]["versionId"], pushed["versionId"])

    def test_index_reconciles_partial_files_and_interrupted_updates(self) -> None:
        headers = {"X-ZT-Vault-Id": "e" * 64, "X-ZT-Auth-Token": "f" * 64}
        path = "/api/sync/v2/versions"
        versions = []
        for seq in (1, 2, 3):
            status, _, pushed = self._request("POST", path, body=self._make_v3_packet(seq=seq), headers=headers)
            self.assertEqual(200, status)
            versions.append(pushed["versionId"])

        folder = os.path.join(relay.STORAGE_DIR, "auth_" + headers["X-ZT-Vault-Id"])
        index = os.path.join(folder, "index.json")
        with open(os.path.join(folder, versions[-1] + ".json"), "w", encoding="utf-8") as file:
            file.write("{")
        status, _, listed = self._request("GET", path, headers=headers)
        self.assertEqual(200, status)
        self.assertEqual(versions[1::-1], [v["versionId"] for v in listed["versions"]])
        self.assertEqual(404, self._request("GET", path + "/" + versions[-1], headers=headers)[0])
        with open(index, "w", encoding="utf-8") as file:
            json.dump({"version": 1, "versions": [listed["versions"][0], None]}, file)
        os.remove(os.path.join(folder, versions[1] + ".json"))
        status, _, listed = self._request("GET", path, headers=headers)
        self.assertEqual(200, status)
        self.assertEqual([versions[0]], [v["versionId"] for v in listed["versions"]])

    def test_version_write_failure_preserves_prior_history(self) -> None:
        relay.MAX_VERSIONS = 1
        headers = {"X-ZT-Vault-Id": "e" * 64, "X-ZT-Auth-Token": "f" * 64}
        path = "/api/sync/v2/versions"
        status, _, first = self._request("POST", path, body=self._make_v3_packet(seq=1), headers=headers)
        self.assertEqual(200, status)
        original_write = relay._atomic_write_text

        def fail_version(filename, content):
            if os.path.basename(filename).startswith("v_"):
                raise OSError("simulated write failure")
            original_write(filename, content)

        with mock.patch.object(relay, "_atomic_write_text", side_effect=fail_version):
            status, _, _ = self._request("POST", path, body=self._make_v3_packet(seq=2), headers=headers)
            self.assertEqual(500, status)
        status, _, restored = self._request("GET", path + "/" + first["versionId"], headers=headers)
        self.assertEqual(200, status)
        self.assertEqual(first["versionId"], restored["versionId"])

    def test_max_vaults_and_max_vault_bytes_quotas(self) -> None:
        relay.MAX_VAULTS = 2
        tok = "9" * 64
        v1_hdr = {"X-ZT-Vault-Id": "1" * 64, "X-ZT-Auth-Token": tok}
        v2_hdr = {"X-ZT-Vault-Id": "2" * 64, "X-ZT-Auth-Token": tok}
        v3_hdr = {"X-ZT-Vault-Id": "3" * 64, "X-ZT-Auth-Token": tok}

        st, _, _ = self._request("POST", "/api/sync/v2/versions", body=self._make_v3_packet(seq=1), headers=v1_hdr)
        self.assertEqual(st, 200)
        st, _, _ = self._request("POST", "/api/sync/v2/versions", body=self._make_v3_packet(seq=1), headers=v2_hdr)
        self.assertEqual(st, 200)

        # 第 3 个新金库必须被 MAX_VAULTS 拒绝 (507)
        st, _, _ = self._request("POST", "/api/sync/v2/versions", body=self._make_v3_packet(seq=1), headers=v3_hdr)
        self.assertEqual(st, 507)

        # 但已存在的第 1 个金库继续写入绝不可被阻断！
        st, _, _ = self._request("POST", "/api/sync/v2/versions", body=self._make_v3_packet(seq=2), headers=v1_hdr)
        self.assertEqual(st, 200)

        # 测试单金库字节容量配额 MAX_VAULT_BYTES
        relay.MAX_VAULT_BYTES = 1024
        large_pkt = self._make_v3_packet(seq=3)
        large_pkt["ciphertext"] = "A" * 1200
        st, _, _ = self._request("POST", "/api/sync/v2/versions", body=large_pkt, headers=v1_hdr)
        self.assertEqual(st, 507)

    def test_strict_permissions_and_internal_error_sanitization(self) -> None:
        vid = "5" * 64
        tok = "6" * 64
        headers = {"X-ZT-Vault-Id": vid, "X-ZT-Auth-Token": tok}

        st, _, pushed = self._request(
            "POST",
            "/api/sync/v2/versions",
            body=self._make_v3_packet(seq=1),
            headers=headers,
        )
        self.assertEqual(st, 200)
        v_id = pushed["versionId"]

        vault_dir = os.path.join(relay.STORAGE_DIR, f"auth_{vid}")
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(vault_dir).st_mode), 0o700)
        for fname in ("vault.token", "index.json", f"{v_id}.json"):
            fpath = os.path.join(vault_dir, fname)
            self.assertTrue(os.path.exists(fpath), f"Expected {fpath} to exist")
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(fpath).st_mode), 0o600)

        latest_file = os.path.join(relay.STORAGE_DIR, f"auth_{vid}.json")
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(latest_file).st_mode), 0o600)
        # 确认写入的是紧凑 JSON（无缩进换行）
        with open(latest_file, "r", encoding="utf-8") as f:
            self.assertNotIn("\n", f.read())

        # 模拟内部存储异常，确认 HTTP 500 绝不泄露内部错误文本/路径
        with mock.patch.object(
            relay,
            "rotate_and_atomic_write_json",
            side_effect=RuntimeError("LEAK_SENSITIVE_PATH_/opt/secret_key"),
        ):
            st, _, err_body = self._request(
                "POST",
                "/api/sync/push",
                body=self._make_v3_packet(seq=2),
                headers=headers,
            )
            self.assertEqual(st, 500)
            self.assertEqual(err_body.get("error"), "Internal server error")
            self.assertNotIn("LEAK_SENSITIVE_PATH", json.dumps(err_body))

    def test_versioned_v2_push_list_get_concurrency_and_ring_pruning(self) -> None:
        vid = "c" * 64
        tok = "5" * 64
        headers = {"X-ZT-Vault-Id": vid, "X-ZT-Auth-Token": tok}

        # 未初始化版本库 list 返回空数组 200；直接拉具体版本 404
        status, _, empty_list = self._request("GET", "/api/sync/v2/notes/versions", headers=headers)
        self.assertEqual(status, 200)
        self.assertEqual(empty_list["totalVersions"], 0)

        # 非法版本 ID 返回 400
        status, _, _ = self._request("GET", "/api/sync/v2/notes/versions/.._evil", headers=headers)
        self.assertEqual(status, 400)

        # 限制 MAX_VERSIONS=3 测试高并发推包 + 环形淘汰
        relay.MAX_VERSIONS = 3

        def push_one(idx: int):
            return self._request(
                "POST",
                "/api/sync/v2/notes/versions",
                body={"payload": f"snap-{idx}", "checksum": f"chk-{idx}", "timestamp": 1700000000 + idx},
                headers=headers,
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(push_one, range(5)))

        version_ids = []
        for st, _, data in results:
            self.assertEqual(st, 200)
            version_ids.append(data["versionId"])
        self.assertEqual(len(set(version_ids)), 5)

        status, _, listed = self._request("GET", "/api/sync/v2/notes/versions?limit=10", headers=headers)
        self.assertEqual(status, 200)
        self.assertEqual(listed["totalVersions"], 3)
        self.assertEqual(len(listed["versions"]), 3)

        newest_vid = listed["versions"][0]["versionId"]
        status, _, fetched = self._request("GET", f"/api/sync/v2/notes/versions/{newest_vid}", headers=headers)
        self.assertEqual(status, 200)
        self.assertEqual(fetched["versionId"], newest_vid)
        self.assertTrue(fetched["packet"]["payload"].startswith("snap-"))

    def test_cross_vault_concurrency_no_ab_ba_deadlock(self) -> None:
        import concurrent.futures

        vault_count = 6
        vaults = [(f"{i:064x}", f"{i + 10:064x}") for i in range(vault_count)]
        for idx, (vid, tok) in enumerate(vaults):
            pkt = self._make_v3_packet(seq=1)
            pkt["deviceId"] = f"init-{idx}"
            st, _, _ = self._request(
                "POST",
                "/api/sync/push",
                body=pkt,
                headers={"X-ZT-Vault-Id": vid, "X-ZT-Auth-Token": tok},
            )
            self.assertEqual(st, 200)

        def worker(op_idx: int) -> int:
            vid, tok = vaults[op_idx % vault_count]
            hdrs = {"X-ZT-Vault-Id": vid, "X-ZT-Auth-Token": tok}
            mode = op_idx % 3
            if mode == 0:
                p = self._make_v3_packet(seq=op_idx + 2)
                p["deviceId"] = f"push-{op_idx}"
                st, _, _ = self._request(
                    "POST",
                    "/api/sync/push",
                    body=p,
                    headers=hdrs,
                )
            elif mode == 1:
                st, _, _ = self._request("GET", "/api/sync/pull", headers=hdrs)
            else:
                p = self._make_v3_packet(seq=op_idx + 2)
                p["deviceId"] = f"ver-{op_idx}"
                st, _, _ = self._request(
                    "POST",
                    "/api/sync/v2/notes/versions",
                    body=p,
                    headers=hdrs,
                )
            return st

        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            futures = [pool.submit(worker, idx) for idx in range(36)]
            statuses = [f.result(timeout=8) for f in futures]
        self.assertEqual(statuses, [200] * 36)

    def test_xff_multi_header_right_to_left_and_x_real_ip_gating(self) -> None:
        import http.client

        vid = "d1" * 32
        tok = "e1" * 32
        st, _, _ = self._request(
            "POST",
            "/api/sync/push",
            body=self._make_v3_packet(seq=1),
            headers={"X-ZT-Vault-Id": vid, "X-ZT-Auth-Token": tok},
        )
        self.assertEqual(st, 200)

        relay.TRUSTED_PROXIES = {"127.0.0.1", "10.0.0.2"}
        relay.TRUST_X_REAL_IP = False
        real_attacker = "198.51.100.71"
        spoofed_left = "8.8.8.8"
        bad_tok = "00" * 32

        def post_raw_headers(hdr_pairs: list) -> int:
            payload = json.dumps(self._make_v3_packet(seq=2)).encode("utf-8")
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            try:
                conn.putrequest("POST", "/api/sync/push")
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Content-Length", str(len(payload)))
                conn.putheader("X-ZT-Vault-Id", vid)
                conn.putheader("X-ZT-Auth-Token", bad_tok)
                for k, v in hdr_pairs:
                    conn.putheader(k, v)
                conn.endheaders()
                conn.send(payload)
                resp = conn.getresponse()
                resp.read()
                return resp.status
            finally:
                conn.close()

        multi_xff = [
            ("X-Forwarded-For", spoofed_left),
            ("X-Forwarded-For", f"{real_attacker}, 10.0.0.2"),
        ]
        hit_429 = False
        for _ in range(30):
            if post_raw_headers(multi_xff) == 429:
                hit_429 = True
                break
        self.assertTrue(hit_429, "Multi-header right-to-left XFF must rate-limit real_attacker")

        # Spoofed X-Real-IP alone when TRUST_X_REAL_IP=False must not hit real_attacker's locked bucket
        status_xreal_disabled = post_raw_headers([("X-Real-IP", real_attacker)])
        self.assertEqual(status_xreal_disabled, 403)

        # When TRUST_X_REAL_IP=True and XFF has no valid client IP, X-Real-IP maps to locked real_attacker
        relay.TRUST_X_REAL_IP = True
        status_xreal_enabled = post_raw_headers(
            [("X-Forwarded-For", "invalid-ip"), ("X-Real-IP", real_attacker)]
        )
        self.assertEqual(status_xreal_enabled, 429)

    def test_dummy_vault_id_ip_global_rate_limit_prevents_eviction_bypass(self) -> None:
        vid_target = "a2" * 32
        tok_target = "b2" * 32
        relay.TRUSTED_PROXIES = {"127.0.0.1"}

        st, _, _ = self._request(
            "POST",
            "/api/sync/push",
            body=self._make_v3_packet(seq=1),
            headers={"X-ZT-Vault-Id": vid_target, "X-ZT-Auth-Token": tok_target},
        )
        self.assertEqual(st, 200)

        # Initialize 20 distinct vaults from a setup IP so wrong tokens trigger real 403 auth failures
        setup_vaults = [(f"{100 + i:064x}", f"{200 + i:064x}") for i in range(20)]
        for vid_s, tok_s in setup_vaults:
            s_code, _, _ = self._request(
                "POST",
                "/api/sync/push",
                body=self._make_v3_packet(seq=1),
                headers={
                    "X-ZT-Vault-Id": vid_s,
                    "X-ZT-Auth-Token": tok_s,
                    "X-Forwarded-For": "203.0.113.1",
                },
            )
            self.assertEqual(s_code, 200)

        attacker_ip = "198.51.100.88"
        global_blocked = False
        # Spread <=4 failures per vault across 20 vaults (<=80 total) so no single vault triggers per-vault lockout first
        for round_idx in range(5):
            for vid_s, _ in setup_vaults:
                s_code, _, _ = self._request(
                    "POST",
                    "/api/sync/push",
                    body=self._make_v3_packet(seq=2),
                    headers={
                        "X-ZT-Vault-Id": vid_s,
                        "X-ZT-Auth-Token": "ff" * 32,
                        "X-Forwarded-For": attacker_ip,
                    },
                )
                if s_code == 429:
                    global_blocked = True
                    break
            if global_blocked:
                break
        self.assertTrue(global_blocked, "Global per-IP tracker should block distributed dummy-vault spray")

        # Attacker IP is now blocked even on an untouched vault with valid credentials
        st_blocked, _, _ = self._request(
            "POST",
            "/api/sync/push",
            body=self._make_v3_packet(seq=2),
            headers={
                "X-ZT-Vault-Id": vid_target,
                "X-ZT-Auth-Token": tok_target,
                "X-Forwarded-For": attacker_ip,
            },
        )
        self.assertEqual(st_blocked, 429)

        # Benign IP remains unaffected on target vault
        st_ok, _, _ = self._request(
            "GET",
            "/api/sync/pull",
            headers={
                "X-ZT-Vault-Id": vid_target,
                "X-ZT-Auth-Token": tok_target,
                "X-Forwarded-For": "203.0.113.99",
            },
        )
        self.assertEqual(st_ok, 200)

    def test_monotonic_version_id_client_time_validation_and_pull_parity(self) -> None:
        vid = "c3" * 32
        tok = "d3" * 32
        hdrs = {"X-ZT-Vault-Id": vid, "X-ZT-Auth-Token": tok}

        # Reject bool / negative clientTime
        for bad_time in (True, -1):
            pkt = self._make_v3_packet(seq=1)
            pkt["clientTime"] = bad_time
            st_bad, _, _ = self._request("POST", "/api/sync/v2/notes/versions", body=pkt, headers=hdrs)
            self.assertEqual(st_bad, 400)

        vids = []
        for idx in range(1, 7):
            pkt = self._make_v3_packet(seq=idx)
            pkt["deviceId"] = f"mono-{idx}"
            st, _, data = self._request("POST", "/api/sync/v2/notes/versions", body=pkt, headers=hdrs)
            self.assertEqual(st, 200)
            vids.append(data["versionId"])
        self.assertEqual(len(set(vids)), 6)

        st_list, _, listed = self._request("GET", "/api/sync/v2/notes/versions", headers=hdrs)
        self.assertEqual(st_list, 200)
        listed_vids = [v["versionId"] for v in listed["versions"]]
        self.assertEqual(listed_vids, list(reversed(vids)))

        # Verify /push + /pull parity
        push_pkt = self._make_v3_packet(seq=99)
        push_pkt["deviceId"] = "parity-check"
        st_push, _, _ = self._request("POST", "/api/sync/push", body=push_pkt, headers=hdrs)
        self.assertEqual(st_push, 200)
        st_pull, _, pulled = self._request("GET", "/api/sync/pull", headers=hdrs)
        self.assertEqual(st_pull, 200)
        self.assertEqual(pulled.get("packet", {}).get("deviceId"), "parity-check")
        self.assertEqual(pulled.get("packet", {}).get("seq"), 99)

    def test_quota_pruning_before_507_and_push_backup_quota_and_0600_mode(self) -> None:
        import glob
        import os
        import stat

        relay.MAX_VAULTS = 4
        relay.MAX_VERSIONS = 2
        relay.MAX_VAULT_BYTES = 16 * 1024

        def make_sized_pkt(seq_val: int, pad: str) -> dict:
            p = self._make_v3_packet(seq=seq_val)
            p["ciphertext"] = pad
            return p

        # Single packet exceeding MAX_VAULT_BYTES is rejected pre-bind without consuming MAX_VAULTS slot
        huge_pkt = make_sized_pkt(1, "X" * (17 * 1024))
        st_huge, _, _ = self._request(
            "POST",
            "/api/sync/v2/notes/versions",
            body=huge_pkt,
            headers={"X-ZT-Vault-Id": "f1" * 32, "X-ZT-Auth-Token": "01" * 32},
        )
        self.assertEqual(st_huge, 507)

        # Ring pruning + .bak cleanup must run BEFORE 507 so rolling 2 x 3.6KB versions never blocks v3/v4 inside 16KB quota
        vid = "f2" * 32
        hdrs = {"X-ZT-Vault-Id": vid, "X-ZT-Auth-Token": "02" * 32}
        for seq_num in range(1, 5):
            pkt = make_sized_pkt(seq_num, f"{seq_num}-" + ("A" * 3500))
            st, _, _ = self._request("POST", "/api/sync/v2/notes/versions", body=pkt, headers=hdrs)
            self.assertEqual(st, 200, f"Version {seq_num} should succeed after ring pruning")

        # /push backup (.bak.1) counts toward root vault quota AND keeps POSIX 0o600 permissions
        relay.MAX_VAULT_BYTES = 7 * 1024
        vid_push = "f3" * 32
        hdrs_push = {"X-ZT-Vault-Id": vid_push, "X-ZT-Auth-Token": "03" * 32}
        self.assertEqual(
            self._request("POST", "/api/sync/push", body=make_sized_pkt(1, "B" * 3000), headers=hdrs_push)[0],
            200,
        )
        self.assertEqual(
            self._request("POST", "/api/sync/push", body=make_sized_pkt(2, "C" * 3000), headers=hdrs_push)[0],
            200,
        )
        bak_files = glob.glob(os.path.join(self.tmpdir.name, "**", "*.bak.1"), recursive=True)
        self.assertTrue(len(bak_files) >= 1, ".bak.1 must be created on second /push")
        if os.name == "posix":
            for bf in bak_files:
                self.assertEqual(stat.S_IMODE(os.stat(bf).st_mode), 0o600)

        # A 5KB packet is < 7KB alone, but combined with existing ~3.2KB .json (rotated to .bak.1) exceeds 7KB -> 507
        st_over, _, _ = self._request(
            "POST",
            "/api/sync/push",
            body=make_sized_pkt(3, "D" * 5000),
            headers=hdrs_push,
        )
        self.assertEqual(st_over, 507)

    def test_http_framing_rejection_json_errors_and_server_header(self) -> None:
        import socket

        def raw_exchange(raw_req: bytes) -> tuple:
            with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
                sock.sendall(raw_req)
                chunks = []
                while True:
                    data = sock.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
            raw_resp = b"".join(chunks).decode("utf-8", errors="replace")
            head, _, body = raw_resp.partition("\r\n\r\n")
            return head, body

        # Transfer-Encoding rejected with 400 JSON
        h_te, b_te = raw_exchange(
            b"POST /api/sync/push HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"
        )
        self.assertIn("400", h_te.splitlines()[0])
        self.assertIn("ZeroTrust-Relay", h_te)
        self.assertNotIn("Python/", h_te)
        self.assertIn("error", json.loads(b_te))

        # Duplicate Content-Length rejected with 400 JSON
        h_dup, b_dup = raw_exchange(
            b"POST /api/sync/push HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
        )
        self.assertIn("400", h_dup.splitlines()[0])
        self.assertIn("error", json.loads(b_dup))

        # Missing Content-Length rejected with 411 JSON
        h_411, b_411 = raw_exchange(
            b"POST /api/sync/push HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        self.assertIn("411", h_411.splitlines()[0])
        self.assertIn("error", json.loads(b_411))

        # Unsupported method uses JSON send_error without Python version leak
        h_501, b_501 = raw_exchange(
            b"TRACE /api/sync/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        self.assertIn("501", h_501.splitlines()[0])
        self.assertIn("ZeroTrust-Relay", h_501)
        self.assertNotIn("Python/", h_501)
        self.assertTrue(b_501.strip().startswith("{"))

    def test_http11_keepalive_reuse_multiple_requests(self) -> None:
        import http.client

        vid = "e9" * 32
        tok = "a9" * 32
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            # 1. GET health on persistent socket
            conn.request("GET", "/api/sync/health")
            r1 = conn.getresponse()
            d1 = json.loads(r1.read().decode("utf-8"))
            self.assertEqual(r1.status, 200)
            self.assertEqual(d1.get("version"), 4)

            # 2. POST v2 push on SAME TCP connection
            body_ok = json.dumps(self._make_v3_packet(namespace="secure-notes", seq=1)).encode("utf-8")
            conn.request(
                "POST",
                "/api/sync/v2/notes/versions",
                body=body_ok,
                headers={"Content-Type": "application/json", "X-ZT-Vault-Id": vid, "X-ZT-Auth-Token": tok},
            )
            r2 = conn.getresponse()
            d2 = json.loads(r2.read().decode("utf-8"))
            self.assertEqual(r2.status, 200)
            self.assertIn("versionId", d2)

            # 3. GET list on SAME TCP connection
            conn.request("GET", "/api/sync/v2/notes/versions", headers={"X-ZT-Vault-Id": vid, "X-ZT-Auth-Token": tok})
            r3 = conn.getresponse()
            d3 = json.loads(r3.read().decode("utf-8"))
            self.assertEqual(r3.status, 200)
            self.assertEqual(d3.get("totalVersions"), 1)

            # 4. Non-closing 400 error on SAME TCP connection followed by another 200 health
            bad_pkt = self._make_v3_packet(namespace="secure-notes", seq=2)
            bad_pkt["clientTime"] = -1
            conn.request(
                "POST",
                "/api/sync/v2/notes/versions",
                body=json.dumps(bad_pkt).encode("utf-8"),
                headers={"Content-Type": "application/json", "X-ZT-Vault-Id": vid, "X-ZT-Auth-Token": tok},
            )
            r4 = conn.getresponse()
            _ = r4.read()
            self.assertEqual(r4.status, 400)

            conn.request("GET", "/api/sync/notes/health")
            r5 = conn.getresponse()
            d5 = json.loads(r5.read().decode("utf-8"))
            self.assertEqual(r5.status, 200)
            self.assertEqual(d5.get("version"), 4)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
