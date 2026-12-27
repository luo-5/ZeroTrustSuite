"""Android source is the single source of truth for Wave 0 fixture values."""
from __future__ import annotations

import base64
from contextlib import nullcontext, redirect_stderr, redirect_stdout
import hashlib
import http.client
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))
sys.path.insert(0, str(ROOT / "tools"))
import tokyo_sync_relay as relay
import zt_recovery_cli as cli


def kotlin(module, source):
    return next((ROOT / module / "src" / "test").rglob(source + ".kt")).read_text(encoding="utf-8")


def literals(text, name):
    return re.findall(r'\bval ' + name + r'\s*=\s*"([^"]+)"', text)


def raw_strings(text, name):
    return re.findall(r'\bval ' + name + r'\s*=\s*"""(.*?)"""', text, re.S)


AUTH = kotlin("authenticator", "GoldenAuthCompatibilityTest")
NOTES = kotlin("secure-notes", "GoldenNotesCompatibilityTest")
V3 = kotlin("core-sync", "ZeroTrustEnvelopeV3Test")
FROZEN = (ROOT / "core-sync/src/test/resources/golden_auth_v3.json").read_bytes()
V3_KEY = literals(V3, "key")[0]
V3_PLAIN = raw_strings(V3, "plaintext")[0].encode()


def auth_fixture(index):
    obj = dict(magic=cli.LEGACY_AUTH, version=index + 1, salt=literals(AUTH, "fixedSaltB64")[index],
               ciphertext=literals(AUTH, "fixedCipherB64")[index])
    if index == 0:
        obj["deletedTombstones"] = ["sha256:deadbeef"]
    return json.dumps(obj).encode(), literals(AUTH, "password")[index], raw_strings(AUTH, "innerPlainJson")[index].encode()


def note_fixture(index):
    obj = dict(version=1, payload=literals(NOTES, "expectedPayloadB64")[index],
               checksum=literals(NOTES, "expectedChecksum")[index])
    return json.dumps(obj).encode(), literals(NOTES, "keyChars")[index], raw_strings(NOTES, "innerPlainJson")[index].encode()


def armor(body):
    label = b"ZEROTRUST ENCRYPTED BACKUP"
    return b"-----BEGIN " + label + b"-----\r\nVersion: fixture\r\n\r\n" + body + b"\r\n-----END " + label + b"-----"


def run_cli(argv, *passwords):
    out, err = StringIO(), StringIO()
    with mock.patch.object(cli.getpass, "getpass", side_effect=passwords) as prompt:
        with redirect_stderr(err), redirect_stdout(out):
            rc = cli.main([str(arg) for arg in argv])
    return rc, out.getvalue(), err.getvalue(), prompt.call_count


class TestRecoveryInterop(unittest.TestCase):
    def check_vector(self, ns, data, password, expected):
        secret = bytearray(password, "utf-8")
        try:
            with cli.open_backup(data, secret, ns) as (actual_ns, clear):
                self.assertEqual(ns, actual_ns)
                self.assertEqual(expected, clear)
                self.assertTrue(cli.records(ns, clear))
            self.assertTrue(clear and not any(clear))
        finally:
            cli.wipe(secret)

    def test_auth_v1_array_bytes_and_untrusted_tombstones(self):
        self.check_vector("auth", *auth_fixture(0))

    def test_auth_v2_hotp_counter_and_exact_inner_bytes(self):
        data, password, expected = auth_fixture(1)
        self.check_vector("auth", data, password, expected)
        self.assertEqual(42, json.loads(expected)["accounts"][1]["counter"])

    def test_notes_v1_raw_array(self):
        self.check_vector("notes", *note_fixture(0))

    def test_notes_v1_armored_inner_object_matches_core_sync_fixture(self):
        data, password, expected = note_fixture(1)
        self.assertEqual(literals(V3, "notesPayloadB64")[0], json.loads(data)["payload"])
        self.assertEqual(literals(V3, "notesChecksum")[0], json.loads(data)["checksum"])
        self.check_vector("notes", armor(data), password, expected)

    def test_android_v3_exact_bytes_raw_and_armored(self):
        self.check_vector("auth", FROZEN, V3_KEY, V3_PLAIN)
        self.check_vector("auth", armor(FROZEN), V3_KEY, V3_PLAIN)

    def test_domain_headers_match_jvm_outputs_in_both_namespaces(self):
        # Commit only checksums of the four synthetic results printed by SyncKeyStore.
        expected = [
            "b4ccad08a281137fa98d7f16c829b9ca71558a8e848780a661576c2f548ee3c2",
            "a5a448815d96aecddfa14043b61ea72c0d10550146e806f2bd7603bc9723f4df",
            "3a84208c72b918a8407f212bb17ffdb94b6ad5f1acaf413d92121d26070397d5",
            "17aef4aa9d5e8f9410a5c66b7bca8947648c2baa037a560e1e963b91f3a1a7f5",
        ]
        key, actual = bytearray(V3_KEY, "utf-8"), []
        try:
            for ns in ("auth", "notes"):
                headers = cli.relay_headers(key, ns)
                for name in ("X-ZT-Vault-Id", "X-ZT-Auth-Token"):
                    actual.append(hashlib.sha256(headers[name].encode()).hexdigest())
            self.assertEqual(expected, actual)
        finally:
            cli.wipe(key)

    def test_rejects_wrong_namespace_or_bad_kdf_before_derivation(self):
        with mock.patch.object(cli, "hash_secret_raw") as derive:
            for ns, field, value in [
                ("notes", "seq", 7), ("auth", "seq", "7"), ("auth", "seq", True),
                ("auth", "kdf", dict(alg="argon2id", m=131072, t=8, p=4)),
                ("auth", "kdf", dict(alg="argon2id", m=1024, t=1, p=0)),
                ("auth", "deviceId", "x" * 129), ("auth", "prevHash", "x"),
            ]:
                packet = json.loads(FROZEN)
                packet[field] = value
                with self.assertRaises(cli.RecoveryError), cli.open_backup(json.dumps(packet).encode(), b"test", ns):
                    self.fail("must reject invalid metadata")
            derive.assert_not_called()

    def test_failed_authentication_releases_no_plaintext(self):
        packet = json.loads(FROZEN)
        packet["seq"] += 1
        with self.assertRaises(cli.RecoveryError), cli.open_backup(json.dumps(packet).encode(), V3_KEY.encode()):
            self.fail("unauthenticated data")
        with self.assertRaises(cli.RecoveryError), cli.open_backup(FROZEN, os.urandom(32)):
            self.fail("unauthenticated data")

    def test_bad_legacy_checksum_and_armor_rejected(self):
        packet = json.loads(note_fixture(0)[0])
        packet["checksum"] = "0" * 64
        for data in (json.dumps(packet).encode(), armor(FROZEN) + b"bad", armor(FROZEN)[:-6],
                     b'{"magic":0,"magic":1}', b'{"a":' + b"[" * 32 + b"]" * 32 + b"}"):
            with self.assertRaises(cli.RecoveryError), cli.open_backup(data, b"test"):
                self.fail("invalid data")

    def test_totp_rfc6238_algorithms_and_period_boundary(self):
        for name, length, known in [("SHA1", 20, "94287082"), ("SHA256", 32, "46119246"),
                                    ("SHA512", 64, "90693936")]:
            seed = (b"1234567890" * 7)[:length]
            row = dict(algorithm="Hmac" + name, secretKey=base64.b32encode(seed).decode(), digits=8)
            code, left, upcoming = cli.totp(row, 59)
            self.assertEqual((known, 1), (code, left))
            self.assertEqual(upcoming, cli.totp(row, 60)[0])
            for digits in (6, 7, 8):
                row.update(period=45, digits=digits)
                self.assertIsNone(cli.totp(row, 84)[2])
                self.assertEqual(known[-digits:], cli.totp(row, 85)[0])
                self.assertEqual(cli.totp(row, 90)[0], cli.totp(row, 85)[2])

    def test_bounded_reader_and_safe_endpoint_validation(self):
        with mock.patch.object(cli, "MAX_BYTES", 3):
            self.assertEqual(b"abc", cli.bounded_read(BytesIO(b"abc")))
            with self.assertRaises(cli.RecoveryError):
                cli.bounded_read(BytesIO(b"abcd"))
        for url in ("http://relay.invalid", "https://u@relay.invalid", "https://relay.invalid?query",
                    "https://relay.invalid#anchor", "file:///"):
            with self.assertRaises(cli.RecoveryError):
                cli._endpoint(url)

    def test_missing_dependencies_produce_a_short_install_hint(self):
        run = subprocess.run([sys.executable, "-I", "-S", str(ROOT / "tools/zt_recovery_cli.py"),
                              "decrypt-backup", "unused"], text=True, encoding="utf-8",
                             capture_output=True)
        self.assertEqual(1, run.returncode)
        self.assertIn("requirements.txt", run.stderr)
        self.assertNotIn("Traceback", run.stderr)


NOTES_V3 = (ROOT / "core-sync/src/test/resources/golden_notes_v3.json").read_bytes()
NOTES_KEY = literals(NOTES, "keyChars")[0]


class TestCommands(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)

    def test_verified_summary_and_exclusive_json_output(self):
        source = self.directory / "fixture.ztbak"
        source.write_bytes(armor(FROZEN))
        argv = ["decrypt-backup", source, "--namespace", "auth"]
        result, out, err, prompts = run_cli(argv, V3_KEY)
        self.assertEqual((0, 1), (result, prompts))
        self.assertNotIn(V3_KEY, out + err)
        self.assertNotIn("alice", out + err)
        self.assertEqual([source], list(self.directory.iterdir()))
        argv += ["--out", self.directory / "opened"]
        self.assertEqual(0, run_cli(argv, V3_KEY)[0])
        target = self.directory / "opened" / "auth.json"
        self.assertEqual(V3_PLAIN, target.read_bytes())
        if os.name == "posix":
            self.assertEqual(0, target.stat().st_mode & 0o077)
        target.write_text("existing", encoding="utf-8")
        self.assertEqual(1, run_cli(argv, V3_KEY)[0])
        self.assertEqual("existing", target.read_text(encoding="utf-8"))

    def test_wrong_passphrase_creates_nothing_and_never_prints_secrets(self):
        source = self.directory / "fixture.ztbak"
        source.write_bytes(FROZEN)
        wrong = os.urandom(20).hex()
        target = self.directory / "output"
        rc, out, err, prompts = run_cli(["decrypt-backup", source, "--out", target], wrong)
        self.assertEqual((1, 1), (rc, prompts))
        self.assertNotIn(wrong, out + err)
        self.assertNotIn("alice", out + err)
        self.assertFalse(target.exists())

    def test_single_private_note_requires_additional_markdown_confirmation(self):
        source = self.directory / "fixture.ztnote"
        source.write_bytes(armor(NOTES_V3))
        output = self.directory / "plain"
        command = ["export-markdown", source, "--out", output]
        self.assertEqual(0, run_cli(command, NOTES_KEY)[0])
        self.assertFalse(output.exists())
        with mock.patch("builtins.input", return_value=""):
            self.assertEqual(1, run_cli(command + ["--include-locked"], NOTES_KEY)[0])
        self.assertFalse(output.exists())
        with mock.patch("builtins.input", return_value="EXPORT"):
            rc, out, err, _ = run_cli(command + ["--include-locked"], NOTES_KEY)
            self.assertEqual(0, rc)
            self.assertNotIn("恢复示例", out + err)
        markdown = (output / "note-0001.md").read_text(encoding="utf-8")
        self.assertIn("isLocked: true", markdown)
        self.assertIn("first\nsecond", markdown)
        title_line = next(line for line in markdown.splitlines() if line.startswith("title: "))
        self.assertEqual("恢复示例", json.loads(title_line[7:]))

    def test_expiry_skips_duplicate_rows_and_filters_plaintext_outputs(self):
        rows = [dict(id="expired", expiresAt=5000, content="temporary"),
                dict(id="expired", content="old duplicate"), dict(id="live", expiresAt=5001, content="visible")]
        clear = bytearray(json.dumps(dict(notes=rows, deleted_ids=["older"])), "utf-8")
        try:
            source = self.directory / "fixture"
            source.write_bytes(b"mock")
            with mock.patch.object(cli.time, "time", return_value=5), \
                    mock.patch.object(cli, "open_backup", return_value=nullcontext(("notes", clear))):
                self.assertEqual([rows[-1]], cli.records("notes", clear))
                self.assertEqual(1, cli.export_markdown(rows, self.directory))
                rc, out, err, _ = run_cli(["decrypt-backup", source, "--out", self.directory], NOTES_KEY)
                self.assertEqual(0, rc)
                self.assertNotIn("temporary", out + err)
            saved = json.loads((self.directory / "notes.json").read_bytes())
            self.assertEqual([rows[-1]], saved["notes"])
            self.assertEqual(["expired", "older"], saved["deleted_ids"])
            self.assertEqual(["expired"], saved["expired_ids"])
            self.assertIn("visible", (self.directory / "note-0001.md").read_text(encoding="utf-8"))
        finally:
            cli.wipe(clear)

    def test_legacy_array_expiry_and_declared_ids_apply_to_note_namespace_only(self):
        with mock.patch.object(cli.time, "time", return_value=2):
            old = [dict(id="n", expiresAt=2000)]
            self.assertEqual(([], []), cli._visible_payload("notes", json.dumps(old)))
            self.assertEqual((old, None), cli._visible_payload("auth", json.dumps(old)))
            saved = dict(notes=[dict(id="n")], deleted_ids=["n"], expired_ids=["n"])
            self.assertEqual([], cli.records("notes", json.dumps(saved)))
            with self.assertRaises(cli.RecoveryError):
                cli.records("notes", '[{"expiresAt":"unreadable"}]')

    def test_frontmatter_and_filenames_are_independent_of_untrusted_titles(self):
        title = "../name\n---\nextra"
        rows = [dict(title=title, isChecklist=True, checklistItems=[dict(isChecked=True, text="read")]),
                dict(title=title, content="write", tags=["a:b", "#"])]
        self.assertEqual(2, cli.export_markdown(rows, self.directory))
        self.assertEqual(["note-0001.md", "note-0002.md"], sorted(p.name for p in self.directory.iterdir()))
        body = (self.directory / "note-0001.md").read_text(encoding="utf-8")
        self.assertEqual(2, body.splitlines().count("---"))
        self.assertIn("- [x] read", body)

    def test_live_codes_do_not_print_seeds_or_hotp(self):
        data, password, clear = auth_fixture(1)
        source = self.directory / "fixture.ztbak"
        source.write_bytes(data)
        with mock.patch.object(cli.time, "time", return_value=59):
            rc, out, err, _ = run_cli(["totp", source], password)
        self.assertEqual(0, rc)
        self.assertEqual(1, len(out.splitlines()))
        self.assertIn("下一组", out)
        for row in json.loads(clear)["accounts"]:
            self.assertNotIn(row["secretKey"], out + err)

    def test_watch_exits_on_interrupt_and_skips_trashed_items(self):
        rows = json.loads(auth_fixture(0)[2])
        active = dict(rows[0], name="public\nname")
        trash = dict(rows[0], name="not-shown", isTrashed=True)
        out = StringIO()
        with redirect_stdout(out), mock.patch.object(out, "isatty", return_value=True):
            with mock.patch.object(cli.time, "sleep", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                cli.show_totp([active, trash], watch=True)
        self.assertNotIn("not-shown", out.getvalue())
        self.assertIn("public name", out.getvalue())

    def test_prompt_wipes_even_when_consumer_raises(self):
        with mock.patch.object(cli.getpass, "getpass", return_value="  输入测试  "):
            with self.assertRaises(RuntimeError):
                with cli.prompt("test") as value:
                    self.assertEqual("  输入测试  ", value.decode())
                    raise RuntimeError()
        self.assertFalse(any(value))


class TestLoopbackRelay(unittest.TestCase):
    def setUp(self):
        storage = tempfile.TemporaryDirectory()
        self.addCleanup(storage.cleanup)
        self.admission = os.urandom(20).hex()
        self.directory = Path(storage.name)
        config = mock.patch.multiple(
            relay, STORAGE_DIR=storage.name, ALLOW_LEGACY_UNSCOPED=False, RELAY_ADMISSION_KEY=self.admission,
            LEGACY_AUTH_VAULT_FILE=str(self.directory / "legacy-auth"),
            LEGACY_NOTES_VAULT_FILE=str(self.directory / "legacy-notes"),
            MAX_BODY_BYTES=cli.MAX_BYTES, MAX_VERSIONS=5, MAX_VAULTS=5,
        )
        config.start()
        self.addCleanup(config.stop)
        relay.reset_rate_limiter()
        self.addCleanup(relay.reset_rate_limiter)
        self.server = relay.ThreadingBlindRelayServer(("localhost", 0), relay.BlindRelayHandler, max_workers=4)
        self.port = self.server.server_address[1]
        self.base = f"http://localhost:{self.port}/api/sync"
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def upload(self, ns, key, data):
        path = "/api/sync/v2/notes/versions" if ns == "notes" else "/api/sync/v2/versions"
        conn = http.client.HTTPConnection("localhost", self.port, timeout=5)
        secret = bytearray(key, "utf-8")
        try:
            headers = cli.relay_headers(secret, ns, self.admission.encode())
            headers["Content-Type"] = "application/json"
            conn.request("POST", path, body=data, headers=headers)
            with conn.getresponse() as response:
                self.assertEqual(200, response.status)
                return json.loads(response.read())["versionId"]
        finally:
            cli.wipe(secret)
            conn.close()

    def test_both_apps_latest_list_and_selected_version(self):
        for ns, key, blob in [("auth", V3_KEY, FROZEN), ("notes", NOTES_KEY, NOTES_V3)]:
            version = self.upload(ns, key, blob)
            args = ["pull-relay", "--url", f"{self.base}/{ns}", "--namespace", ns, "--relay-key-prompt"]
            rc, output, err, count = run_cli(args + ["--list-versions"], key, self.admission)
            self.assertEqual((0, 2), (rc, count), err)
            self.assertIn(version, output)
            self.assertNotIn(self.admission, output + err)
            self.assertNotIn(key, output + err)
            for kind, options in [("latest", []), ("selected", ["--version", version])]:
                target = self.directory / f"{ns}-{kind}.ztbak"
                rc, output, err, _ = run_cli(args + options + ["--out", target], key, self.admission)
                self.assertEqual(0, rc, err)
                self.assertEqual(json.loads(blob), json.loads(target.read_bytes()))
                self.assertEqual(0, run_cli(["decrypt-backup", target, "--namespace", ns], key)[0])
                self.assertNotIn(key, output + err)

    def test_admission_and_missing_version_leave_no_files(self):
        self.upload("auth", V3_KEY, FROZEN)
        target = self.directory / "missing.ztbak"
        args = ["pull-relay", "--url", self.base, "--namespace", "auth", "--out", target]
        self.assertEqual(1, run_cli(args, V3_KEY)[0])
        missing = args + ["--relay-key-prompt", "--version", "v_20000101_000000_001"]
        self.assertEqual(1, run_cli(missing, V3_KEY, self.admission)[0])
        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
