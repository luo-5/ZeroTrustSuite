"""Local, standard-library checks of the service, proxy and container contracts."""

import configparser
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

import tokyo_sync_relay as relay


SERVER = Path(__file__).resolve().parent
DEPLOY = SERVER / "deploy"
VOLUME = "/var/lib/zerotrust-relay"


def template(name: str) -> str:
    return (DEPLOY / name).read_text(encoding="utf-8")


def dockerfile() -> list[str]:
    lines = template("Dockerfile").replace("\\\n", " ").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


class DeploymentTests(unittest.TestCase):
    def test_image_is_non_root_and_context_is_restricted(self):
        lines = dockerfile()
        self.assertEqual(lines[0], "FROM python:3.12-slim")
        self.assertIn("USER relay:relay", lines)
        self.assertIn("EXPOSE 8088", lines)
        self.assertEqual([x for x in lines if x.startswith(("COPY ", "ADD "))],
                         ["COPY tokyo_sync_relay.py ./"])
        self.assertIn("**", (SERVER / ".dockerignore").read_text().splitlines())
        self.assertIn('install -d -o relay -g relay -m 0700 "$ZT_STORAGE_DIR"', " ".join(lines))
        self.assertIn("ZT_REQUIRE_ADMISSION_KEY=1", " ".join(lines))
        self.assertNotIn("pip install", " ".join(lines))
        self.assertIn(f'VOLUME ["{VOLUME}"]', lines)
        self.assertEqual(json.loads(lines[-1].removeprefix("CMD ")),
                         ["python", "-I", "-B", "-u", "tokyo_sync_relay.py"])
        self.assertTrue((SERVER / "tokyo_sync_relay.py").is_file())

    def test_docker_healthcheck_runs_unmodified_except_for_loopback_port(self):
        check, = [line for line in dockerfile() if line.startswith("HEALTHCHECK ")]
        command = json.loads(check.split(" CMD ", 1)[1])
        self.assertEqual(command[:4], ["python", "-I", "-B", "-c"])
        self.assertIn("/api/sync/health", command[4])
        self.assertIn("'127.0.0.1',8088,", command[4])
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(relay, "STORAGE_DIR", folder):
            with relay.ThreadingBlindRelayServer(("127.0.0.1", 0), relay.BlindRelayHandler, max_workers=2) as server:
                worker = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
                worker.start()
                try:
                    script = command[4].replace(",8088,", f",{server.server_port},")
                    subprocess.run([sys.executable, *command[1:4], script], check=True, timeout=8)
                    self.assertEqual(list(Path(folder).iterdir()), [])
                finally:
                    server.shutdown()
                    worker.join(timeout=2)

    def test_compose_routes_only_loopback_and_persists_the_image_volume(self):
        compose = template("docker-compose.yml")
        self.assertNotIn("\t", compose)
        self.assertEqual(re.findall(r'(?m)^      - "([^"]*8088[^"]*)"$', compose),
                         ["127.0.0.1:8088:8088"])
        for setting in ("context: ..", "dockerfile: deploy/Dockerfile", "read_only: true",
                        '"no-new-privileges:true"', "cap_drop:\n      - ALL",
                        f"ZT_STORAGE_DIR: {VOLUME}", f"- relay-data:{VOLUME}",
                        "volumes:\n  relay-data:", "${ZT_RELAY_ADMISSION_KEY:?"):
            self.assertIn(setting, compose)
        for name in ("ZT_TRUSTED_PROXIES", "ZT_MAX_VAULTS", "ZT_MAX_VAULT_BYTES"):
            self.assertIn(name + ': "${' + name + ':-', compose)
        self.assertNotIn("privileged:", compose)

    def test_systemd_service_has_private_writable_state_and_fixed_listener(self):
        unit = configparser.ConfigParser(interpolation=None)
        unit.read_string(template("zerotrust-relay.service"))
        service = unit["Service"]
        for option in ("DynamicUser", "PrivateTmp", "NoNewPrivileges", "ProtectHome"):
            self.assertTrue(service.getboolean(option))
        self.assertEqual(service["ProtectSystem"], "strict")
        self.assertEqual(service["StateDirectoryMode"], "0700")
        self.assertEqual("/var/lib/" + service["StateDirectory"], VOLUME)
        self.assertEqual(service["UMask"], "0077")
        for value in (f"ZT_STORAGE_DIR={VOLUME}", "ZT_BIND_HOST=127.0.0.1", "ZT_PORT=8088",
                      "ZT_REQUIRE_ADMISSION_KEY=1"):
            self.assertIn(value, service["Environment"].split())
        self.assertNotIn("ZT_RELAY_ADMISSION_KEY=", service["Environment"])
        self.assertTrue(service["ExecStart"].endswith("/tokyo_sync_relay.py"))

    def test_proxy_limits_tls_host_headers_and_path(self):
        conf = template("nginx-relay.conf.example")
        self.assertEqual(conf.count("{"), conf.count("}"))
        lines = {line.strip() for line in conf.splitlines()}
        for line in lines:
            if line and line[0] != "#":
                self.assertTrue(line.endswith(("{", "}", ";")), line)
        for directive in ("server_name relay.example.com;", "ssl_protocols TLSv1.3;",
                          "client_max_body_size 16m;", "proxy_http_version 1.1;",
                          "proxy_pass http://127.0.0.1:8088;", "location ^~ /api/sync/ {",
                          "proxy_set_header X-Real-IP $remote_addr;",
                          "proxy_set_header X-Forwarded-For $remote_addr;",
                          "add_header Cache-Control no-store always;"):
            self.assertIn(directive, lines)
        self.assertNotIn("$http_x_forwarded_for", conf)
        self.assertIn("Strict-Transport-Security", conf)

    def test_startup_requires_provisioning_and_a_private_writable_volume(self):
        with tempfile.TemporaryDirectory() as base:
            folder = Path(base) / "data"
            with mock.patch.object(relay, "STORAGE_DIR", str(folder)), \
                    mock.patch.dict(os.environ, ZT_REQUIRE_ADMISSION_KEY="1"):
                with mock.patch.object(relay, "RELAY_ADMISSION_KEY", ""):
                    with self.assertRaises(ValueError):
                        relay.prepare_storage()
                    self.assertFalse(folder.exists())
                with mock.patch.object(relay, "RELAY_ADMISSION_KEY", secrets.token_hex(32)):
                    folder.mkdir(mode=0o755)
                    relay.prepare_storage()
                    if os.name == "posix":
                        self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
                    self.assertEqual(list(folder.iterdir()), [])
                    with mock.patch("tempfile.TemporaryFile", side_effect=PermissionError):
                        with self.assertRaises(PermissionError):
                            relay.prepare_storage()
