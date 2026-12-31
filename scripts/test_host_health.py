import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import http.server
import ssl
import threading
import datetime as dt
import tempfile
import time
import unittest
from unittest.mock import patch

import host_health as health
import verified_backup as backup


class HostHealthTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.object(health.deploy, "ROOT", self.root))
        self.services = {service: dict(status="running", health="healthy") for service in health.deploy.SERVICES}
        stack.enter_context(patch.object(health.deploy, "diagnostics", return_value=self.services))
        self.volume = stack.enter_context(patch.object(health.deploy, "compose"))
        self.volume.return_value.stdout = b"10737418240 2147483648"
        disk = stack.enter_context(patch.object(health.shutil, "disk_usage"))
        disk.return_value.total, disk.return_value.free = 10 * 2**30, 2 * 2**30
        self.archive = self.root / "private-name.aegis"
        self.archive.write_bytes(b"EMBERBACKUP2\n" + b"x" * 380 + b"\n" + b"y" * 140 + b"\n")

    def report(self, *args, alerts=()):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rc = health.main(["--backup-dir", str(self.root), *args])
        self.assertNotIn("private-name", output.getvalue())
        self.assertEqual(rc, int(bool(alerts)))
        report = json.loads(output.getvalue())
        self.assertCountEqual(report["alerts"], alerts)
        return report["checks"]

    def test_boundary_and_both_thresholds(self):
        self.assertEqual(self.report()["update_manager"]["status"], "not_configured")
        disks = ["install_disk", "backup_disk", "volume_disk"]
        self.report("--min-free-percent", "21", alerts=disks)
        self.report("--min-free-mib", "2049", alerts=disks)
        self.volume.return_value.stdout = b"5 6"
        self.assertEqual(self.report(alerts=["volume_disk"])["volume_disk"]["status"], "unavailable")

    def test_backup_freshness_and_format(self):
        def status():
            return self.report(alerts=["backup"])["backup"]["status"]
        now = time.time()
        os.utime(self.archive, (now, now - 90000))
        self.assertEqual(status(), "stale")
        self.report("--max-backup-hours", "26")
        os.utime(self.archive, (now, now + 7200))
        self.assertEqual(status(), "future_timestamp")
        self.archive.write_bytes(b"EMBERBACKUP2\nabc")
        self.assertEqual(status(), "incomplete")
        self.archive.write_bytes(b"private-name")
        self.assertEqual(status(), "invalid_format")
        self.archive.unlink()
        self.assertEqual(status(), "missing")
        self.archive.mkdir()
        self.assertEqual(status(), "unsafe_entry")

    def test_probe_error_redaction_and_service_failure(self):
        self.services["frontend"]["health"] = "unhealthy"
        self.volume.side_effect = subprocess.TimeoutExpired("private-name", 10, output="private-name")
        self.report(alerts=["frontend", "volume_disk"])

    def test_webhook_https_retries_redaction_recovery_and_replay(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        import ipaddress
        now = dt.datetime.now(dt.timezone.utc)
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
                .not_valid_after(now + dt.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                               critical=False).sign(key, hashes.SHA256()))
        tls = self.root / "server.pem"
        tls.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        secret = self.root / "server.key"
        secret.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
        events = []
        responses = iter([503, 204, 302, 204, 204])

        class Receiver(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                events.append((self.headers["Idempotency-Key"], self.headers["Authorization"],
                               json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                self.send_response(next(responses))
                self.send_header("Location", "/unexpected")
                self.end_headers()

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls, secret)
        server = http.server.HTTPServer(("127.0.0.1", 0), Receiver)
        self.addCleanup(server.server_close)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        path = self.root / "route.json"
        path.write_text(json.dumps(dict(site="hq", token="private-name", ca_file=str(tls),
                                        url=f"https://127.0.0.1:{server.server_port}/private-name")))
        path.chmod(0o600)

        def check(status, expected):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), patch.object(health.time, "sleep"):
                rc = health.main(["--backup-dir", str(self.root), "--webhook-config", str(path)])
            self.assertEqual(rc, status)
            self.assertEqual(json.loads(buf.getvalue())["delivery"], expected)
            self.assertNotIn("private-name", buf.getvalue())
        check(0, "sent")
        check(0, "unchanged")
        self.services["backend"]["health"] = "unhealthy"
        check(2, "failed")
        self.assertEqual(len(events), 3)
        check(1, "sent")
        check(1, "unchanged")
        self.services["backend"]["health"] = "healthy"
        check(0, "sent")
        self.assertEqual([e["event"] for _,_,e in events], ["healthy","healthy","alert","alert","recovered"])
        for eid, auth, event in events:
            self.assertEqual(eid, event["id"])
            self.assertEqual(auth, "Bearer private-name")
            self.assertNotIn("private-name", json.dumps(event))
        self.assertEqual(events[0], events[1])
        self.assertEqual(events[2], events[3])
        for p in self.root.glob("delivery-*.json"):
            self.assertNotIn("private-name", p.read_text())

    def test_reject_insecure_destinations(self):
        for url in ["http://host/path", "https://a@host", "https://host/#x", "https://host:0"]:
            with self.assertRaises(ValueError):
                health.transmit({"url":url}, {"id":"test"})

    def test_rotate_only_owned_archives(self):
        files = [self.root / ("ember-site-20261231T12000%dZ-" % i + "a"*24 + ".aegis") for i in range(3)]
        for p in files:
            p.touch()
        backup.rotate(self.root, "ember-site-", files[2], 2)
        self.assertFalse(files[0].exists())
        self.assertTrue(all(p.exists() for p in [files[1],files[2],self.archive]))

    def test_systemd_scope_and_health(self):
        suffix = hashlib.sha256(os.fsencode(self.root)).hexdigest()[:12]
        with patch.object(os, "getuid", create=True, return_value=1100) as uid, \
                patch.object(subprocess, "run") as run:
            run.return_value.stdout = b"ActiveState=failed\nSubState=dead\nUnitFileState=enabled"
            checks = self.report("--require-manager", alerts=["update_manager"])
            self.assertEqual(checks["update_manager"]["status"], "inactive")
            self.assertEqual(run.call_args.args[0][:4],
                             ["systemctl", "--user", "show", f"emberwatch-manager-{suffix}.service"])
            (self.root / ".ember-upgrades" / "host").mkdir(parents=True)
            uid.return_value = 0
            run.return_value.stdout = b"ActiveState=active\nSubState=running\nUnitFileState=disabled"
            self.assertEqual(self.report(alerts=["update_manager"])["update_manager"]["status"], "disabled")
            self.assertNotIn("--user", run.call_args.args[0])
            run.return_value.stdout = b"ActiveState=active\nSubState=running\nUnitFileState=enabled"
            self.assertEqual(self.report(alerts=["update_manager"])["update_manager"]["status"], "missing_socket")
            with patch.object(Path, "is_socket", return_value=True):
                self.report()
            run.side_effect = FileNotFoundError("private-name")
            self.report(alerts=["update_manager"])


if __name__ == "__main__":
    unittest.main()
