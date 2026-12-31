import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import host_health as health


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
