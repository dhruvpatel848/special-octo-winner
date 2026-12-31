import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from cryptography.fernet import Fernet, InvalidToken

import deploy
import storage


class DeploymentTests(unittest.TestCase):
    def test_service_budgets_independent_of_build_and_previous_service(self):
        now = [0]
        def compose(*args):
            now[0] += 500 if args[0] == "build" else 10
        ready = dict(status="running", health="healthy")
        slow = dict(status="running", health="starting")
        states = [slow, slow, ready, slow, slow, ready, ready, ready]
        with mock.patch.object(deploy, "compose", side_effect=compose) as calls, \
             mock.patch.object(deploy, "service_state", side_effect=states), \
             mock.patch.object(deploy.time, "monotonic", side_effect=lambda: now[0]), \
             mock.patch.object(deploy.time, "sleep", side_effect=lambda secs: now.__setitem__(0, now[0]+secs)):
            deploy.start_stack(7)
        self.assertEqual(calls.call_args_list, [
            mock.call("build", "backend", "frontend"),
            mock.call("up", "--detach", "--no-build", "--no-deps", "backend"),
            mock.call("up", "--detach", "--no-build", "--no-deps", "frontend")])

    def test_unreadable_tls_stops_before_backend_start(self):
        with mock.patch.object(deploy,"compose",side_effect=[None,subprocess.CalledProcessError(1,"probe")]) as calls:
            with self.assertRaisesRegex(RuntimeError,"TLS preflight"):
                deploy.start_stack(20,direct_tls=True)
        self.assertEqual(calls.call_count,2)
        self.assertIn("frontend",calls.call_args.args)
        self.assertIn("privkey.pem",calls.call_args.args[-1])

    def test_startup_blocks_frontend_on_failure(self):
        for state in [{"status":"exited"}, {"status":"running", "health":"none"},
                      {"status":"unavailable"}, {"status":"running", "health":"unhealthy"}]:
            with mock.patch.object(deploy, "compose") as calls, \
                 mock.patch.object(deploy, "service_state", return_value=state), \
                 mock.patch.object(deploy.time, "monotonic", side_effect=[0, 11]), \
                 self.assertRaises(RuntimeError):
                deploy.start_stack(10)
            self.assertEqual(calls.call_count, 2)
            self.assertEqual(calls.call_args.args[-1], "backend")

    def test_final_recheck_and_probe_retry(self):
        ready = dict(status="running", health="healthy")
        states = [{"status":"unavailable"}, ready, ready, {"status":"restarting"}, ready]
        with mock.patch.object(deploy, "compose"), mock.patch.object(deploy.time, "sleep"), \
             mock.patch.object(deploy, "service_state", side_effect=states), \
             self.assertRaisesRegex(RuntimeError, "lost readiness"):
            deploy.start_stack(15)

    def test_support_allowlist(self):
        with mock.patch.object(deploy, "compose", return_value=mock.Mock(stdout=b"a"*64)), \
             mock.patch.object(deploy.subprocess, "run") as probe:
            probe.return_value.stdout = b"running healthy 0 2 false 0"
            state = deploy.service_state("backend")
            self.assertTrue(deploy.healthy(state))
            self.assertEqual(state["restarts"], 2)
            probe.return_value.stdout = b"running secret 0 0 true 0"
            self.assertEqual(deploy.service_state("backend"), {"status":"unavailable"})
            probe.side_effect = subprocess.TimeoutExpired("sensitive", 10)
            self.assertEqual(deploy.service_state("backend"), {"status":"unavailable"})

    def test_installation_preflight(self):
        backup = Fernet.generate_key().decode()
        env = dict(EMBER_ADMIN_EMAIL="owner@example.org", AEGIS_ORIGIN="http://127.0.0.1:8080",
                   AEGIS_INTEGRATION_KEY=Fernet.generate_key().decode(),
                   AEGIS_ADMIN_TOKEN=Fernet.generate_key().decode().rstrip("="))
        services = {"backend": {"environment": env},
                    "maintenance": {"environment": {"AEGIS_BACKUP_KEY": backup}},
                    "frontend": {"ports": [{"published": "8080"}]}}
        parser = mock.Mock()
        parser.error.side_effect = ValueError
        with mock.patch.object(deploy, "compose") as command:
            def check():
                command.return_value.stdout = json.dumps({"services": services})
                deploy.check_installation(parser)
            check()
            with mock.patch.dict(env, AEGIS_ORIGIN="https://soc.example.org"):
                check()
            front = services["frontend"]
            with mock.patch.dict(front["ports"][0], host_ip="0.0.0.0"), self.assertRaises(ValueError):
                check()
            with mock.patch.dict(front, environment={"AEGIS_TLS": "on"}):
                with self.assertRaises(ValueError):
                    check()
                with mock.patch.dict(env, AEGIS_ORIGIN="https://soc.example.org:8080"):
                    with tempfile.TemporaryDirectory() as folder, mock.patch.object(deploy, "ROOT", Path(folder)):
                        with self.assertRaises(ValueError):
                            check()
            for key, value in (("AEGIS_ORIGIN", "http://localhost:8081"),
                               ("AEGIS_ORIGIN", "http://soc.example.org"),
                               ("AEGIS_ORIGIN", "https://soc.example.org/path"),
                               ("EMBER_ADMIN_EMAIL", "owner@"), ("EMBER_ADMIN_EMAIL", "admin@example.INVALID"),
                               ("AEGIS_ADMIN_TOKEN", ""),
                               ("AEGIS_INTEGRATION_KEY", backup), ("AEGIS_INTEGRATION_KEY", "invalid")):
                with self.subTest(key=key), mock.patch.dict(env, {key: value}), self.assertRaises(ValueError):
                    check()

    def test_initialize(self):
        with tempfile.TemporaryDirectory() as wd:
            env = Path(wd) / ".env"
            with mock.patch.object(deploy, "ENV", env):
                deploy.initialize()
                values = dict(line.split("=", 1) for line in env.read_text().splitlines() if line.startswith("AEGIS_"))
                self.assertGreaterEqual(len(values["AEGIS_ADMIN_TOKEN"]), 32)
                for name in ["AEGIS_BACKUP_KEY", "AEGIS_INTEGRATION_KEY"]:
                    Fernet(values[name])
                original = env.read_bytes()
                deploy.initialize()
                self.assertEqual(original, env.read_bytes())

    def test_reject_newer_database_before_any_change(self):
        with tempfile.TemporaryDirectory() as wd:
            path = Path(wd) / storage.DB
            db = sqlite3.connect(path)
            db.execute("PRAGMA user_version=2")
            db.close()
            original = path.read_bytes()
            env = {**os.environ, "CYBER_DATA_DIR": wd, "DATABASE_URL": "sqlite:///" + path.as_posix(),
                   "PYTHONPATH": str(deploy.ROOT / "backend")}
            result = subprocess.run([sys.executable, "-c", "import storage;storage.migrate()"],
                                    cwd=Path(__file__).parent, env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"Database is newer", result.stderr)
            self.assertEqual(original, path.read_bytes())
            self.assertFalse(Path(str(path)+"-wal").exists())

    def test_migrations_and_encrypted_archive(self):
        with tempfile.TemporaryDirectory() as wd:
            root = Path(wd) / "original"
            target = Path(wd) / "restore"
            target.mkdir()
            env = {**os.environ, "CYBER_DATA_DIR": str(root), "SANDBOX_RUNTIME": str(root/"runtime"),
                   "PYTHONPATH": str(deploy.ROOT / "backend")}
            env.pop("DATABASE_URL", None)
            subprocess.run([sys.executable, "-c", "import storage;storage.migrate();storage.migrate()"],
                           cwd=Path(__file__).parent, env=env, check=True)
            key = Fernet.generate_key()
            db = sqlite3.connect(root / storage.DB)
            try:
                db.execute("INSERT INTO browser_sessions(digest,principal,fingerprint,expires) VALUES ('old','operator','old','2030-01-01')")
                db.execute("CREATE TABLE scim_directory (token_hash TEXT, revision INTEGER)")
                db.execute("INSERT INTO scim_directory VALUES ('old', 4)")
                db.execute("CREATE TABLE oidc_grants (token TEXT)")
                db.execute("INSERT INTO oidc_grants VALUES ('old')")
                db.commit()
            finally:
                db.close()
            stream = io.BytesIO()
            (root / "proof").write_bytes(b"private contents")
            storage.backup(root, stream, key)
            self.assertNotIn(b"private contents", stream.getvalue())
            with self.assertRaises(InvalidToken):
                storage.restore(target, io.BytesIO(stream.getvalue()), Fernet.generate_key())
            self.assertFalse(any(target.iterdir()))
            stream.seek(0)
            storage.restore(target, stream, key)
            self.assertEqual((target / "proof").read_bytes(), b"private contents")
            with self.assertRaises(ValueError):
                storage.restore(target, stream, key)
            db = sqlite3.connect(target / storage.DB)
            try:
                self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (1,))
                self.assertEqual(db.execute("SELECT count(*) FROM browser_sessions").fetchone(), (0,))
                self.assertEqual(db.execute("SELECT count(*) FROM oidc_grants").fetchone(), (0,))
                self.assertEqual(db.execute("SELECT token_hash,revision FROM scim_directory").fetchone(), (None,5))
                self.assertIn("idx_alert_time", [r[1] for r in db.execute("PRAGMA index_list(alerts)")])
                for condition,index in [("", "idx_telemetry_time"),("WHERE source='edr'", "idx_telemetry_source_time")]:
                    plan = db.execute(f"EXPLAIN QUERY PLAN SELECT * FROM telemetry {condition} "
                                      "ORDER BY ts DESC,id DESC LIMIT 50").fetchall()
                    self.assertIn(index,str(plan))
                    self.assertNotIn("TEMP B-TREE",str(plan))
            finally:
                db.close()


    def test_ordered_frames_and_legacy_recovery(self):
        key = Fernet.generate_key()
        def sample():
            output = io.BytesIO()
            writer = storage.EncryptedWriter(output, key)
            writer.write(b"first")
            writer.write(b"second")
            writer.write(b"")
            return output.getvalue().splitlines(keepends=True)
        header, first, second, end = sample()
        for parts in ([second, first, end], [first, first, end], [first, end],
                      [first, sample()[2], end], [first, second, end, first]):
            with self.assertRaises(ValueError):
                storage.unpack_stream(io.BytesIO(header+b"".join(parts)), io.BytesIO(), key)
        output = io.BytesIO()
        storage.unpack_stream(io.BytesIO(Fernet(key).encrypt(b"legacy")), output, key)
        self.assertEqual(output.read(), b"legacy")

    def test_large_cold_restore_and_truncated_stream(self):
        import hashlib
        import time
        with tempfile.TemporaryDirectory() as wd:
            root=Path(wd)/"source"
            target=Path(wd)/"recovered"
            root.mkdir()
            target.mkdir()
            db=sqlite3.connect(root/storage.DB)
            db.execute("CREATE TABLE audit_events (id INTEGER)")
            db.close()
            db=sqlite3.connect(root/"gcp-console.db")
            db.executescript("CREATE TABLE control(frozen INTEGER); INSERT INTO control VALUES(0);"
                             "CREATE TABLE ticket_connector(payload TEXT); INSERT INTO ticket_connector VALUES('old');"
                             "CREATE TABLE ticket_receipt(scope TEXT); INSERT INTO ticket_receipt VALUES('old');"
                             "CREATE TABLE gcp_pilot_scope(stopped INTEGER); INSERT INTO gcp_pilot_scope VALUES(0);")
            db.close()
            key=Fernet.generate_key()
            digest=hashlib.sha256()
            with (root/"records").open("wb") as out:
                size = int(os.environ.get("EMBER_RESTORE_MIB", "128"))
                self.assertTrue(128 <= size <= 8192, "Choose 128–8192 MiB of synthetic data")
                for _ in range(size):
                    block=os.urandom(1024**2)
                    digest.update(block)
                    out.write(block)
            with tempfile.TemporaryFile() as stream:
                start=time.monotonic()
                storage.backup(root,stream,key)
                elapsed=time.monotonic()-start
                stream.seek(0)
                start=time.monotonic()
                storage.restore(target,stream,key)
                print("%d MiB cold backup %.2fs restore %.2fs"%(size,elapsed,time.monotonic()-start))
                with (target/"records").open("rb") as content:
                    actual=hashlib.sha256()
                    for block in iter(lambda:content.read(1024**2),b""):
                        actual.update(block)
                    self.assertEqual(digest.digest(),actual.digest())
                db=sqlite3.connect(target/"gcp-console.db")
                for table in ("ticket_connector","ticket_receipt"):
                    self.assertEqual(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0],0)
                self.assertEqual(db.execute("SELECT frozen,stopped FROM control,gcp_pilot_scope").fetchone(),(1,1))
                db.close()
                bad=Path(wd)/"incomplete"
                bad.mkdir()
                stream.seek(0)
                stream.truncate(2048)
                with self.assertRaises(ValueError):
                    storage.restore(bad,stream,key)
                self.assertFalse(any(bad.iterdir()))


if __name__ == "__main__":
    unittest.main()

