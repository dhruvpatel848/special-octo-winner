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
                               ("EMBER_ADMIN_EMAIL", "owner@"), ("AEGIS_ADMIN_TOKEN", ""),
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
                db.execute("CREATE TABLE browser_sessions (digest TEXT)")
                db.execute("INSERT INTO browser_sessions VALUES ('old')")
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
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()

