import io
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

