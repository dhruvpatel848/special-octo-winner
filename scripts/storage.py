"""Single-writer SQLite migrations, cold encrypted backup and restore inside the image."""
import os
import sys
import sqlite3
import tarfile
import tempfile
from contextlib import closing
from pathlib import Path
from cryptography.fernet import Fernet

ROOT = Path(os.environ.get("CYBER_DATA_DIR", "/data"))
DB = "cyberdefense.db"


def migrate():
    from app.db import init_db, engine
    if Path(engine.url.database).resolve() != (ROOT / DB).resolve():
        raise RuntimeError("Migration target differs from configured database")
    # The connect hook rejects newer databases before WAL or schema changes.
    init_db()
    with closing(sqlite3.connect(ROOT / DB)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version > 1:
            raise RuntimeError("Database is newer than this server")
        db.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_asset_time ON telemetry(asset_id,ts DESC,id DESC)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_time ON telemetry(ts DESC,id DESC)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_source_time ON telemetry(source,ts DESC,id DESC)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_related_alerts ON alerts(asset_id,source,rule,ts)")
        if version == 0:
            db.execute("CREATE INDEX IF NOT EXISTS idx_alert_time ON alerts(ts)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_audit_kind_time ON audit_events(kind,id)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_approval_status ON approvals(status,created_at)")
            db.execute("PRAGMA user_version=1")


def validate(root):
    if not (root / DB).is_file():
        raise RuntimeError("No Emberwatch database")
    for path in root.rglob("*.db"):
        with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True)) as db:
            if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise RuntimeError("Database failed integrity check")
            if path.name == DB:
                db.execute("SELECT id FROM audit_events LIMIT 1")


MAGIC = b"EMBERBACKUP2\n"
CHUNK = 1024 * 1024


def hold_volume(root):
    # Linux container directory lock survives exec and is released by the kernel on crash.
    import fcntl
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.set_inheritable(descriptor, True)
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


class EncryptedWriter:
    def __init__(self, out, key):
        self.out, self.box = out, Fernet(key)
        self.archive, self.seq = os.urandom(32), 0
        out.write(MAGIC)

    def write(self, data):
        token = self.box.encrypt(self.archive + self.seq.to_bytes(8,"big") + data)
        self.out.write(token + b"\n")
        self.seq += 1
        return len(data)


def backup(root, out, key):
    validate(root)
    stream = EncryptedWriter(out,key)
    with tarfile.open(fileobj=stream, mode="w|gz", bufsize=CHUNK) as archive:
        for item in root.rglob("*"):
            if item.is_symlink() or not (item.is_file() or item.is_dir()):
                raise ValueError("Unexpected file in volume")
            archive.add(item, arcname=item.relative_to(root), recursive=False)
    stream.write(b"")  # Authenticated end marker


def unpack_stream(src, stream, key):
    box = Fernet(key)
    header = src.read(len(MAGIC))
    if header != MAGIC:
        legacy = header + src.read(150 * 1024**2)
        if src.read(1):
            raise ValueError("Legacy backup exceeds size limit")
        stream.write(box.decrypt(legacy))
    else:
        identifier, seq = None, 0
        while True:
            line = src.readline(2*CHUNK)
            if not line.endswith(b"\n"):
                raise ValueError("Missing or incomplete backup frame")
            data = box.decrypt(line[:-1])
            if identifier is None:
                identifier = data[:32]
            if len(data)<40 or data[:40] != identifier + seq.to_bytes(8,"big"):
                raise ValueError("Unexpected backup sequence")
            if len(data)==40:
                if src.read(1):
                    raise ValueError("Trailing backup data")
                break
            stream.write(data[40:])
            seq += 1
    stream.seek(0)


def restore(root, src, key):
    if any(root.iterdir()):
        raise ValueError("Restore requires an empty target volume")
    with tempfile.TemporaryDirectory(dir=root) as wd, tempfile.TemporaryFile(dir=root) as stream:
        unpack_stream(src, stream, key)
        with tarfile.open(fileobj=stream, mode="r:gz") as archive:
            if any(not (m.isfile() or m.isdir()) for m in archive):
                raise ValueError("Unexpected member in archive")
            archive.extractall(wd, filter="data")
        validate(Path(wd))
        # A restored database must never resurrect an invalidated login.
        with closing(sqlite3.connect(Path(wd) / DB)) as db, db:
            if db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='browser_sessions'").fetchone():
                db.execute("DELETE FROM browser_sessions")
            if db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='oidc_memberships'").fetchone():
                db.execute("DELETE FROM oidc_memberships")
            if db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='oidc_grants'").fetchone():
                db.execute("DELETE FROM oidc_grants")
            if db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='scim_directory'").fetchone():
                db.execute("UPDATE scim_directory SET token_hash=NULL, revision=revision+1")
        console = Path(wd) / "gcp-console.db"
        if console.is_file():
            with closing(sqlite3.connect(console)) as db, db:
                # Reconnect explicitly after restore to avoid posting to an old customer instance.
                for table in ("ticket_connector", "ticket_receipt"):
                    if db.execute("SELECT 1 FROM sqlite_master WHERE name=?", (table,)).fetchone():
                        db.execute(f"DELETE FROM {table}")
                db.execute("UPDATE control SET frozen=1")
                db.execute("UPDATE gcp_pilot_scope SET stopped=1")
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='lifecycle'").fetchone():
                    db.execute("UPDATE lifecycle SET status='superseded' WHERE status='pending'")
        for item in Path(wd).iterdir():
            item.rename(root / item.name)


if __name__ == "__main__":
    os.umask(0o077)
    lock_fd = hold_volume(ROOT)
    command = sys.argv[1]
    if command == "serve":
        migrate()
        os.execv(sys.executable, [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"])
    elif command == "backup":
        backup(ROOT, sys.stdout.buffer, os.environ["AEGIS_BACKUP_KEY"])
    elif command == "restore":
        restore(ROOT, sys.stdin.buffer, os.environ["AEGIS_BACKUP_KEY"])
    else:
        raise SystemExit("Unknown operation")

