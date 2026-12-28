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


def backup(root, out, key):
    import io
    validate(root)
    # Fernet is an in-memory format. Bound resource use and fail before writing output.
    if sum(p.stat().st_size for p in root.rglob("*")) > 96 * 1024**2:
        raise RuntimeError("Use encrypted offline volume snapshots above 96 MiB")
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for item in root.rglob("*"):
            if item.is_symlink() or not (item.is_file() or item.is_dir()):
                raise ValueError("Unexpected file in volume")
            archive.add(item, arcname=item.relative_to(root), recursive=False)
    out.write(Fernet(key).encrypt(stream.getvalue()))


def restore(root, src, key):
    import io
    if any(root.iterdir()):
        raise ValueError("Restore requires an empty target volume")
    raw = src.read(150 * 1024**2)
    if src.read(1):
        raise ValueError("Archive too large")
    stream = io.BytesIO(Fernet(key).decrypt(raw))
    with tempfile.TemporaryDirectory(dir=root) as wd:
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
        for item in Path(wd).iterdir():
            item.rename(root / item.name)


if __name__ == "__main__":
    os.umask(0o077)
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

