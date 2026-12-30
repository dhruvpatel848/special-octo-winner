"""Share serialized, unfiltered inventory reads only after request authorization."""
import sqlite3
from pathlib import Path
from threading import Lock

from fastapi.responses import JSONResponse, Response

from .db import engine


def install_revisions(db):
    """Advance the affected projection in the same transaction as its inputs."""
    db.execute("CREATE TABLE IF NOT EXISTS projection_epoch (name TEXT PRIMARY KEY, epoch INTEGER NOT NULL)")
    for name,tables in {"alerts":("alerts","assets","cloud_finding_assets"),
                        "assets":("assets","vulnerabilities","business_services")}.items():
        db.execute("INSERT OR IGNORE INTO projection_epoch VALUES (?,0)",(name,))
        for table in tables:
            for event in ("INSERT","UPDATE","DELETE"):
                guard = ""
                if name=="alerts" and table=="assets" and event=="UPDATE":
                    guard="WHEN OLD.id IS NOT NEW.id OR OLD.hostname IS NOT NEW.hostname"
                db.execute(f"""CREATE TRIGGER IF NOT EXISTS epoch_{name}_{table}_{event}
                    AFTER {event} ON {table} {guard} BEGIN
                    UPDATE projection_epoch SET epoch=epoch+1 WHERE name='{name}'; END""")


class ReadSnapshot:
    """A single stable observer sees commits by all other SQLite connections.

    The observer never writes or holds an open transaction. An intervening
    commit during serialization invalidates the result on the next read.
    """
    def __init__(self, name=None):
        self.name = name
        self.lock = Lock()
        self.observer = None
        self.version = None
        self.body = None

    def close(self):
        with self.lock:
            if self.observer is not None:
                self.observer.close()
            self.observer = self.version = self.body = None

    def response(self, build):
        if engine.name != "sqlite" or engine.url.database in (None, ":memory:"):
            return JSONResponse(build())
        with self.lock:
            if self.observer is None:
                uri = Path(engine.url.database).resolve().as_uri() + "?mode=ro"
                self.observer = sqlite3.connect(uri, uri=True, check_same_thread=False)
            schema = self.observer.execute("PRAGMA schema_version").fetchone()[0]
            row = None
            if self.name and self.observer.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='projection_epoch'").fetchone():
                row = self.observer.execute("SELECT epoch FROM projection_epoch WHERE name=?",(self.name,)).fetchone()
            revision = (schema, row) if row else (schema, self.observer.execute("PRAGMA data_version").fetchone()[0])
            if self.body is not None and revision == self.version:
                return Response(self.body, media_type="application/json")
            response = JSONResponse(build())
            self.body = response.body if len(response.body) <= 16 * 1024**2 else None
            self.version = revision
            return response


assets = ReadSnapshot("assets")
alerts = ReadSnapshot("alerts")
