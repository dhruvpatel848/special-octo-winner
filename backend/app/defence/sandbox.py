"""Synthetic provider with durable compare-and-set and a read-only observation path."""
from __future__ import annotations

import sqlite3
import uuid
from contextlib import closing
from pathlib import Path

ENROLLED_TARGET = "portal-admin"


class SandboxProvider:
    def __init__(self, path: Path, profile: str = "exposure"):
        self.path = path
        with closing(sqlite3.connect(path)) as conn, conn:
            conn.execute("CREATE TABLE IF NOT EXISTS provider_identity (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
            conn.execute("INSERT OR IGNORE INTO provider_identity VALUES (1, ?)", (uuid.uuid4().hex,))
            self.identity = conn.execute("SELECT value FROM provider_identity WHERE id = 1").fetchone()[0]
            conn.execute("""
                CREATE TABLE IF NOT EXISTS resource (
                    id TEXT PRIMARY KEY, service TEXT NOT NULL,
                    public_access INTEGER NOT NULL, private_route INTEGER NOT NULL,
                    service_available INTEGER NOT NULL, revision INTEGER NOT NULL,
                    operation TEXT
                )
            """)
            conn.execute(
                "INSERT OR IGNORE INTO resource VALUES (?, ?, ?, ?, 1, 1, NULL)",
                (ENROLLED_TARGET, "Operations Portal", int(profile == "exposure"), int(profile != "recovery")),
            )

    def read(self, target: str | None = None) -> list[dict]:
        if target is not None and target != ENROLLED_TARGET:
            return []
        with closing(sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM resource WHERE id = ?", (ENROLLED_TARGET,)).fetchall()
        return [
            {
                "id": row["id"], "service": row["service"], "public_access": bool(row["public_access"]),
                "private_route": bool(row["private_route"]), "service_available": bool(row["service_available"]),
                "service_healthy": bool(row["private_route"] and row["service_available"]),
                "revision": row["revision"], "operation": row["operation"],
            }
            for row in rows
        ]

    def compare_and_set(self, target: str, revision: int, operation: str, *, public_access: bool, private_route: bool) -> bool:
        if target != ENROLLED_TARGET:
            return False
        with closing(sqlite3.connect(self.path)) as conn, conn:
            updated = conn.execute("""
                UPDATE resource SET public_access = ?, private_route = ?, revision = revision + 1, operation = ?
                WHERE id = ? AND revision = ?
            """, (public_access, private_route, operation, target, revision))
            return updated.rowcount == 1
