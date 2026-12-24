"""Transactions for the sandbox action ledger."""
from __future__ import annotations

import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path


class PostgresTransaction:
    def __init__(self, connection):
        self.connection = connection

    def execute(self, statement, parameters=()):
        # Ledger statements are source constants, and values remain bound parameters.
        return self.connection.execute(statement.replace("?", "%s"), parameters)


class Storage:
    def __init__(self, path: Path, dsn: str | None):
        self.path = path
        self.dsn = dsn
        self.audit_key = "BIGINT GENERATED ALWAYS AS IDENTITY" if dsn else "INTEGER"

    @contextmanager
    def transaction(self, *, write: bool = True, bootstrap: bool = False):
        if self.dsn:
            import psycopg
            from psycopg.rows import dict_row

            with psycopg.connect(self.dsn, connect_timeout=5, row_factory=dict_row) as conn:
                if not write:
                    conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                conn.execute("SET LOCAL statement_timeout = '5s'")
                if write:
                    # One action attempt or stop transition at a time for this sandbox database.
                    conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(451247, 1)")
                if bootstrap:
                    conn.execute("CREATE SCHEMA IF NOT EXISTS aegis_defence")
                conn.execute("SET LOCAL search_path = aegis_defence, pg_catalog")
                yield PostgresTransaction(conn)
            return

        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
