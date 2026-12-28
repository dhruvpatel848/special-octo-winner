"""Share serialized, unfiltered inventory reads only after request authorization."""
import sqlite3
from pathlib import Path
from threading import Lock

from fastapi.responses import JSONResponse, Response

from .db import engine


class ReadSnapshot:
    """A single stable observer sees commits by all other SQLite connections.

    The observer never writes or holds an open transaction. An intervening
    commit during serialization invalidates the result on the next read.
    """
    def __init__(self):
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
            revision = self.observer.execute("PRAGMA data_version").fetchone()[0]
            if self.body is not None and revision == self.version:
                return Response(self.body, media_type="application/json")
            response = JSONResponse(build())
            self.body = response.body if len(response.body) <= 16 * 1024**2 else None
            self.version = revision
            return response


assets = ReadSnapshot()
alerts = ReadSnapshot()
