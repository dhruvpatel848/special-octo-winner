"""Create-only GCS journal replication. No policy mutation or delete methods."""
import asyncio
import json
import threading
import time
from urllib.parse import quote

import google.auth
import httpx
from google.auth.transport.requests import Request
from pydantic import BaseModel, ConfigDict, Field

from .gcp_pilot_io import Unavailable

PREFIX = "emberwatch/v1/events/"
GCS = "https://storage.googleapis.com"
PROJECT = r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$"
_lock = threading.Lock()


class Destination(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    bucket: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
    policy_project: str = Field(pattern=PROJECT)
    health_project: str = Field(pattern=PROJECT)
    days: int = Field(ge=90, le=3650)


class Google:
    def __init__(self):
        self.identity, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])

    def call(self, method, url, *, accepted=(200,), **kwargs):
        if not self.identity.valid:
            request = Request()
            def bounded(*args, **kw):
                kw["timeout"] = 6
                return request(*args, **kw)
            self.identity.refresh(bounded)
        response = httpx.request(method, url, headers={"Authorization": "Bearer " + self.identity.token,
                                 "Content-Type": "application/json"}, timeout=8, follow_redirects=False,
                                 trust_env=False, **kwargs)
        if response.status_code not in accepted:
            raise Unavailable("Google API request failed")
        return response


def object_name(seq):
    return PREFIX + f"{seq:020d}.json"


def encode(row):
    return json.dumps(dict(row), separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


class Bucket:
    def __init__(self, config):
        self.google = Google()
        self.path = "/storage/v1/b/" + config.bucket
        meta = self.google.call("GET", GCS + self.path).json()
        retention = meta.get("retentionPolicy", {})
        if (meta.get("name") != config.bucket or retention.get("isLocked") is not True
                or int(retention.get("retentionPeriod", 0)) < config.days * 86400
                or meta.get("iamConfiguration", {}).get("publicAccessPrevention") != "enforced"):
            raise Unavailable("Require a private bucket with locked retention")
        self.owner = str(int(meta["projectNumber"]))

    def read(self, seq):
        url = GCS + self.path + "/o/" + quote(object_name(seq), safe="")
        response = self.google.call("GET", url, params={"alt":"media"}, accepted=(200,404))
        return None if response.status_code == 404 else response.content

    def append(self, row):
        seq = row["seq"]
        content = encode(row)
        self.google.call("POST", GCS + "/upload" + self.path + "/o", content=content,
                         params={"uploadType":"media", "name":object_name(seq), "ifGenerationMatch":"0"},
                         accepted=(200,201,412))
        if self.read(seq) != content:
            raise Unavailable("Journal conflict or failed readback")


def migrate(db):
    db.execute("""CREATE TABLE IF NOT EXISTS archive_scan(
        id INTEGER PRIMARY KEY CHECK(id=1), cursor INTEGER NOT NULL DEFAULT 0,
        target INTEGER NOT NULL DEFAULT 0, completed REAL, through INTEGER DEFAULT 0)""")
    db.execute("INSERT OR IGNORE INTO archive_scan(id) VALUES(1)")
    db.execute("""CREATE TABLE IF NOT EXISTS archive(
        id INTEGER PRIMARY KEY CHECK(id=1), config TEXT NOT NULL, owner TEXT NOT NULL,
        synced INTEGER DEFAULT 0, checked REAL, failed INTEGER DEFAULT 1)""")
    db.execute("""CREATE TRIGGER IF NOT EXISTS pin_destination BEFORE UPDATE OF config,owner ON archive
        BEGIN SELECT RAISE(ABORT,'Archive is pinned'); END""")
    db.execute("""CREATE TRIGGER IF NOT EXISTS pin_archive BEFORE DELETE ON archive
        BEGIN SELECT RAISE(ABORT,'Archive is pinned'); END""")


def status(db):
    row = db.execute("SELECT * FROM archive").fetchone()
    if not row:
        return None
    last = db.execute("SELECT COALESCE(MAX(seq),0) FROM journal").fetchone()[0]
    scan = db.execute("SELECT * FROM archive_scan").fetchone()
    return {**json.loads(row["config"]), "owner":row["owner"], "synced":row["synced"],
            "scan":dict(scan),
            "checked":row["checked"], "failed":bool(row["failed"]), "pending":last-row["synced"]}


def flush(store, verify, *, force=False):
    # Never hold a SQLite write lock over network I/O. Stop must work during outages.
    with _lock:
        with store.transaction(write=False) as db:
            info = status(db)
            if not info:
                if force:
                    raise Unavailable("No retention destination")
                return
            if not force and not info["pending"] and not info["failed"] and time.time() - (info["checked"] or 0) < 300:
                return
            config = Destination.model_validate_json(db.execute("SELECT config FROM archive").fetchone()[0])
        try:
            bucket = Bucket(config)
            with store.transaction(write=False) as db:
                verify(db)
                cursor = info["synced"]
                # Freeze each pass so ongoing writes cannot starve its completion.
                scan = info["scan"]
                target = scan["target"] or cursor
                start = scan["cursor"]
                history = db.execute("SELECT * FROM journal WHERE seq>? AND seq<=? ORDER BY seq LIMIT 4",
                                     (start, target)).fetchall()
                last = db.execute("SELECT * FROM journal WHERE seq=?", (cursor,)).fetchone()
                batch = db.execute("SELECT * FROM journal WHERE seq>? ORDER BY seq LIMIT 100", (cursor,)).fetchall()
            if bucket.owner != info["owner"] or (cursor and (not last or bucket.read(cursor) != encode(last))):
                raise Unavailable("Archive checkpoint missing or inconsistent")
            for old in history:
                if old["seq"] != start + 1 or bucket.read(old["seq"]) != encode(old):
                    raise Unavailable("Historical archive readback failed")
                start += 1
            if start != min(scan["cursor"] + 4, target):
                raise Unavailable("Missing local archive history")
            for row in batch:
                if row["seq"] != cursor + 1:
                    raise Unavailable("Non-contiguous history")
                bucket.append(row)
                cursor += 1
                with store.transaction() as db:
                    db.execute("UPDATE archive SET synced=?", (cursor,))
            if bucket.read(cursor+1) is not None:
                raise Unavailable("Remote history ahead of workspace")
            with store.transaction() as db:
                if target and start == target:
                    db.execute("UPDATE archive_scan SET cursor=0,target=0,completed=?,through=?",
                               (time.time(),target))
                else:
                    db.execute("UPDATE archive_scan SET cursor=?,target=?", (start,target))
                db.execute("UPDATE archive SET checked=?, failed=0", (time.time(),))
                if force and status(db)["pending"]:
                    raise Unavailable("Journal still catching up")
        except Exception:
            with store.transaction() as db:
                db.execute("UPDATE archive SET failed=1")
            raise Unavailable("Archive unavailable or history diverged") from None


async def worker():
    from .enforcement import storage, verify_chain
    while True:
        try:
            await asyncio.to_thread(flush, storage(), verify_chain)
        except Exception:
            import logging
            logging.getLogger(__name__).warning("Console archive reconciliation failed. Dispatch blocked.")
        await asyncio.sleep(10)
