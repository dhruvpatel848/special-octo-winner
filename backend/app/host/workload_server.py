"""Protected workload: a small stdlib web application served from a content directory.

Run as its own process:  python -I workload_server.py --root <dir> --port 8088
Writes an access log (one line per request) that the platform's detection engine reads.
Config (config.json in --root) is re-read on every request so hardening applies without a restart.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import mimetypes
import os
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT: Path
FAILS: dict[str, list[float]] = {}


def _cfg() -> dict:
    try:
        return json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    except Exception:
        return {}


def _log(line: str) -> None:
    with open(ROOT / "access.log", "a", encoding="utf-8") as f:
        f.write(line + "\n")


def _content_hash() -> str | None:
    p = ROOT / "www" / "index.html"
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None


class Handler(BaseHTTPRequestHandler):
    server_version = "OpsPortal/1.4"

    def log_message(self, *a) -> None:  # silence stderr
        pass

    def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _access(self, code: int, extra: str = "") -> None:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ua = (self.headers.get("User-Agent") or "-").replace(" ", "_")[:80]
        _log(f"{ts} {self.client_address[0]} {self.command} {urlparse(self.path).path} {code} ua={ua}{(' ' + extra) if extra else ''}")

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/health":
            body = json.dumps({"status": "ok", "pid": os.getpid(), "content_sha256": _content_hash(), "ts": time.time()}).encode()
            return self._send(200, body)
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        target = (ROOT / "www" / rel).resolve()
        www = (ROOT / "www").resolve()
        if www not in target.parents or not target.is_file():
            self._access(404)
            return self._send(404, b'{"error":"not found"}')
        ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        self._access(200)
        self._send(200, target.read_bytes(), ctype)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path != "/login":
            self._access(404)
            return self._send(404, b'{"error":"not found"}')
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(n, 4096)).decode("utf-8", "replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {k: v[0] for k, v in parse_qs(raw).items()}
        user, pw = str(body.get("user", ""))[:64], str(body.get("password", ""))[:128]
        cfg = _cfg()
        src = self.client_address[0]
        thr = cfg.get("lockout_threshold")
        recent = [t for t in FAILS.get(src, []) if t > time.time() - 900]
        FAILS[src] = recent
        if thr and len(recent) >= int(thr):
            self._access(423, f"user={user} result=locked")
            return self._send(423, b'{"error":"locked out"}')
        acct = (cfg.get("users") or {}).get(user)
        ok = bool(acct) and hashlib.sha256((acct["salt"] + pw).encode()).hexdigest() == acct["sha256"]
        if ok:
            FAILS[src] = []
            self._access(200, f"user={user} result=success")
            return self._send(200, json.dumps({"ok": True, "user": user}).encode())
        FAILS[src].append(time.time())
        self._access(401, f"user={user} result=failure")
        self._send(401, b'{"error":"invalid credentials"}')


def main() -> None:
    global ROOT
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()
    ROOT = Path(a.root)
    ThreadingHTTPServer((a.host, a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
