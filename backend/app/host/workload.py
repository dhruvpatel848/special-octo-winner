"""Lifecycle, integrity baseline and restore for the protected workload (a real local web app process)."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import psutil

from ..config import settings
from .probe import CREATE_NO_WINDOW

PORT = int(os.environ.get("WORKLOAD_PORT", "8088"))
HOST = "127.0.0.1"
ROOT = (settings.data_dir / "host").resolve()
WL = ROOT / "workload"
WWW = WL / "www"
BASE = ROOT / "baseline"
QUAR = ROOT / "quarantine"
PIDFILE = ROOT / "workload.pid"
INITIAL_PASSWORD = "Winter2026!"  # deliberately weak initial credential: a real weakness the agents remediate
SERVER = Path(__file__).with_name("workload_server.py")
ASSET_ID = "wl-ops-portal"
SERVICE_ID = "svc-ops-portal"


def url(path: str = "/") -> str:
    return f"http://{HOST}:{PORT}{path}"


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _index_html(hostname: str) -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Operations Portal · {hostname}</title>
<link rel="stylesheet" href="app.css"></head>
<body><header><h1>Operations Portal</h1><span class="host">{hostname}</span></header>
<main>
  <section><h2>Shift handover</h2><p>Change freeze in effect until 18:00. Escalations go to the on-call engineer.</p></section>
  <section><h2>Service catalogue</h2><ul><li>Payroll export</li><li>Badge access sync</li><li>Nightly reporting</li></ul></section>
  <section><h2>Sign in</h2><form method="post" action="/login"><input name="user" placeholder="user"><input name="password" type="password" placeholder="password"><button>Sign in</button></form></section>
</main><footer>Protected by Emberwatch autonomous defense</footer></body></html>
"""


CSS = """body{font-family:Segoe UI,system-ui,sans-serif;margin:0;background:#f5f7fb;color:#1c2333}
header{display:flex;justify-content:space-between;align-items:center;padding:16px 28px;background:#14213d;color:#fff}
main{max-width:860px;margin:24px auto;display:grid;gap:16px}section{background:#fff;border-radius:10px;padding:16px 20px;box-shadow:0 1px 3px #0001}
footer{text-align:center;color:#6b7280;font-size:12px;padding:20px}input{margin-right:8px;padding:6px}
"""


def _config(password: str, lockout: int | None) -> dict[str, Any]:
    salt = secrets.token_hex(8)
    return {"users": {"admin": {"salt": salt, "sha256": hashlib.sha256((salt + password).encode()).hexdigest()}},
            "lockout_threshold": lockout, "updated": time.time()}


def provision(force: bool = False) -> dict[str, Any]:
    """Create the workload content + config and capture a hash-verified golden baseline."""
    from .probe import host_identity
    ROOT.mkdir(parents=True, exist_ok=True)
    QUAR.mkdir(parents=True, exist_ok=True)
    if force or not (WWW / "index.html").exists():
        if WWW.exists():
            shutil.rmtree(WWW)
        WWW.mkdir(parents=True)
        (WWW / "index.html").write_text(_index_html(host_identity()["hostname"]), encoding="utf-8")
        (WWW / "app.css").write_text(CSS, encoding="utf-8")
        (WWW / "robots.txt").write_text("User-agent: *\nDisallow: /\n", encoding="utf-8")
    if force or not (WL / "config.json").exists():
        (WL / "config.json").write_text(json.dumps(_config(INITIAL_PASSWORD, None), indent=2), encoding="utf-8")
        (WL / "access.log").write_text("", encoding="utf-8")
    if force or not (BASE / "manifest.json").exists():
        capture_baseline()
    return baseline_info()


def capture_baseline() -> dict[str, Any]:
    if BASE.exists():
        shutil.rmtree(BASE)
    (BASE / "www").mkdir(parents=True)
    files = {}
    for p in sorted(WWW.rglob("*")):
        if p.is_file():
            rel = p.relative_to(WWW).as_posix()
            dst = BASE / "www" / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dst)
            files[rel] = sha256_file(p)
    manifest = {"created": time.time(), "files": files}
    body = json.dumps(manifest, sort_keys=True)
    (BASE / "manifest.json").write_text(body, encoding="utf-8")
    (BASE / "manifest.sha256").write_text(hashlib.sha256(body.encode()).hexdigest(), encoding="utf-8")
    return baseline_info()


def baseline_info() -> dict[str, Any]:
    m = json.loads((BASE / "manifest.json").read_text(encoding="utf-8"))
    size = sum((BASE / "www" / f).stat().st_size for f in m["files"] if (BASE / "www" / f).exists())
    return {"created": m["created"], "files": m["files"], "path": str(BASE), "size_bytes": size,
            "manifest_sha256": (BASE / "manifest.sha256").read_text(encoding="utf-8").strip()}


def verify_baseline() -> dict[str, Any]:
    """Integrity of the backup itself: manifest hash + every stored file hash."""
    body = (BASE / "manifest.json").read_text(encoding="utf-8")
    want = (BASE / "manifest.sha256").read_text(encoding="utf-8").strip()
    manifest_ok = hashlib.sha256(body.encode()).hexdigest() == want
    m = json.loads(body)
    bad = [f for f, h in m["files"].items() if not (BASE / "www" / f).exists() or sha256_file(BASE / "www" / f) != h]
    return {"ok": manifest_ok and not bad, "manifest_ok": manifest_ok, "files": len(m["files"]), "corrupt": bad}


def fim_diff() -> dict[str, Any]:
    try:
        m = json.loads((BASE / "manifest.json").read_text(encoding="utf-8"))["files"]
    except FileNotFoundError:
        return {"available": False, "clean": None, "modified": [], "added": [], "deleted": [], "hashes": {}}
    current = {p.relative_to(WWW).as_posix(): sha256_file(p) for p in WWW.rglob("*") if p.is_file()} if WWW.exists() else {}
    modified = sorted(f for f in m if f in current and current[f] != m[f])
    deleted = sorted(f for f in m if f not in current)
    added = sorted(f for f in current if f not in m)
    return {"available": True, "clean": not (modified or deleted or added), "modified": modified, "added": added, "deleted": deleted,
            "hashes": {f: current.get(f) for f in modified + added}}


def restore() -> dict[str, Any]:
    """Restore modified/deleted files from the verified baseline; quarantine files that should not exist."""
    v = verify_baseline()
    if not v["ok"]:
        raise RuntimeError(f"baseline integrity check failed: {v}")
    d = fim_diff()
    restored, quarantined = [], []
    for f in d["modified"] + d["deleted"]:
        dst = WWW / f
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(BASE / "www" / f, dst)
        restored.append(f)
    for f in d["added"]:
        quarantined.append(quarantine_file(WWW / f, reason="file not present in golden baseline"))
    after = fim_diff()
    return {"restored": restored, "quarantined": quarantined, "verified_clean": after["clean"], "after": after}


def quarantine_file(path: Path, reason: str) -> dict[str, Any]:
    QUAR.mkdir(parents=True, exist_ok=True)
    digest = sha256_file(path)
    dst = QUAR / f"{digest[:16]}_{path.name}.quarantine"
    shutil.move(str(path), dst)
    rec = {"original_path": str(path), "quarantine_path": str(dst), "sha256": digest, "size": dst.stat().st_size,
           "reason": reason, "ts": time.time()}
    manifest = QUAR / "manifest.jsonl"
    with open(manifest, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")
    return rec


def quarantine_records() -> list[dict[str, Any]]:
    p = QUAR / "manifest.jsonl"
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]


# ----------------------------------------------------------------------------- process lifecycle
def _port_open() -> bool:
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex((HOST, PORT)) == 0


def health(timeout: float = 1.5) -> dict[str, Any]:
    try:
        r = httpx.get(url("/health"), timeout=timeout)
        body = r.json() if r.status_code == 200 else {}
        return {"up": r.status_code == 200, "status_code": r.status_code, **body}
    except Exception as e:
        return {"up": False, "error": e.__class__.__name__}


def pid() -> int | None:
    h = health(0.8)
    if h.get("up"):
        return h.get("pid")
    try:
        p = int(PIDFILE.read_text())
        return p if psutil.pid_exists(p) else None
    except Exception:
        return None


def start() -> dict[str, Any]:
    h = health(0.8)
    if h.get("up"):
        PIDFILE.write_text(str(h["pid"]))
        return {"started": False, "already_running": True, "pid": h["pid"]}
    exe = getattr(sys, "_base_executable", None) or sys.executable
    proc = subprocess.Popen([exe, "-I", str(SERVER), "--root", str(WL), "--port", str(PORT)], cwd=str(WL),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW)
    PIDFILE.write_text(str(proc.pid))
    deadline = time.time() + 8
    while time.time() < deadline:
        if health(0.5).get("up"):
            return {"started": True, "pid": proc.pid}
        time.sleep(0.15)
    raise RuntimeError("workload did not become healthy within 8s")


def stop() -> dict[str, Any]:
    p = pid()
    if not p:
        return {"stopped": False, "reason": "not running"}
    try:
        psutil.Process(p).kill()
        psutil.Process(p).wait(3)
    except psutil.Error:
        pass
    return {"stopped": True, "pid": p}


def harden(lockout: int = 5) -> dict[str, Any]:
    """Rotate the admin credential to a strong random secret and enable account lockout."""
    new_pw = secrets.token_urlsafe(18)
    cfg = _config(new_pw, lockout)
    (WL / "config.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    secret_file = ROOT / "rotated_admin_secret.txt"
    secret_file.write_text(new_pw, encoding="utf-8")
    return {"rotated": True, "lockout_threshold": lockout, "secret_stored_at": str(secret_file), "secret_preview": new_pw[:3] + "…"}


def try_login(user: str, password: str) -> int:
    try:
        return httpx.post(url("/login"), json={"user": user, "password": password}, timeout=2).status_code
    except Exception:
        return 0


def config_state() -> dict[str, Any]:
    try:
        c = json.loads((WL / "config.json").read_text(encoding="utf-8"))
        return {"lockout_threshold": c.get("lockout_threshold"), "updated": c.get("updated")}
    except Exception:
        return {}


def reset() -> dict[str, Any]:
    stop()
    provision(force=True)
    return start()
