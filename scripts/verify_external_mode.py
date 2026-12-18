"""Verify the docker-compose topology without Docker.

Runs the five sandbox services as independent processes that share only a state directory
(exactly like the compose `sandbox-state` volume), starts the backend with SANDBOX_EXTERNAL=1
pointed at them over HTTP, then drives the `success` and `patch_failure` scenarios via the API.

usage: backend/.venv/Scripts/python scripts/verify_external_mode.py   (Windows)
       backend/.venv/bin/python     scripts/verify_external_mode.py   (Linux/macOS)
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE_PORT, API_PORT = 8791, 8001
TOKEN = "external-mode-verify-token"
PEERS = {"identity": [], "db": ["identity"], "app": ["identity", "db"], "standby": ["identity", "db"], "portal": ["app"]}
OFFSET = {"identity": 0, "app": 1, "db": 2, "portal": 3, "standby": 4}


def url(name: str) -> str:
    return f"http://127.0.0.1:{BASE_PORT + OFFSET[name]}"


def call(method: str, path: str, body: dict | None = None) -> dict:
    req = urllib.request.Request(f"http://127.0.0.1:{API_PORT}{path}", method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read() or b"null")


def run_scenario(scenario: str) -> dict:
    prev = (call("GET", "/api/missions/current") or {}).get("id")
    call("POST", "/api/missions", {"scenario": scenario, "speed": 50})
    t0 = time.time()
    while time.time() - t0 < 240:
        m = call("GET", "/api/missions/current")
        if m and m["id"] != prev:  # act as the human approver for any gate (e.g. agent activation)
            for a in call("GET", "/api/approvals") or []:
                if a["mission_id"] == m["id"] and a["status"] == "pending":
                    call("POST", f"/api/approvals/{a['id']}", {"decision": "approved", "actor": "verify-script"})
        if m and m["id"] != prev and m["status"] in ("completed", "completed_with_warnings", "blocked", "failed"):
            return m
        time.sleep(1)
    raise TimeoutError(scenario)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="aegis-ext-"))
    state = tmp / "runtime" / "state"
    state.mkdir(parents=True)
    procs: list[subprocess.Popen] = []
    env_svc = {**os.environ, "SANDBOX_MGMT_TOKEN": TOKEN}
    try:
        # Services first: they block until the backend writes golden state into the shared dir.
        for name in PEERS:
            peers = {p: url(p) for p in PEERS[name]}
            procs.append(subprocess.Popen([sys.executable, "-I", str(ROOT / "sandbox/services/svc.py"), "--name", name,
                                           "--port", str(BASE_PORT + OFFSET[name]), "--state", str(state / f"{name}.json"),
                                           "--peers", json.dumps(peers)], env=env_svc))
        env_api = {**os.environ, "SANDBOX_EXTERNAL": "1", "SANDBOX_MGMT_TOKEN": TOKEN, "SANDBOX_RUNTIME": str(tmp / "runtime"),
                   "CYBER_DATA_DIR": str(tmp / "data"), "LLM_MODE": "offline", "DEMO_PACING": "1", "GCP_DISCOVERY": "0"}
        env_api.update({f"SANDBOX_{n.upper()}_URL": url(n) for n in PEERS})
        procs.append(subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
                                       "--port", str(API_PORT)], cwd=ROOT / "backend", env=env_api,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        for _ in range(90):
            try:
                health = call("GET", "/api/health")
                break
            except Exception:
                time.sleep(1)
        else:
            raise RuntimeError("backend did not start")
        for _ in range(60):  # wait for all services to load the golden state and come up
            sb = call("GET", "/api/sandbox")
            if all(s.get("health") == "ok" for s in sb["services"].values()):
                break
            time.sleep(1)
        print("sandbox_mode:", health["sandbox_mode"])
        print("services:", {n: s.get("health") for n, s in sb["services"].items()})
        results = {}
        for scenario in ("success", "patch_failure", "success"):
            m = run_scenario(scenario)
            a = (m.get("state") or {}).get("assurance") or {}
            results.setdefault(scenario, []).append((m["status"], a.get("overall")))
            print(f"{scenario:14s} status={m['status']:10s} assurance={a.get('overall')} sim={m.get('sim_recovery_minutes')}")
        ok = (health["sandbox_mode"] == "external"
              and results["success"] == [("completed", "PASS"), ("completed", "PASS")]
              and results["patch_failure"][0][0] == "blocked")
        print("EXTERNAL MODE VERIFIED" if ok else "EXTERNAL MODE CHECK FAILED")
        return 0 if ok else 1
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
