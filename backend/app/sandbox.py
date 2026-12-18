"""Restricted sandbox manager.

Agents never touch processes, ports or tokens directly. They call the narrow, allow-listed
operations on SandboxManager, which only ever acts on the five project-owned sandbox services.

Modes
  local      - each service is a real local subprocess (sandbox/services/svc.py) on 127.0.0.1
  external   - services run elsewhere (e.g. docker compose) and share the state volume;
               the backend writes state files and triggers /mgmt/reload over HTTP
  synthetic  - same service logic emulated in-process (deterministic offline fallback)
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import psutil

from .config import SANDBOX_DIR, settings

sys.path.insert(0, str(SANDBOX_DIR / "services"))
from svc import ServiceCore, canonical_sha256  # noqa: E402

SERVICES: dict[str, dict[str, Any]] = {
    "identity": {"offset": 0, "kind": "identity", "peers": [], "asset": "srv-ad-01", "label": "Identity Provider"},
    "app": {"offset": 1, "kind": "app", "peers": ["identity", "db"], "asset": "srv-app-01", "label": "Payments API (primary)"},
    "db": {"offset": 2, "kind": "db", "peers": ["identity"], "asset": "srv-db-01", "label": "Payments Database"},
    "portal": {"offset": 3, "kind": "portal", "peers": ["app"], "asset": "srv-web-01", "label": "HelixPortal (vulnerable test app)"},
    "standby": {"offset": 4, "kind": "app", "peers": ["identity", "db"], "asset": "srv-app-03", "label": "Payments API (clean standby)"},
}
ALLOWED = frozenset(SERVICES)


class SandboxError(RuntimeError):
    pass


def _rec(i: int) -> dict[str, Any]:
    customers = ["Aster Retail", "Brightline Foods", "Cobalt Logistics", "Delta Optics", "Evergreen Clinics",
                 "Fjord Analytics", "Granite Supply", "Harbor Freight Co", "Ionic Labs", "Juniper Hotels"]
    return {"id": f"txn-{i:05d}", "customer": customers[i % len(customers)],
            "amount": round(120 + (i * 37.31) % 900, 2), "status": "settled"}


def golden_state(name: str) -> dict[str, Any]:
    """The trusted 'golden image' definition for each sandbox service."""
    kind = SERVICES[name]["kind"]
    base: dict[str, Any] = {"name": name, "kind": kind, "isolated": False, "libs": {"libhelix": "3.1", "openssl": "3.0.13"}}
    if kind == "identity":
        base.update(version="4.2.0", config={"mfa": True}, data={
            "signing_key": "sandbox-signing-key-7f3a",
            "accounts": {
                "svc-payments": {"enabled": True, "credential_epoch": 1, "role": "service"},
                "adm-ops": {"enabled": True, "credential_epoch": 1, "role": "admin"},
                "svc-backup": {"enabled": True, "credential_epoch": 1, "role": "service"},
            },
            "sessions": [{"id": "sess-001", "account": "svc-payments", "src_ip": "10.30.1.31"},
                         {"id": "sess-002", "account": "adm-ops", "src_ip": "10.10.3.40"}],
        })
    elif kind == "db":
        base.update(version="15.6", config={"auth_mode": "token"}, data={"records": [_rec(i) for i in range(1, 41)]})
    elif kind == "app":
        base.update(version="3.8.2", config={"service_account": "svc-payments", "role": "standby" if name == "standby" else "primary"}, data={})
    elif kind == "portal":
        base.update(version="2.3.1", config={"template_eval": True, "debug": True}, data={})
    return base


class SandboxManager:
    def __init__(self) -> None:
        self.runtime = settings.sandbox_runtime
        self.state_dir = self.runtime / "state"
        self.snap_dir = self.runtime / "snapshots"
        self.log_dir = self.runtime / "logs"
        self.backup_dir = self.runtime / "backups"
        self.patch_dir = self.runtime / "patches"
        for d in (self.state_dir, self.snap_dir, self.log_dir, self.backup_dir, self.patch_dir):
            d.mkdir(parents=True, exist_ok=True)
        self.token = secrets.token_hex(16)
        self.procs: dict[str, subprocess.Popen] = {}
        self.cores: dict[str, ServiceCore] = {}
        self.lock = threading.RLock()
        self.mode = "external" if settings.sandbox_external else settings.sandbox_mode
        self.started = False
        self.last_error: str | None = None
        self.client = httpx.Client(timeout=4.0)
        if self.mode == "external":
            self.token = os.environ.get("SANDBOX_MGMT_TOKEN", self.token)

    # ------------------------------------------------------------------ addressing
    def url(self, name: str) -> str:
        if self.mode == "external":
            return os.environ.get(f"SANDBOX_{name.upper()}_URL", f"http://sandbox-{name}:8080")
        return f"http://{settings.sandbox_host}:{settings.sandbox_base_port + SERVICES[name]['offset']}"

    def _check(self, name: str) -> None:
        if name not in ALLOWED:
            raise SandboxError(f"'{name}' is not an authorised sandbox resource")

    @property
    def execution_label(self) -> str:
        return "simulated" if self.mode == "synthetic" else "sandbox"

    # ------------------------------------------------------------------ lifecycle
    def write_golden(self, name: str, overrides: dict[str, Any] | None = None) -> None:
        st = golden_state(name)
        if overrides:
            for k, v in overrides.items():
                if isinstance(v, dict) and isinstance(st.get(k), dict):
                    st[k].update(v)
                else:
                    st[k] = v
        (self.state_dir / f"{name}.json").write_text(json.dumps(st, indent=2), encoding="utf-8")

    def reset(self) -> dict[str, Any]:
        """Stop everything, restore golden images, start fresh."""
        with self.lock:
            self.stop_all()
            for f in self.snap_dir.glob("*.json"):
                f.unlink()
            for name in SERVICES:
                self.write_golden(name)
            if self.mode == "external":  # shared state volume: services re-read their file
                for name in SERVICES:
                    self._request(name, "POST", "/mgmt/reload", {}, mgmt=True)
            return self.start_all()

    def start_all(self) -> dict[str, Any]:
        with self.lock:
            if self.mode == "external":
                self.started = True
                return self.status()
            if self.mode == "local":
                self._kill_stale()
                try:
                    for name in SERVICES:
                        self._spawn(name)
                    for name in SERVICES:
                        self._wait_ready(name)
                except Exception as e:  # fall back to deterministic in-process emulation
                    self.last_error = f"local sandbox unavailable ({e}); using synthetic emulation"
                    self.stop_all()
                    self.mode = "synthetic"
            if self.mode == "synthetic":
                for name in SERVICES:
                    if not (self.state_dir / f"{name}.json").exists():
                        self.write_golden(name)
                    self._load_core(name)
            self.started = True
            return self.status()

    def _load_core(self, name: str) -> None:
        def call(peer: str, method: str, path: str, body: dict | None, headers: dict | None) -> tuple[int, dict]:
            core = self.cores.get(peer)
            if core is None:
                return 503, {"error": f"peer unreachable: {peer} stopped"}
            return core.handle(method, path, headers or {}, body)
        self.cores[name] = ServiceCore(name, self.state_dir / f"{name}.json", self.token, call)

    def _spawn(self, name: str) -> None:
        port = settings.sandbox_base_port + SERVICES[name]["offset"]
        peers = {p: self.url(p) for p in SERVICES[name]["peers"]}
        env = {"SANDBOX_MGMT_TOKEN": self.token, "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
               "PATH": os.environ.get("PATH", "")}
        log = open(self.log_dir / f"{name}.log", "a", encoding="utf-8")
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        self.procs[name] = subprocess.Popen(
            [sys.executable, "-I", str(SANDBOX_DIR / "services" / "svc.py"), "--name", name, "--port", str(port),
             "--state", str(self.state_dir / f"{name}.json"), "--peers", json.dumps(peers)],
            stdout=log, stderr=subprocess.STDOUT, env=env, creationflags=flags, cwd=str(self.runtime),
        )
        self._save_pids()

    def _wait_ready(self, name: str, timeout: float = 8.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            proc = self.procs.get(name)
            if proc is not None and proc.poll() is not None:
                raise SandboxError(f"{name} exited with code {proc.returncode}")
            try:
                self.client.get(self.url(name) + "/version", timeout=0.5)
                return
            except httpx.HTTPError:
                time.sleep(0.1)
        raise SandboxError(f"{name} did not become ready")

    def _save_pids(self) -> None:
        (self.runtime / "pids.json").write_text(json.dumps({n: p.pid for n, p in self.procs.items()}), encoding="utf-8")

    def _kill_stale(self) -> None:
        """Kill sandbox processes left over from a previous backend run (only our own svc.py)."""
        f = self.runtime / "pids.json"
        if not f.exists():
            return
        try:
            for pid in json.loads(f.read_text()).values():
                try:
                    p = psutil.Process(pid)
                    if any("svc.py" in part for part in p.cmdline()):
                        p.kill()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except json.JSONDecodeError:
            pass

    def _stop(self, name: str) -> None:
        if self.mode == "synthetic":
            self.cores.pop(name, None)
            return
        proc = self.procs.pop(name, None)
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        self._save_pids()

    def stop_all(self) -> None:
        with self.lock:
            for name in list(self.procs) + list(self.cores):
                self._stop(name)

    def _start(self, name: str) -> None:
        if self.mode == "synthetic":
            self._load_core(name)
        elif self.mode == "local":
            self._spawn(name)
            self._wait_ready(name)
        elif self.mode == "external":  # services share the state volume; ask them to re-read it
            code, res = self._request(name, "POST", "/mgmt/reload", {}, mgmt=True)
            if code != 200:
                raise SandboxError(f"external reload failed on {name}: {res}")

    # ------------------------------------------------------------------ transport
    def _request(self, name: str, method: str, path: str, body: dict | None = None, headers: dict | None = None,
                 mgmt: bool = False) -> tuple[int, dict]:
        self._check(name)
        hdrs = dict(headers or {})
        if mgmt:
            hdrs["X-Sandbox-Mgmt"] = self.token
        if self.mode == "synthetic":
            core = self.cores.get(name)
            if core is None:
                return 503, {"error": "service stopped"}
            return core.handle(method, path, hdrs, body)
        try:
            r = self.client.request(method, self.url(name) + path, json=body, headers=hdrs)
            try:
                return r.status_code, r.json()
            except ValueError:
                return r.status_code, {"raw": r.text[:200]}
        except httpx.HTTPError as e:
            return 503, {"error": f"unreachable: {e.__class__.__name__}"}

    # ------------------------------------------------------------------ allow-listed operations
    def status(self) -> dict[str, Any]:
        out = {}
        for name, meta in SERVICES.items():
            code, st = self._request(name, "GET", "/mgmt/state", mgmt=True)
            hcode, h = self._request(name, "GET", "/health")
            proc = self.procs.get(name)
            out[name] = {
                "label": meta["label"], "asset": meta["asset"], "kind": meta["kind"],
                "running": code == 200, "pid": proc.pid if proc and proc.poll() is None else None,
                "url": self.url(name) if self.mode != "synthetic" else f"inproc://{name}",
                "version": st.get("version") if code == 200 else None,
                "isolated": st.get("isolated") if code == 200 else None,
                "health": "isolated" if hcode == 403 else ("ok" if hcode == 200 else ("down" if code != 200 else "unhealthy")),
                "health_detail": h, "summary": st.get("summary") if code == 200 else None,
                "config": st.get("config") if code == 200 else None,
            }
        return {"mode": self.mode, "execution": self.execution_label, "services": out, "last_error": self.last_error}

    def state(self, name: str) -> dict[str, Any]:
        code, st = self._request(name, "GET", "/mgmt/state", mgmt=True)
        if code != 200:
            raise SandboxError(f"{name} state unavailable ({code})")
        return st

    def health(self, name: str) -> tuple[int, dict]:
        return self._request(name, "GET", "/health")

    def isolate(self, name: str, isolated: bool = True) -> dict[str, Any]:
        code, res = self._request(name, "POST", "/mgmt/isolate", {"isolated": isolated}, mgmt=True)
        if code != 200:
            raise SandboxError(f"isolation change failed on {name}: {res}")
        return res

    def verify_isolation(self, name: str) -> dict[str, Any]:
        """Independent connectivity checks from an unprivileged peer position."""
        checks = []
        code, res = self._request(name, "GET", "/health")
        checks.append({"check": f"peer -> {name}/health", "status": code, "blocked": code in (403, 503)})
        if name == "portal":
            code2, res2 = self._request("portal", "POST", "/checkout", {"customer": "isolation-probe"})
            checks.append({"check": "internet -> portal/checkout", "status": code2, "blocked": code2 in (403, 503)})
        mcode, st = self._request(name, "GET", "/mgmt/state", mgmt=True)
        checks.append({"check": "management plane reachable", "status": mcode, "blocked": False,
                       "isolated_flag": st.get("isolated") if mcode == 200 else None})
        verified = all(c["blocked"] for c in checks if c["check"] != "management plane reachable") and mcode == 200
        return {"service": name, "verified": verified, "checks": checks}

    def revoke_sessions(self, src_ip: str, rotate_accounts: list[str]) -> dict[str, Any]:
        code, res = self._request("identity", "POST", "/mgmt/sessions/revoke",
                                  {"src_ip": src_ip, "rotate_accounts": rotate_accounts}, mgmt=True)
        if code != 200:
            raise SandboxError(f"session revocation failed: {res}")
        return res

    def tamper(self, name: str, action: str, **kw: Any) -> dict[str, Any]:
        """Synthetic attack simulation used by scenario injection only (never exposed to agents)."""
        return self._request(name, "POST", "/mgmt/tamper", {"action": action, **kw}, mgmt=True)[1]

    def set_libs(self, name: str, libs: dict[str, str]) -> dict[str, Any]:
        return self._request(name, "POST", "/mgmt/libs", {"libs": libs}, mgmt=True)[1]

    def snapshot(self, name: str, label: str) -> dict[str, Any]:
        with self.lock:
            content = (self.state_dir / f"{name}.json").read_text(encoding="utf-8")
            path = self.snap_dir / f"{name}-{label}-{int(time.time() * 1000)}.json"
            path.write_text(content, encoding="utf-8")
            return {"path": str(path), "sha256": hashlib.sha256(content.encode()).hexdigest(), "bytes": len(content)}

    def restore_snapshot(self, name: str, snap: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            path = Path(snap["path"])
            content = path.read_text(encoding="utf-8")
            if hashlib.sha256(content.encode()).hexdigest() != snap["sha256"]:
                raise SandboxError("snapshot integrity check failed")
            self._stop(name)
            shutil.copyfile(path, self.state_dir / f"{name}.json")
            self._start(name)
            return {"restored": True, "from": path.name}

    def apply_config(self, name: str, version: str | None, config: dict[str, Any], remove: list[str] | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"config": config, "remove_config": remove or []}
        if version:
            body["version"] = version
        code, res = self._request(name, "POST", "/mgmt/config", body, mgmt=True)
        if code != 200:
            raise SandboxError(f"config update failed on {name}: {res}")
        return res

    def restart(self, name: str) -> dict[str, Any]:
        with self.lock:
            t0 = time.time()
            old = self.procs.get(name)
            old_pid = old.pid if old else None
            if self.mode == "external":
                code, res = self._request(name, "POST", "/mgmt/reload", {}, mgmt=True)
                return {"service": name, "method": "reload", "status": code, "detail": res}
            self._stop(name)
            self._start(name)
            new = self.procs.get(name)
            return {"service": name, "method": "process-restart" if self.mode == "local" else "core-reload",
                    "old_pid": old_pid, "new_pid": new.pid if new else None, "duration_ms": int((time.time() - t0) * 1000)}

    def redeploy(self, name: str, overrides: dict[str, Any]) -> dict[str, Any]:
        """Clean redeployment from the golden image plus approved overrides (e.g. patched version)."""
        with self.lock:
            t0 = time.time()
            self._stop(name)
            self.write_golden(name, overrides)
            self._start(name)
            new = self.procs.get(name)
            return {"service": name, "method": "clean-redeploy", "image": "golden", "overrides": overrides,
                    "new_pid": new.pid if new else None, "duration_ms": int((time.time() - t0) * 1000)}

    def restore_data(self, name: str, data: Any, digest: str, config: dict[str, Any] | None = None) -> dict[str, Any]:
        code, res = self._request(name, "POST", "/mgmt/restore", {"data": data, "sha256": digest, "config": config or {}}, mgmt=True)
        if code != 200:
            raise SandboxError(f"restore rejected by {name}: {res}")
        return res

    def transaction(self, via: str = "app") -> tuple[int, dict]:
        if via == "portal":
            return self._request("portal", "POST", "/checkout", {"customer": "assurance-synthetic", "amount": 1.0})
        return self._request(via, "POST", "/transaction", {"customer": "assurance-synthetic", "amount": 1.0})

    def probe_portal(self) -> tuple[int, dict]:
        """Independent vulnerability probe; uses management path when portal is isolated."""
        code, res = self._request("portal", "GET", "/probe/template-injection")
        if code == 403:
            st = self.state("portal")
            return 200, {"vulnerable": bool(st["config"].get("template_eval")), "version": st["version"], "via": "management-plane"}
        return code, res

    def data(self, name: str) -> dict[str, Any]:
        return self._request(name, "GET", "/mgmt/data", mgmt=True)[1]

    # ------------------------------------------------------------------ backups (files on disk)
    def write_backup_file(self, backup_id: str, service: str, data: Any) -> tuple[str, str]:
        digest = canonical_sha256(data)
        path = self.backup_dir / f"{backup_id}.json"
        path.write_text(json.dumps({"service": service, "data": data}, indent=1), encoding="utf-8")
        return str(path), digest

    def read_backup_file(self, path: str) -> tuple[Any, str]:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        return payload["data"], canonical_sha256(payload["data"])


sandbox = SandboxManager()
