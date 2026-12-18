"""Disposable sandbox microservice (stdlib only).

One script plays five roles in the authorised sandbox:
  identity  - fictional identity provider (accounts, sessions, token introspection)
  app       - Payments API (primary)          -> calls identity + db
  standby   - Payments API clean standby       -> calls identity + db
  db        - Payments database (synthetic records)
  portal    - deliberately vulnerable test app ("HelixPortal" 2.3.1, synthetic flaw)

Nothing here is a real exploit. "Vulnerable" means a config flag that an independent
probe can detect. "Isolation" is enforced by the service's host-level network policy:
while isolated, every non-management request is refused and outbound peer calls are blocked.

Management endpoints (/mgmt/*) require the X-Sandbox-Mgmt token that only the
backend SandboxManager holds.

The ServiceCore class is transport-agnostic so the same logic can run in-process
(synthetic mode) or behind ThreadingHTTPServer (local / container mode).
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

PeerCaller = Callable[[str, str, str, dict | None, dict | None], tuple[int, dict]]


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class ServiceCore:
    def __init__(self, name: str, state_path: Path, mgmt_token: str, peer_caller: PeerCaller | None = None):
        self.name = name
        self.state_path = Path(state_path)
        self.mgmt_token = mgmt_token
        self.peer_caller = peer_caller
        self.lock = threading.RLock()
        self.started_at = time.time()
        self.state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.boot_error = self._boot_checks()

    # ------------------------------------------------------------------ helpers
    @property
    def kind(self) -> str:
        return self.state["kind"]

    def save(self) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_path)

    def _boot_checks(self) -> str | None:
        reqs = self.state.get("config", {}).get("requires", {})
        libs = self.state.get("libs", {})
        for lib, minimum in reqs.items():
            have = libs.get(lib)
            if have is None or _vtuple(have) < _vtuple(minimum):
                return f"dependency check failed: {lib}>={minimum} required, found {have or 'none'}"
        return None

    def _peer(self, peer: str, method: str, path: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
        if self.state.get("isolated"):
            return 451, {"error": "outbound blocked by sandbox network policy (source isolated)"}
        if self.peer_caller is None:
            return 503, {"error": "no peer transport"}
        return self.peer_caller(peer, method, path, body, headers or {})

    # ------------------------------------------------------------------ dispatch
    def handle(self, method: str, path: str, headers: dict[str, str], body: dict | None) -> tuple[int, dict]:
        headers = {k.lower(): v for k, v in headers.items()}
        with self.lock:
            if path.startswith("/mgmt/"):
                if not hmac.compare_digest(headers.get("x-sandbox-mgmt", ""), self.mgmt_token):
                    return 401, {"error": "management token required"}
                return self._mgmt(method, path, body or {})
            if self.state.get("isolated"):
                return 403, {"error": "blocked by sandbox network policy", "isolated": True, "service": self.name}
            if path == "/health":
                if self.boot_error:
                    return 500, {"status": "unhealthy", "error": self.boot_error, "service": self.name,
                                 "version": self.state["version"]}
                return 200, {"status": "ok", "service": self.name, "kind": self.kind,
                             "version": self.state["version"], "uptime_s": round(time.time() - self.started_at, 2)}
            if path == "/version":
                return 200, {"service": self.name, "version": self.state["version"]}
            handler = getattr(self, f"_{self.kind}", None)
            if handler is None:
                return 404, {"error": "unknown kind"}
            if self.boot_error:
                return 503, {"error": self.boot_error}
            return handler(method, path, headers, body or {})

    # ------------------------------------------------------------------ management plane
    def _mgmt(self, method: str, path: str, body: dict) -> tuple[int, dict]:
        st = self.state
        if path == "/mgmt/state":
            data = st.get("data", {})
            return 200, {"name": self.name, "kind": self.kind, "version": st["version"], "config": st.get("config", {}),
                         "isolated": st.get("isolated", False), "libs": st.get("libs", {}),
                         "boot_error": self.boot_error, "data_sha256": canonical_sha256(data),
                         "summary": self._summary()}
        if path == "/mgmt/isolate":
            st["isolated"] = bool(body.get("isolated", True))
            self.save()
            return 200, {"isolated": st["isolated"]}
        if path == "/mgmt/config":
            if "version" in body:
                st["version"] = body["version"]
            st.setdefault("config", {}).update(body.get("config", {}))
            for key in body.get("remove_config", []):
                st["config"].pop(key, None)
            self.save()
            return 200, {"version": st["version"], "config": st["config"], "restart_required": True}
        if path == "/mgmt/libs":
            st.setdefault("libs", {}).update(body.get("libs", {}))
            self.save()
            return 200, {"libs": st["libs"]}
        if path == "/mgmt/data":
            return 200, {"data": st.get("data", {}), "sha256": canonical_sha256(st.get("data", {}))}
        if path == "/mgmt/restore":
            data, digest = body.get("data"), body.get("sha256")
            if data is None or canonical_sha256(data) != digest:
                return 422, {"error": "restore payload failed integrity verification"}
            st["data"] = data
            st.setdefault("config", {}).update(body.get("config", {}))
            self.save()
            return 200, {"restored": True, "sha256": digest}
        if path == "/mgmt/tamper":
            # Synthetic attack simulation used only by scenario injection.
            return 200, self._tamper(body)
        if path == "/mgmt/sessions/revoke":
            ip = body.get("src_ip")
            sessions = st.get("data", {}).get("sessions", [])
            kept = [s for s in sessions if s.get("src_ip") != ip and s.get("account") not in body.get("accounts", [])]
            st["data"]["sessions"] = kept
            for acct in body.get("rotate_accounts", []):
                a = st["data"]["accounts"].get(acct)
                if a:
                    a["credential_epoch"] += 1
            self.save()
            return 200, {"revoked": len(sessions) - len(kept), "remaining": len(kept)}
        if path == "/mgmt/reload":
            self.state = json.loads(self.state_path.read_text(encoding="utf-8"))
            self.boot_error = self._boot_checks()
            self.started_at = time.time()
            return 200, {"reloaded": True, "boot_error": self.boot_error}
        return 404, {"error": "unknown management op"}

    def _summary(self) -> dict:
        d = self.state.get("data", {})
        if self.kind == "db":
            recs = d.get("records", [])
            return {"records": len(recs), "encrypted_records": sum(1 for r in recs if r.get("encrypted")),
                    "auth_mode": self.state.get("config", {}).get("auth_mode")}
        if self.kind == "identity":
            return {"accounts": len(d.get("accounts", {})), "sessions": len(d.get("sessions", [])),
                    "suspicious_sessions": [s for s in d.get("sessions", []) if s.get("src_ip", "").startswith("203.0.113.")]}
        if self.kind == "portal":
            return {"template_eval": self.state.get("config", {}).get("template_eval")}
        return {}

    def _tamper(self, body: dict) -> dict:
        action = body.get("action")
        st = self.state
        if action == "encrypt_records" and self.kind == "db":
            recs = st["data"]["records"]
            n = 0
            for i, r in enumerate(recs):
                if i % 5 != 4:  # 80% of rows
                    r.clear()
                    r.update({"id": f"row-{i}", "encrypted": True, "blob": "SYNTHETIC-HELIXLOCK-" + hashlib.sha1(str(i).encode()).hexdigest()[:16]})
                    n += 1
            st["config"]["auth_mode"] = "trust"
            self.save()
            return {"tampered_records": n}
        if action == "attacker_session" and self.kind == "identity":
            st["data"]["sessions"].append({"id": "sess-x91", "account": body.get("account", "svc-payments"),
                                           "src_ip": body.get("src_ip", "203.0.113.66")})
            self.save()
            return {"session_added": True}
        if action == "corrupt_signing_key" and self.kind == "identity":
            st["data"]["signing_key"] = "corrupted"
            self.save()
            return {"corrupted": True}
        return {"noop": True}

    # ------------------------------------------------------------------ service roles
    def _identity(self, method: str, path: str, headers: dict, body: dict) -> tuple[int, dict]:
        d = self.state["data"]
        if path == "/auth" and method == "POST":
            acct = d["accounts"].get(body.get("account", ""))
            if not acct or not acct.get("enabled"):
                return 401, {"error": "account disabled or unknown"}
            if d.get("signing_key") in (None, "", "corrupted"):
                return 503, {"error": "identity integrity failure: signing key invalid"}
            token = hmac.new(d["signing_key"].encode(), f"{body['account']}:{acct['credential_epoch']}".encode(), "sha256").hexdigest()
            return 200, {"token": f"{body['account']}.{acct['credential_epoch']}.{token}"}
        if path == "/introspect" and method == "POST":
            tok = body.get("token", "")
            try:
                account, epoch, sig = tok.split(".")
            except ValueError:
                return 200, {"active": False}
            acct = d["accounts"].get(account)
            if not acct or str(acct["credential_epoch"]) != epoch or d.get("signing_key") in (None, "", "corrupted"):
                return 200, {"active": False}
            expected = hmac.new(d["signing_key"].encode(), f"{account}:{epoch}".encode(), "sha256").hexdigest()
            return 200, {"active": hmac.compare_digest(sig, expected), "account": account}
        return 404, {"error": "not found"}

    def _db(self, method: str, path: str, headers: dict, body: dict) -> tuple[int, dict]:
        recs = self.state["data"]["records"]
        if self.state.get("config", {}).get("auth_mode") != "trust":
            tok = headers.get("x-auth-token", "")
            code, res = self._peer("identity", "POST", "/introspect", {"token": tok})
            if code != 200 or not res.get("active"):
                return 401, {"error": "database authentication failed", "identity_status": code}
        if path == "/query":
            enc = sum(1 for r in recs if r.get("encrypted"))
            return 200, {"records": len(recs), "encrypted": enc, "integrity": "ok" if enc == 0 else "compromised",
                         "total_amount": round(sum(r.get("amount", 0) for r in recs if not r.get("encrypted")), 2)}
        if path == "/write" and method == "POST":
            if any(r.get("encrypted") for r in recs):
                return 409, {"error": "database integrity compromised; writes refused"}
            rec = {"id": f"txn-{len(recs) + 1:05d}", "customer": body.get("customer", "synthetic"),
                   "amount": float(body.get("amount", 1.0)), "status": "settled"}
            recs.append(rec)
            self.save()
            return 200, {"written": rec}
        return 404, {"error": "not found"}

    def _app(self, method: str, path: str, headers: dict, body: dict) -> tuple[int, dict]:
        if path == "/transaction" and method == "POST":
            steps = []
            code, res = self._peer("identity", "POST", "/auth", {"account": self.state["config"].get("service_account", "svc-payments")})
            steps.append({"step": "authenticate", "status": code})
            if code != 200:
                return 502, {"ok": False, "failed_step": "authenticate", "detail": res, "steps": steps}
            tok = res["token"]
            code, res = self._peer("db", "GET", "/query", None, {"X-Auth-Token": tok})
            steps.append({"step": "read_ledger", "status": code})
            if code != 200 or res.get("integrity") != "ok":
                return 502, {"ok": False, "failed_step": "read_ledger", "detail": res, "steps": steps}
            code, res = self._peer("db", "POST", "/write", {"customer": body.get("customer", "synthetic-check"),
                                                           "amount": body.get("amount", 1.0)}, {"X-Auth-Token": tok})
            steps.append({"step": "write_payment", "status": code})
            if code != 200:
                return 502, {"ok": False, "failed_step": "write_payment", "detail": res, "steps": steps}
            return 200, {"ok": True, "served_by": self.name, "version": self.state["version"], "txn": res["written"], "steps": steps}
        return 404, {"error": "not found"}

    def _portal(self, method: str, path: str, headers: dict, body: dict) -> tuple[int, dict]:
        cfg = self.state.get("config", {})
        if path == "/":
            return 200, {"service": "HelixPortal", "version": self.state["version"]}
        if path == "/probe/template-injection":
            # Synthetic, harmless probe: reports whether the vulnerable feature flag is enabled.
            return 200, {"vulnerable": bool(cfg.get("template_eval")), "debug": bool(cfg.get("debug")),
                         "version": self.state["version"]}
        if path == "/checkout" and method == "POST":
            code, res = self._peer("app", "POST", "/transaction", body)
            return code, {"portal": "HelixPortal", "upstream": res}
        return 404, {"error": "not found"}


def _vtuple(v: str) -> tuple[int, ...]:
    out = []
    for part in str(v).split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        out.append(int(digits or 0))
    return tuple(out)


# ---------------------------------------------------------------------- HTTP transport
def http_peer_caller(peers: dict[str, str]) -> PeerCaller:
    def call(peer: str, method: str, path: str, body: dict | None, headers: dict | None) -> tuple[int, dict]:
        base = peers.get(peer)
        if not base:
            return 503, {"error": f"peer {peer} not configured"}
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=3) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except Exception:
                return e.code, {"error": str(e)}
        except Exception as e:  # connection refused etc.
            return 503, {"error": f"peer unreachable: {e.__class__.__name__}"}
    return call


def serve(name: str, port: int, state_path: Path, peers: dict[str, str], host: str = "127.0.0.1") -> None:
    token = os.environ.get("SANDBOX_MGMT_TOKEN", "")
    if not token:
        print("SANDBOX_MGMT_TOKEN missing", file=sys.stderr)
        sys.exit(2)
    # In compose the backend writes golden state into the shared volume at startup; wait for it.
    deadline = time.time() + float(os.environ.get("SANDBOX_STATE_WAIT_S", "180"))
    while not state_path.exists():
        if time.time() > deadline:
            print(f"state file {state_path} never appeared", file=sys.stderr)
            sys.exit(3)
        time.sleep(1)
    core = ServiceCore(name, state_path, token, http_peer_caller(peers))

    class Handler(BaseHTTPRequestHandler):
        def _do(self, method: str) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = None
            if length:
                try:
                    body = json.loads(self.rfile.read(length))
                except json.JSONDecodeError:
                    body = {}
            code, res = core.handle(method, self.path.split("?")[0], dict(self.headers), body)
            payload = json.dumps(res).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:  # noqa: N802
            self._do("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._do("POST")

        def log_message(self, *args: Any) -> None:  # silence
            pass

    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    print(f"sandbox service {name} listening on {host}:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--state", required=True)
    ap.add_argument("--peers", default="{}")
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()
    serve(a.name, a.port, Path(a.state), json.loads(a.peers), a.host)
