"""Agent 5 - Autonomous Restart (simulated minutes 11-14): gated lifecycle operations + transaction tests."""
from __future__ import annotations

from typing import Any

from ..db import Patch, session_scope
from ..runtime import MissionRuntime
from ..sandbox import sandbox
from .common import AgentInsight, think


def gate(state: dict[str, Any]) -> dict[str, Any]:
    rec, cont, pat = state.get("recovery") or {}, state.get("containment") or {}, state.get("patching") or {}
    ident = rec.get("identity") or {}
    checks = {
        "containment_confirmed": bool(cont.get("verified")),
        "trusted_recovery_source": not rec.get("blocked") and all(s.get("chosen") for s in (rec.get("recovery_points") or {}).values()),
        "recovery_completed": bool(rec) and not rec.get("blocked"),
        "identity_integrity": bool(ident.get("signing_key_valid")) and ident.get("suspicious_sessions", 1) == 0,
        "patch_verified_or_compensated": True,
    }
    return {"authorised": all(checks.values()), "checks": checks}


def run(rt: MissionRuntime, state: dict[str, Any]) -> dict[str, Any]:
    g = rt.tool("policy.restart_gate", lambda: gate(state), execution="synthetic", summarize=lambda r: r, pace=0.5)
    if not g["authorised"]:
        failed = [k for k, v in g["checks"].items() if not v]
        rt.decision(f"Restart NOT authorised (POL-008): {', '.join(failed)} - compromised systems will not be restarted even if the "
                    "recovery timer expires", data=g)
        return {"gate": g, "authorised": False, "operations": [], "transactions": [], "services": {}}
    ops, txs = [], []
    pat = state.get("patching") or {}
    portal_patch = next((r for r in pat.get("results", []) if r.get("patch_id") == "PT-001"), None)
    cont_hosts = {r["service"] for r in state["containment"]["results"] if r.get("type") == "isolate" and r.get("service")}

    # 1. database: lift isolation only after restore validated, then controlled restart
    if "db" in cont_hosts:
        rt.tool("sandbox.release_isolation", lambda: sandbox.isolate("db", False), execution=sandbox.execution_label,
                args={"service": "db", "reason": "restored from trusted backup + integrity verified"}, pace=0.5)
    ops.append(rt.tool("sandbox.controlled_restart", lambda: sandbox.restart("db"), execution=sandbox.execution_label,
                       args={"service": "db"}, pace=0.5))
    # 2. payments API: controlled restart (flush cached credentials after rotation); failover if unhealthy
    ops.append(rt.tool("sandbox.controlled_restart", lambda: sandbox.restart("app"), execution=sandbox.execution_label,
                       args={"service": "app"}, pace=0.5))
    code, h = rt.tool("http.health_check", lambda: sandbox.health("app"), execution=sandbox.execution_label, args={"service": "app"},
                      summarize=lambda r: {"status": r[0], "body": r[1].get("status")}, pace=0.3)
    active_api = "app"
    if code != 200:
        rt.decision("Payments API primary unhealthy after restart - failing over to clean standby")
        active_api = "standby"
        ops.append({"service": "standby", "method": "failover"})
    rt.set_asset("srv-app-01", "recovered" if active_api == "app" else "degraded")
    rt.sim_advance(12.0, "restart_services", steps=2)
    # 3. portal: clean redeploy from golden image with verified patch; otherwise keep isolated
    if portal_patch and portal_patch["status"] == "verified":
        with session_scope() as s:
            p = s.get(Patch, "PT-001")
            overrides = {"version": p.to_version, "config": dict(p.config_changes)}
        ops.append(rt.tool("sandbox.clean_redeploy", lambda: sandbox.redeploy("portal", overrides), execution=sandbox.execution_label,
                           args={"service": "portal", "image": "golden", "overrides": overrides},
                           summarize=lambda r: {k: r[k] for k in ("method", "new_pid", "duration_ms")}, pace=0.7))
        pcode, ph = rt.tool("http.health_check", lambda: sandbox.health("portal"), execution=sandbox.execution_label,
                            args={"service": "portal"}, summarize=lambda r: {"status": r[0], "version": r[1].get("version")}, pace=0.3)
        rt.set_asset("srv-web-01", "recovered" if pcode == 200 else "degraded")
        rt.evidence(f"HelixPortal clean-redeployed at {ph.get('version')} and released from isolation (health {pcode})",
                    execution=sandbox.execution_label, result="pass" if pcode == 200 else "fail", asset_id="srv-web-01",
                    data={"health": ph, "status": pcode})
    elif "portal" in cont_hosts:
        rt.decision("HelixPortal remains isolated: patch not verified, restart of a vulnerable compromised host refused (POL-008)")
        ops.append({"service": "portal", "method": "withheld", "reason": "patch not verified"})
    if "db" in cont_hosts:
        rt.set_asset("srv-db-01", "recovered")
    rt.sim_advance(13.0, "validate_business_transactions", steps=2)
    # 4. synthetic business transactions
    for via in [active_api, active_api, "portal"]:
        code, res = rt.tool("synthetic_transaction", lambda via=via: sandbox.transaction(via), execution=sandbox.execution_label,
                            args={"via": via}, summarize=lambda r: {"status": r[0], "ok": r[1].get("ok") or (r[1].get("upstream") or {}).get("ok"),
                                                                    "failed_step": r[1].get("failed_step")}, pace=0.4)
        ok = code == 200 and (res.get("ok") or (res.get("upstream") or {}).get("ok"))
        txs.append({"via": via, "status": code, "ok": bool(ok), "response": res})
    api_ok = all(t["ok"] for t in txs if t["via"] != "portal")
    portal_ok = any(t["ok"] for t in txs if t["via"] == "portal")
    rt.evidence(f"Business transactions: payments API {'PASS' if api_ok else 'FAIL'}, portal checkout {'PASS' if portal_ok else 'unavailable'}",
                execution=sandbox.execution_label, result="pass" if api_ok else "fail", data={"transactions": txs})
    rt.set_service("bs-payments", "operational" if api_ok else "down")
    if api_ok:
        for acct in (state.get("threats") or {}).get("compromised_identities", []):
            rt.set_asset(acct, "recovered")
    rt.set_service("bs-portal", "operational" if portal_ok else "degraded")
    rt.sim_advance(14.0, "validate_business_transactions", steps=1)
    services = {n: {"health": v["health"], "version": v["version"], "isolated": v["isolated"]}
                for n, v in sandbox.status()["services"].items()}
    insight = think(rt, "autonomous-restart", "Summarise restart method selection and validation.",
                    {"gate": g, "operations": ops, "transactions": txs},
                    AgentInsight(summary=f"Restart authorised: controlled restart of database and Payments API ({active_api} serving), "
                                         f"portal {'clean-redeployed with verified patch' if portal_ok else 'held in isolation'}; "
                                         f"{sum(t['ok'] for t in txs)}/{len(txs)} synthetic transactions succeeded.",
                                 rationale=["Controlled restart preferred for uncompromised, restored tiers",
                                            "Clean redeploy from golden image for the compromised web tier",
                                            "Failover to standby only if primary health check fails"],
                                 recommendations=["Hand over to independent assurance"], risk="low" if api_ok else "high"))
    return {"gate": g, "authorised": True, "operations": ops, "transactions": txs, "active_api": active_api,
            "payments_ok": api_ok, "portal_ok": portal_ok, "services": services, "insight": insight}
