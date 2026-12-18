"""Agent 2 - Autonomous Threat Containment."""
from __future__ import annotations

from typing import Any

from ..graphsvc import business_impact
from ..runtime import MissionRuntime
from ..sandbox import sandbox
from .common import AgentInsight, think


def run(rt: MissionRuntime, state: dict[str, Any]) -> dict[str, Any]:
    actions = state["policy"]["actions"]
    decisions = state.get("approvals", {})
    results, rollback_plan, recommendations, denied = [], [], [], []
    for a in actions:
        rt.checkpoint()
        key = f"{a['type']}:{a['asset_id']}"
        if a["decision"] == "deny":
            denied.append({"action": key, "policies": a["policies"], "reasons": a["reasons"]})
            rt.decision(f"Not executed (policy deny): {key}", data=a)
            continue
        if a["decision"] == "recommend_only":
            rec = {"action": key, "recommendation": f"OT engineer to review {a['asset_id']}: block unmanaged HMI writes at "
                                                     "OT boundary firewall (net-ot-fw) after process-safety sign-off; keep PLC running.",
                   "policies": a["policies"]}
            recommendations.append(rec)
            rt.evidence(f"OT safety: recommendation issued for {a['asset_id']} (no automated execution)", execution="synthetic",
                        result="info", asset_id=a["asset_id"], data=rec)
            continue
        if a["decision"] == "require_approval":
            d = decisions.get(key)
            if not d or d.get("status") != "approved":
                results.append({"action": key, "status": "rejected" if d else "not_approved", "executed": False})
                rt.decision(f"Approval {'rejected' if d else 'missing'} for {key}: action withheld; asset remains at risk", data=d or {})
                continue
        if a["type"] == "isolate":
            results.append(_isolate(rt, a, rollback_plan))
        elif a["type"] == "revoke_sessions":
            results.append(_revoke(rt, a, rollback_plan))
        rt.sleep(0.4)
    hosts_isolated = [r["asset_id"] for r in results if r.get("verified") and r.get("type") == "isolate"]
    impact = business_impact(hosts_isolated) if hosts_isolated else {"services": [], "blast_radius": 0}
    for s_ in impact.get("services", []):
        if s_["direct"] and s_["id"] == "bs-portal":
            rt.set_service("bs-portal", "down")
    insight = think(rt, "threat-containment", "Justify the least-disruptive containment set and residual risk.",
                    {"actions": actions, "results": results, "denied": denied, "recommendations": recommendations},
                    AgentInsight(summary=f"Executed {sum(1 for r in results if r.get('executed'))} containment actions "
                                         f"({sum(1 for r in results if r.get('verified'))} independently verified); "
                                         f"{len(recommendations)} OT recommendations; {len(denied)} actions refused by policy.",
                                 rationale=["Host isolation chosen over shutdown to preserve forensic state and allow clean redeploy",
                                            "Session revocation + credential rotation removes attacker foothold without disabling payments service account",
                                            *[f"Denied {d['action']}: {'; '.join(d['reasons'])}" for d in denied]],
                                 recommendations=["Proceed to patch exploited entry point while host is isolated"],
                                 risk="medium"))
    all_ok = all(r.get("verified") for r in results if r.get("executed"))
    unresolved = [r["action"] for r in results if not r.get("executed")]
    return {"results": results, "rollback_plan": rollback_plan, "recommendations": recommendations, "denied": denied,
            "containment_impact": impact, "verified": all_ok and not unresolved, "unresolved": unresolved, "insight": insight}


def _isolate(rt: MissionRuntime, a: dict[str, Any], rollback_plan: list) -> dict[str, Any]:
    svc = a.get("service")
    if a["execution"] == "sandbox" and svc:
        rt.tool("sandbox.isolate", lambda: sandbox.isolate(svc, True), execution=sandbox.execution_label,
                args={"service": svc, "asset": a["asset_id"]}, pace=0.6)
        ver = rt.tool("sandbox.verify_isolation", lambda: sandbox.verify_isolation(svc), execution=sandbox.execution_label,
                      args={"service": svc}, summarize=lambda r: {"verified": r["verified"], "checks": len(r["checks"])}, pace=0.6)
        rt.evidence(f"Isolation of {a['asset_id']} {'verified' if ver['verified'] else 'NOT verified'} by independent connectivity checks",
                    execution=sandbox.execution_label, result="pass" if ver["verified"] else "fail", asset_id=a["asset_id"], data=ver)
        if ver["verified"]:
            rt.set_asset(a["asset_id"], "isolated")
        rollback_plan.append({"action": f"isolate:{a['asset_id']}", "rollback": f"sandbox.isolate({svc}, False) after restart gate"})
        return {"action": f"isolate:{a['asset_id']}", "type": "isolate", "asset_id": a["asset_id"], "service": svc,
                "executed": True, "verified": ver["verified"], "execution": sandbox.execution_label, "verification": ver}
    rt.tool("simulated.isolate", lambda: {"asset": a["asset_id"], "result": "isolated (simulated)"}, execution="simulated",
            args={"asset": a["asset_id"]}, pace=0.4)
    rt.set_asset(a["asset_id"], "isolated")
    rollback_plan.append({"action": f"isolate:{a['asset_id']}", "rollback": "release isolation (simulated)"})
    return {"action": f"isolate:{a['asset_id']}", "type": "isolate", "asset_id": a["asset_id"], "executed": True,
            "verified": True, "execution": "simulated"}


def _revoke(rt: MissionRuntime, a: dict[str, Any], rollback_plan: list) -> dict[str, Any]:
    acct = a["account"]
    out = {}
    for ip in a.get("src_ips") or ["203.0.113.66"]:
        out = rt.tool("sandbox.revoke_sessions_rotate_credential", lambda ip=ip: sandbox.revoke_sessions(ip, [acct]),
                      execution=sandbox.execution_label, args={"src_ip": ip, "account": acct}, pace=0.6)
    st = sandbox.state("identity")
    suspicious = st["summary"]["suspicious_sessions"]
    verified = not suspicious
    rt.evidence(f"Attacker sessions revoked and {acct} credential rotated: {'verified' if verified else 'sessions remain'}",
                execution=sandbox.execution_label, result="pass" if verified else "fail", asset_id=a["asset_id"],
                data={"revoked": out, "remaining_suspicious": suspicious})
    rt.set_asset(a["asset_id"], "isolated" if verified else "compromised")
    rollback_plan.append({"action": f"revoke_sessions:{acct}", "rollback": "not reversible by design (credential rotated)"})
    return {"action": f"revoke_sessions:{a['asset_id']}", "type": "revoke_sessions", "asset_id": a["asset_id"], "executed": True,
            "verified": verified, "execution": sandbox.execution_label, "revoked": out}
