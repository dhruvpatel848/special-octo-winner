"""Threat detection, business dependency analysis and policy/authorisation check stages."""
from __future__ import annotations

from typing import Any

from .. import policy
from ..db import BusinessService, session_scope
from ..detection import run_detection
from ..graphsvc import business_impact, recovery_sequence
from ..runtime import MissionRuntime
from ..sandbox import SERVICES, sandbox
from .common import AgentInsight, think

ASSET_TO_SVC = {m["asset"]: n for n, m in SERVICES.items()}


def detect(rt: MissionRuntime, state: dict[str, Any]) -> dict[str, Any]:
    res = rt.tool("rule_engine.evaluate", lambda: run_detection(rt.mission_id), execution="synthetic",
                  summarize=lambda r: {"events_scanned": r["events_scanned"], "rule_hits": r["rule_hits"],
                                       "findings": len(r["findings"])}, pace=1.0)
    for f in res["findings"]:
        status = {"compromised": "compromised", "ot_targeted": "suspicious"}.get(f["role"], "suspicious")
        if "R-FIM-RANSOM" in f["rules"]:
            status = "compromised"
        rt.set_asset(f["asset_id"], status)
        rt.evidence(f"{f['severity'].upper()} {f['role']} - {f['hostname']}: {', '.join(f['rules'])} (confidence {f['confidence']:.2f})",
                    execution="synthetic", result="info", asset_id=f["asset_id"],
                    data={k: f[k] for k in ("rules", "sources", "confidence", "severity", "kev_exposed", "vulnerabilities")} |
                    {"events": sorted({i for h in f["hits"] for i in h["event_ids"]})})
        rt.sleep(0.35)
    for acct in res["compromised_identities"]:
        rt.set_asset(acct, "compromised")
    insight = think(rt, "threat-detection", "Explain the attack chain and the most likely attacker objective.",
                    {"findings": [{k: v for k, v in f.items() if k != "hits"} for f in res["findings"]],
                     "attacker_ips": res["attacker_ips"], "accounts": res["accounts"]},
                    AgentInsight(summary=f"Correlated {len(res['findings'])} threat findings from {res['rule_hits']} rule hits: "
                                         f"credential abuse of {', '.join(res['accounts']) or 'n/a'} from {', '.join(res['attacker_ips']) or 'n/a'}, "
                                         f"compromise of {', '.join(res['compromised_hosts']) or 'none'}, data impact on {', '.join(res['data_impact']) or 'none'}.",
                                 rationale=[f"{f['hostname']}: {', '.join(f['rules'])} across {', '.join(f['sources'])}" for f in res["findings"][:5]],
                                 recommendations=["Isolate compromised hosts", "Revoke attacker sessions and rotate service credential",
                                                  "Patch exploited entry point", "Recover tampered data from trusted backup"],
                                 risk="critical"))
    res["insight"] = insight
    return res


def dependencies(rt: MissionRuntime, state: dict[str, Any]) -> dict[str, Any]:
    th = state["threats"]
    targets = sorted(set(th["compromised_hosts"] + th["data_impact"] + th["ot_targets"]))
    impact = rt.tool("graph.business_impact", lambda: business_impact(targets), execution="synthetic",
                     args={"assets": targets}, summarize=lambda r: {"blast_radius": r["blast_radius"],
                                                                     "services": [s["name"] for s in r["services"]]}, pace=0.8)
    seqs = {}
    for s_ in impact["services"]:
        seqs[s_["id"]] = rt.tool("graph.recovery_sequence", lambda sid=s_["id"]: recovery_sequence(sid), execution="synthetic",
                                 args={"service": s_["id"]}, summarize=lambda r: [x["asset_id"] for x in r], pace=0.3)
    # Live functional probe of the payments service through the real sandbox chain
    code, tx = rt.tool("sandbox.transaction_probe", lambda: sandbox.transaction("app"), execution=sandbox.execution_label,
                       summarize=lambda r: {"status": r[0], "ok": r[1].get("ok"), "failed_step": r[1].get("failed_step")}, pace=0.5)
    payments_ok = code == 200 and tx.get("ok")
    rt.evidence(f"Payments transaction probe: {'OK' if payments_ok else 'FAILED at ' + str(tx.get('failed_step'))}",
                execution=sandbox.execution_label, result="pass" if payments_ok else "fail", asset_id="srv-app-01",
                data={"status": code, "response": tx})
    with session_scope() as s:
        all_bs = {b.id: b.to_dict() for b in s.query(BusinessService).all()}
    for s_ in impact["services"]:
        if s_["id"] == "bs-payments":
            rt.set_service("bs-payments", "operational" if payments_ok else "down")
        elif s_["direct"]:
            rt.set_service(s_["id"], "degraded")
    insight = think(rt, "defense-orchestrator", "Assess business impact and prioritise recovery.",
                    {"impact": impact, "sequences": seqs, "payments_probe": tx},
                    AgentInsight(summary=f"Blast radius {impact['blast_radius']} assets across {len(impact['services'])} business services; "
                                         f"${impact['revenue_at_risk_per_hour']:,}/h revenue at risk. Online Payments is "
                                         f"{'operational' if payments_ok else 'DOWN'} (live sandbox probe).",
                                 rationale=[f"{s_['name']} ({s_['tier']}, RTO {s_['rto_minutes']}m): {', '.join(s_['affected_assets'])}" for s_ in impact["services"]],
                                 recommendations=["Prioritise tier-0 Online Payments within 15-minute objective",
                                                  "Restore identity before database, database before application"],
                                 risk="critical" if not payments_ok else "high"))
    from . import attack_path
    ap = attack_path.analyze_attack_paths(6)
    return {"impact": impact, "recovery_sequences": seqs, "payments_probe": {"status": code, "response": tx, "ok": payments_ok},
            "attack_paths": ap["paths"], "weak_links": ap["weak_links"], "ci_validations": ap["ci_validations"],
            "services": all_bs, "insight": insight}


def policy_check(rt: MissionRuntime, state: dict[str, Any]) -> dict[str, Any]:
    integ = rt.tool("policy.integrity_check", policy.integrity_check, execution="synthetic",
                    summarize=lambda r: {"ok": r["ok"], "policies": r["policies"], "fingerprint": r["fingerprint"][:12]}, pace=0.5)
    if not integ["ok"]:
        rt.decision("Mandatory security check failed: policy integrity violated - workflow progression blocked",
                    data=integ)
        return {"integrity": integ, "actions": [], "blocked": True,
                "block_reason": f"policy integrity failure (disabled mandatory: {integ['disabled_mandatory']}, tampered: {integ['tampered']})"}
    th = state["threats"]
    findings = {f["asset_id"]: f for f in th["findings"]}
    actions = []
    for host in th["compromised_hosts"]:
        f = findings[host]
        actions.append({"type": "isolate", "asset_id": host, "service": ASSET_TO_SVC.get(host),
                        "confidence": f["confidence"], "sources": len(f["sources"])})
    for acct in th["accounts"]:
        conf = max((f["confidence"] for f in th["findings"] if "R-AUTH-BRUTE" in f["rules"]), default=0.0)
        srcs = max((len(f["sources"]) for f in th["findings"] if "R-AUTH-BRUTE" in f["rules"]), default=0)
        actions.append({"type": "revoke_sessions", "asset_id": f"id-{acct}", "service": "identity", "account": acct,
                        "src_ips": th["attacker_ips"], "confidence": conf, "sources": max(srcs, 2)})
    for ot in th["ot_targets"]:
        f = findings[ot]
        src_asset = next((h["details"].get("src_asset") for h in f["hits"] if h["rule"] == "R-OT-UNAUTH-WRITE"), None)
        if src_asset:
            actions.append({"type": "isolate", "asset_id": src_asset, "confidence": f["confidence"], "sources": 2})
        # automated playbook suggestion that the policy engine must refuse
        actions.append({"type": "shutdown", "asset_id": ot, "confidence": f["confidence"], "sources": len(f["sources"]),
                        "origin": "legacy SOAR playbook PB-17 (emergency stop)"})
    evaluated = []
    for a in actions:
        res = policy.evaluate(a)
        evaluated.append({**a, **{k: res[k] for k in ("decision", "execution", "policies", "reasons")}})
        verb = {"allow": "ALLOWED", "require_approval": "APPROVAL REQUIRED", "recommend_only": "RECOMMEND ONLY", "deny": "DENIED"}[res["decision"]]
        rt.decision(f"{verb}: {a['type']} {a['asset_id']}" + (f" - {'; '.join(res['reasons'])}" if res["reasons"] else ""),
                    data={"action": a, "evaluation": res})
        rt.sleep(0.4)
    mandatory_unmet = [a for a in evaluated if a["type"] == "isolate" and a["decision"] == "deny" and "POL-004" in a["policies"]]
    blocked = bool(mandatory_unmet) and not any(a["decision"] in ("allow", "require_approval") for a in evaluated if a["type"] == "isolate")
    return {"integrity": integ, "actions": evaluated, "blocked": blocked,
            "block_reason": "insufficient evidence for mandatory containment" if blocked else None,
            "requires_approval": [a for a in evaluated if a["decision"] == "require_approval"]}
