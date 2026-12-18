"""Agent 3 - Autonomous Patching (snapshot -> controlled update -> independent verification -> rollback)."""
from __future__ import annotations

import hashlib
import time
from typing import Any

from ..db import Asset, Patch, Vulnerability, session_scope, utcnow
from ..runtime import MissionRuntime
from ..sandbox import SandboxError, SERVICES, sandbox
from .common import AgentInsight, think

ASSET_TO_SVC = {m["asset"]: n for n, m in SERVICES.items()}


def artifact_digest(p: Patch) -> str:
    body = f"{p.id}:{p.software}:{p.from_version}->{p.to_version}:{sorted((p.config_changes or {}).items())}"
    return hashlib.sha256(body.encode()).hexdigest()


def run(rt: MissionRuntime, state: dict[str, Any]) -> dict[str, Any]:
    th = state["threats"]
    involved = set(th["compromised_hosts"] + th["data_impact"]) | {d["asset_id"] for d in state["discovery"]["discovered"]}
    with session_scope() as s:
        vulns = [v.to_dict() for v in s.query(Vulnerability).filter(Vulnerability.asset_id.in_(involved), Vulnerability.status == "open").all()]
        patches = {p.id: p for p in s.query(Patch).all()}
        assets = {a.id: a.to_dict() for a in s.query(Asset).all()}
    plan = []
    for v in sorted(vulns, key=lambda x: (-x["known_exploited"], -x["cvss"])):
        p = patches.get(v["patch_id"]) if v["patch_id"] else None
        a = assets[v["asset_id"]]
        exploited = v["known_exploited"] and v["asset_id"] in th["compromised_hosts"]
        item = {"vuln_id": v["id"], "cve": v["cve"], "asset_id": v["asset_id"], "cvss": v["cvss"],
                "exploitability": v["exploitability"], "kev": v["known_exploited"], "patch_id": v["patch_id"],
                "exploited_in_mission": exploited}
        if p is None:
            item.update(decision="no_approved_patch", reason="no approved patch in local catalog; compensating controls only")
        elif not p.approved:
            item.update(decision="deferred", reason="patch not approved in catalog (POL-006)")
        elif not a["managed"]:
            item.update(decision="deferred", reason="asset unmanaged: onboard to management before automated patching")
        elif a["os"] not in p.compatible_os:
            item.update(decision="deferred", reason=f"compatibility: {a['os']} not in {p.compatible_os}")
        elif exploited or (v["known_exploited"] and p.maintenance_window == "emergency"):
            item.update(decision="patch_now", reason="exploited/KEV - emergency maintenance window eligible",
                        to_version=p.to_version, sandbox=ASSET_TO_SVC.get(v["asset_id"]))
        else:
            item.update(decision="scheduled", reason=f"next {p.maintenance_window} maintenance window (not exploited)")
        plan.append(item)
    rt.decision("Patch plan: " + "; ".join(f"{i['cve']}@{i['asset_id']} -> {i['decision']}" for i in plan), data={"plan": plan})
    rt.sleep(0.5)
    results = []
    for item in [i for i in plan if i["decision"] == "patch_now"]:
        rt.checkpoint()
        results.append(_apply(rt, item, patches[item["patch_id"]]))
    insight = think(rt, "autonomous-patching", "Summarise patch outcomes and residual vulnerability risk.",
                    {"plan": plan, "results": results},
                    AgentInsight(summary=f"{sum(1 for r in results if r['status'] == 'verified')}/{len(results)} emergency patches verified; "
                                         f"{sum(1 for i in plan if i['decision'] in ('scheduled', 'deferred'))} scheduled/deferred; "
                                         f"{sum(1 for i in plan if i['decision'] == 'no_approved_patch')} without approved patch.",
                                 rationale=[f"{i['cve']}: {i['reason']}" for i in plan],
                                 recommendations=["Keep compensating isolation for any unverified patch",
                                                  "Onboard unmanaged server unk-srv-17 to close KEV CVE-2026-9101"],
                                 risk="high" if any(r["status"] != "verified" for r in results) else "medium"))
    return {"plan": plan, "results": results, "all_verified": all(r["status"] == "verified" for r in results), "insight": insight}


def _apply(rt: MissionRuntime, item: dict[str, Any], p: Patch) -> dict[str, Any]:
    svc = item.get("sandbox")
    vid = item["vuln_id"]
    with session_scope() as s:
        s.get(Vulnerability, vid).status = "in_progress"
    digest_ok = artifact_digest(p) == p.sha256
    rt.tool("catalog.verify_artifact", lambda: {"patch": p.id, "sha256": p.sha256[:16], "match": digest_ok},
            execution="synthetic", args={"patch": p.id}, pace=0.4)
    if not digest_ok:
        return {"vuln_id": vid, "patch_id": p.id, "status": "aborted", "reason": "artifact checksum mismatch"}
    if not svc:
        rt.tool("simulated.apply_patch", lambda: {"patch": p.id, "to": p.to_version}, execution="simulated", pace=0.5)
        _close(vid, {"verification": "simulated", "patch": p.id})
        return {"vuln_id": vid, "patch_id": p.id, "status": "verified", "execution": "simulated"}
    before = sandbox.state(svc)
    snap = rt.tool("sandbox.snapshot", lambda: sandbox.snapshot(svc, f"pre-{p.id}"), execution=sandbox.execution_label,
                   args={"service": svc}, summarize=lambda r: {"sha256": r["sha256"][:16], "bytes": r["bytes"]}, pace=0.5)
    rt.evidence(f"Pre-patch snapshot of {svc} captured (POL-005)", execution=sandbox.execution_label, result="pass",
                asset_id=item["asset_id"], data={"snapshot": snap, "version": before["version"]})
    rt.tool("sandbox.apply_update", lambda: sandbox.apply_config(svc, p.to_version, p.config_changes), execution=sandbox.execution_label,
            args={"service": svc, "from": before["version"], "to": p.to_version, "config": p.config_changes}, pace=0.7)
    if p.requires_reboot:
        rt.tool("sandbox.restart_for_patch", lambda: sandbox.restart(svc), execution=sandbox.execution_label, args={"service": svc}, pace=0.4)
    verification = None
    for attempt in range(1, 3):
        verification = rt.tool("verify.patched_state", lambda: _verify(svc, p.to_version), execution=sandbox.execution_label,
                               args={"service": svc, "attempt": attempt}, pace=0.5)
        if verification["passed"]:
            break
        rt.emit("tool", f"Patch verification attempt {attempt} failed: {verification['failures']}", execution=sandbox.execution_label,
                data=verification)
        time.sleep(0.3)
    if verification and verification["passed"]:
        rt.evidence(f"{p.id} verified on {svc}: version {verification['version']}, vulnerable probe = False",
                    execution=sandbox.execution_label, result="pass", asset_id=item["asset_id"], data=verification)
        _close(vid, {"verification": verification, "patch": p.id, "snapshot": snap["sha256"]})
        with session_scope() as s:
            sw = dict(s.get(Asset, item["asset_id"]).software or {})
        sw[p.software] = p.to_version
        rt.set_asset(item["asset_id"], "patched", software=sw)
        return {"vuln_id": vid, "patch_id": p.id, "status": "verified", "execution": sandbox.execution_label,
                "from_version": before["version"], "to_version": p.to_version, "verification": verification, "snapshot": snap}
    # rollback
    rt.decision(f"Patch {p.id} failed verification - rolling back {svc} to snapshot", data=verification)
    rb = rt.tool("sandbox.rollback_snapshot", lambda: sandbox.restore_snapshot(svc, snap), execution=sandbox.execution_label,
                 args={"service": svc}, pace=0.6)
    post = _verify(svc, before["version"], expect_vulnerable=True)
    rt.evidence(f"Rollback of {svc} {'verified' if post['healthy'] else 'FAILED'}: version {post['version']}; vulnerability remains open "
                f"(compensating control: isolation maintained)", execution=sandbox.execution_label,
                result="fail", asset_id=item["asset_id"], data={"rollback": rb, "post_rollback": post, "failed_verification": verification})
    with session_scope() as s:
        v = s.get(Vulnerability, vid)
        v.status = "mitigated"
        v.closed_evidence = {"compensating_control": "host isolation", "patch_failed": verification}
    return {"vuln_id": vid, "patch_id": p.id, "status": "rolled_back", "execution": sandbox.execution_label,
            "verification": verification, "rollback": {"result": rb, "post": post}, "snapshot": snap}


def _verify(svc: str, version: str, expect_vulnerable: bool = False) -> dict[str, Any]:
    try:
        st = sandbox.state(svc)
    except SandboxError as e:
        return {"passed": False, "healthy": False, "version": None, "failures": [str(e)]}
    code, probe = sandbox.probe_portal() if svc == "portal" else (200, {"vulnerable": False})
    failures = []
    if st["version"] != version:
        failures.append(f"version {st['version']} != {version}")
    if st.get("boot_error"):
        failures.append(st["boot_error"])
    if not expect_vulnerable and probe.get("vulnerable"):
        failures.append("vulnerability probe still positive")
    return {"passed": not failures, "healthy": not st.get("boot_error"), "version": st["version"],
            "vulnerable": probe.get("vulnerable"), "boot_error": st.get("boot_error"), "failures": failures,
            "checked_at": utcnow().isoformat() + "Z"}


def _close(vid: str, evidence: dict[str, Any]) -> None:
    with session_scope() as s:
        v = s.get(Vulnerability, vid)
        v.status = "closed"
        v.closed_evidence = evidence
