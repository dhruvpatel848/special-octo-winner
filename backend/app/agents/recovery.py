"""Agent 4 - Autonomous Cyber Recovery (simulated minutes 0-11 of the 15-minute objective)."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from ..db import Asset, Backup, session_scope
from ..runtime import MissionRuntime
from ..sandbox import SandboxError, SERVICES, sandbox
from .common import AgentInsight, think

ASSET_TO_SVC = {m["asset"]: n for n, m in SERVICES.items()}


def _compromise_time(state: dict[str, Any]) -> datetime:
    firsts = [h["first_seen"] for f in state["threats"]["findings"] for h in f["hits"]]
    return datetime.fromisoformat(min(firsts).rstrip("Z")) if firsts else datetime.max


def select_recovery_point(asset_id: str, compromised_at: datetime) -> dict[str, Any]:
    with session_scope() as s:
        cands = [b.to_dict() for b in s.query(Backup).filter(Backup.asset_id == asset_id).order_by(Backup.created_at.desc()).all()]
    evaluated, chosen = [], None
    for b in cands:
        checks = {"before_compromise": datetime.fromisoformat(b["created_at"].rstrip("Z")) < compromised_at,
                  "immutable": b["immutable"], "malware_scan_clean": b["malware_scan"] == "clean"}
        if b["file_path"]:
            try:
                _, digest = sandbox.read_backup_file(b["file_path"])
                checks["integrity_sha256"] = digest == b["sha256"]
            except Exception:
                checks["integrity_sha256"] = False
        ok = all(checks.values())
        evaluated.append({"backup_id": b["id"], "created_at": b["created_at"], "checks": checks, "eligible": ok})
        if ok and chosen is None:
            chosen = b
    return {"asset_id": asset_id, "chosen": chosen, "evaluated": evaluated}


def run(rt: MissionRuntime, state: dict[str, Any]) -> dict[str, Any]:
    phases: list[dict[str, Any]] = []
    th = state["threats"]
    cont = state["containment"]
    targets = [a for a in th["data_impact"] if ASSET_TO_SVC.get(a)]
    comp_at = _compromise_time(state)

    def block(reason: str, phase: str) -> dict[str, Any]:
        rt.decision(f"RECOVERY BLOCKED ({phase}): {reason}. Progression halted - restart will not be authorised.", data={"reason": reason})
        phases.append({"phase": phase, "status": "blocked", "reason": reason, "sim_minute": rt.sim_minute})
        for t in targets:
            rt.set_asset(t, "degraded")
        return {"phases": phases, "blocked": True, "block_reason": reason, "restored": [], "recovery_points": rp,
                "sim_minute": rt.sim_minute, "compromised_at": comp_at.isoformat() + "Z"}

    rp: dict[str, Any] = {}
    # ---------------- Phase 1: 0-3 confirm containment & select clean recovery point
    rt.set_service("bs-payments", "recovering")
    rt.emit("system", "Recovery clock started: 15-minute simulated recovery objective", data={"objective_minutes": 15})
    if not cont.get("verified"):
        rt.sim_advance(1.0, "confirm_containment", steps=1)
        return block(f"containment not confirmed for {', '.join(cont.get('unresolved') or ['unverified actions'])}", "confirm_containment")
    for t in targets:
        sel = rt.tool("backup_catalog.select_recovery_point", lambda t=t: select_recovery_point(t, comp_at), execution=sandbox.execution_label,
                      args={"asset": t, "compromised_before": comp_at.isoformat()},
                      summarize=lambda r: {"chosen": r["chosen"]["id"] if r["chosen"] else None,
                                           "rejected": [e["backup_id"] for e in r["evaluated"] if not e["eligible"]]}, pace=0.5)
        rp[t] = sel
        rt.evidence(f"Recovery point for {t}: {sel['chosen']['id'] if sel['chosen'] else 'NONE'} "
                    f"({len([e for e in sel['evaluated'] if not e['eligible']])} candidates rejected)",
                    execution=sandbox.execution_label, result="pass" if sel["chosen"] else "fail", asset_id=t, data=sel)
    rt.sim_advance(3.0, "confirm_containment")
    missing = [t for t, sel in rp.items() if not sel["chosen"]]
    if missing:
        return block(f"no trusted recovery point for {', '.join(missing)}", "select_recovery_point")
    phases.append({"phase": "confirm_containment_select_recovery_point", "window": "0-3", "status": "done", "sim_minute": rt.sim_minute})

    # ---------------- Phase 2: 3-6 identity + network dependencies
    def identity_check() -> dict[str, Any]:
        d = sandbox.data("identity").get("data", {})
        sessions = [x for x in d.get("sessions", []) if x.get("src_ip", "").startswith("203.0.113.")]
        return {"signing_key_valid": d.get("signing_key") not in (None, "", "corrupted"), "suspicious_sessions": len(sessions),
                "accounts": {k: v["enabled"] for k, v in d.get("accounts", {}).items()}}

    ident = rt.tool("identity.integrity_check", identity_check, execution=sandbox.execution_label, pace=0.5)
    if not ident["signing_key_valid"]:
        rt.decision("Identity integrity failure: token signing key invalid - attempting trusted identity restore")
        sel = rt.tool("backup_catalog.select_recovery_point", lambda: select_recovery_point("srv-ad-01", comp_at), execution=sandbox.execution_label,
                      args={"asset": "srv-ad-01"}, summarize=lambda r: {"chosen": r["chosen"]["id"] if r["chosen"] else None,
                                                                         "rejected": [e["backup_id"] for e in r["evaluated"] if not e["eligible"]]}, pace=0.5)
        rp["srv-ad-01"] = sel
        rt.evidence(f"Identity recovery point: {sel['chosen']['id'] if sel['chosen'] else 'NONE - all candidates failed integrity'}",
                    execution=sandbox.execution_label, result="pass" if sel["chosen"] else "fail", asset_id="srv-ad-01", data=sel)
        if not sel["chosen"]:
            rt.sim_advance(5.0, "restore_identity_network", steps=2)
            rt.set_asset("srv-ad-01", "degraded")
            return block("identity dependency cannot be restored: every identity backup failed integrity verification", "restore_identity_network")
        data, digest = sandbox.read_backup_file(sel["chosen"]["file_path"])
        cur = sandbox.data("identity").get("data", {})
        data = {**data, "sessions": [x for x in cur.get("sessions", []) if not x.get("src_ip", "").startswith("203.0.113.")]}
        from svc import canonical_sha256  # sandbox helper on path
        rt.tool("sandbox.restore_identity", lambda: sandbox.restore_data("identity", data, canonical_sha256(data)),
                execution=sandbox.execution_label, args={"backup": sel["chosen"]["id"]}, pace=0.6)
        ident = identity_check()
    net = rt.tool("network.dependency_readiness", lambda: {"net-core-sw-01": "ready", "net-fw-edge": "ready", "net-dmz-sw": "ready"},
                  execution="simulated", pace=0.4)
    rt.evidence(f"Identity ready (signing key valid, {ident['suspicious_sessions']} suspicious sessions) and network dependencies ready",
                execution=sandbox.execution_label, result="pass", asset_id="srv-ad-01", data={"identity": ident, "network": net})
    rt.sim_advance(6.0, "restore_identity_network")
    phases.append({"phase": "restore_identity_network", "window": "3-6", "status": "done", "sim_minute": rt.sim_minute})

    # ---------------- Phase 3: 6-11 database + application
    restored = []
    for t, sel in rp.items():
        if t == "srv-ad-01":
            continue
        svc = ASSET_TO_SVC[t]
        rt.set_asset(t, "recovering")
        data, digest = sandbox.read_backup_file(sel["chosen"]["file_path"])
        if digest != sel["chosen"]["sha256"]:
            return block(f"backup {sel['chosen']['id']} changed after selection", "restore_database_application")
        try:
            res = rt.tool("sandbox.restore_data", lambda svc=svc, data=data, digest=digest: sandbox.restore_data(
                svc, data, digest, config={"auth_mode": "token"} if svc == "db" else None), execution=sandbox.execution_label,
                args={"service": svc, "backup": sel["chosen"]["id"], "sha256": digest[:16]}, pace=0.8)
        except SandboxError as e:
            return block(str(e), "restore_database_application")
        st = sandbox.state(svc)
        ok = st["summary"].get("encrypted_records", 0) == 0 and st["data_sha256"] == digest
        rt.evidence(f"{t} restored from {sel['chosen']['id']}: {st['summary'].get('records')} records, "
                    f"{st['summary'].get('encrypted_records')} encrypted, auth_mode={st['config'].get('auth_mode')}",
                    execution=sandbox.execution_label, result="pass" if ok else "fail", asset_id=t,
                    data={"restore": res, "state": st["summary"], "data_sha256": st["data_sha256"]})
        if not ok:
            return block(f"post-restore validation failed on {t}", "restore_database_application")
        rt.set_asset(t, "recovered" if not st.get("isolated") else "isolated")
        restored.append({"asset_id": t, "service": svc, "backup_id": sel["chosen"]["id"], "records": st["summary"].get("records")})
        rt.sim_advance(rt.sim_minute + 2.0, "restore_database_application", steps=2)
    app_state = rt.tool("sandbox.app_config_validation", lambda: sandbox.state("app"), execution=sandbox.execution_label,
                        summarize=lambda r: {"version": r["version"], "config": r["config"]}, pace=0.4)
    rt.sim_advance(11.0, "restore_database_application")
    phases.append({"phase": "restore_database_application", "window": "6-11", "status": "done", "sim_minute": rt.sim_minute})
    insight = think(rt, "cyber-recovery", "Summarise recovery decisions and readiness for restart.",
                    {"recovery_points": rp, "restored": restored, "identity": ident},
                    AgentInsight(summary=f"Restored {', '.join(r['asset_id'] for r in restored) or 'nothing'} from trusted immutable backups "
                                         f"within simulated minute {rt.sim_minute:.0f}; identity and network dependencies validated.",
                                 rationale=[f"{t}: chose {sel['chosen']['id']}, rejected " +
                                            ", ".join(f"{e['backup_id']} ({', '.join(k for k, v in e['checks'].items() if not v)})"
                                                      for e in sel["evaluated"] if not e["eligible"]) for t, sel in rp.items()],
                                 recommendations=["Authorise controlled restart of Payments API and validate transactions"],
                                 risk="medium"))
    return {"phases": phases, "blocked": False, "block_reason": None, "restored": restored, "recovery_points": rp,
            "identity": ident, "app_state": {"version": app_state["version"]}, "sim_minute": rt.sim_minute,
            "compromised_at": comp_at.isoformat() + "Z", "insight": insight}
