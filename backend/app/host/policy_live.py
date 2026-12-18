"""Deterministic policy evaluation for actions on the live host (HP-001..HP-011)."""
from __future__ import annotations

from typing import Any

import psutil

from ..db import Policy, session_scope
from . import probe, workload

ORDER = ["allow", "require_approval", "recommend_only", "deny"]


def _on() -> dict[str, Policy]:
    with session_scope() as s:
        return {p.id: p for p in s.query(Policy).all() if p.enabled}


def evaluate(action: dict[str, Any], incident: dict[str, Any] | None = None) -> dict[str, Any]:
    """action = {type, target, asset_id, ...}; returns decision allow|require_approval|recommend_only|deny."""
    pols = _on()
    decision, hits, reasons = "allow", [], []

    def esc(new: str, pid: str, why: str) -> None:
        nonlocal decision
        hits.append(pid)
        reasons.append(why)
        if ORDER.index(new) > ORDER.index(decision):
            decision = new

    t = action["type"]
    if t == "kill_process":
        pid = int(action["pid"])
        name = (action.get("name") or "").lower()
        try:
            p = psutil.Process(pid)
            name = p.name().lower()
            exe = p.exe()
        except psutil.Error:
            exe = None
        if "HP-001" in pols and (pid in (0, 4) or name in probe.PROTECTED_PROCESS_NAMES):
            esc("deny", "HP-001", f"{name or pid} is an OS-critical/security process")
        if "HP-001" in pols and exe and exe.lower().startswith(r"c:\windows\system32") and not action.get("untrusted"):
            esc("deny", "HP-001", "image located in System32 and not flagged as untrusted")
        if "HP-002" in pols and pid in probe.platform_pids():
            esc("deny", "HP-002", "process belongs to the defense platform")
        if "HP-003" in pols:
            esc("require_approval", "HP-003", "terminating a process on the live host requires human approval")
    if t in ("kill_process", "block_ip") and "HP-004" in pols and incident is not None:
        prm = pols["HP-004"].params
        if incident.get("confidence", 0) < prm.get("min_confidence", 0.7) or incident.get("independent_sources", 0) < prm.get("min_sources", 2):
            esc("deny", "HP-004", f"insufficient evidence (confidence {incident.get('confidence', 0):.2f}, "
                                  f"{incident.get('independent_sources', 0)} sources)")
    if t == "quarantine_file" and "HP-005" in pols:
        path = action["target"]
        www = str(workload.WWW.resolve()).lower()
        if not (probe.in_user_writable(path) or path.lower().startswith(www)):
            esc("deny", "HP-005", "file is outside user-writable locations and the protected web root")
    if t == "remove_autorun" and "HP-006" in pols:
        if action["target"].upper().startswith("HKLM") and not probe.is_admin():
            esc("recommend_only", "HP-006", "HKLM autorun removal needs elevation; issued as recommendation")
    if t == "block_ip" and "HP-007" in pols and not probe.is_admin():
        esc("recommend_only", "HP-007", "platform is not elevated: firewall block issued as a recommendation")
    if t in ("restart_service", "restore_content", "harden_credentials") and "HP-008" in pols:
        if action.get("asset_id") not in pols["HP-008"].params.get("allow", []):
            esc("deny", "HP-008", "target is not a registered protected workload")
    if t == "restore_content" and "HP-009" in pols:
        v = workload.verify_baseline()
        if not v["ok"]:
            esc("deny", "HP-009", f"golden baseline failed integrity verification: {v}")
    if t == "modify_policy":
        esc("deny", "HP-010", "agents may not modify security policies")
    return {"decision": decision, "execution": "host" if decision in ("allow", "require_approval") else "recommendation",
            "policies": sorted(set(hits)), "reasons": reasons}
