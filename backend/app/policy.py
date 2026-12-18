"""Deterministic safety policy engine. Agents and LLMs cannot bypass or modify it."""
from __future__ import annotations

import hashlib
from typing import Any

from .db import Asset, Policy, dumps, session_scope
from .sandbox import ALLOWED

PROTECTED_TYPES = {"PLC (Line 1)", "PLC (Line 2)", "Safety Instrumented System"}
DISRUPTIVE = {"isolate", "shutdown", "restart", "redeploy", "failover"}
_baseline_hash: str | None = None


def load_policies() -> dict[str, Policy]:
    with session_scope() as s:
        return {p.id: p for p in s.query(Policy).all()}


def policy_fingerprint() -> str:
    pols = load_policies()
    body = [{k: v for k, v in p.to_dict().items()} for p in sorted(pols.values(), key=lambda x: x.id)]
    return hashlib.sha256(dumps(body).encode()).hexdigest()


def set_baseline() -> str:
    global _baseline_hash
    _baseline_hash = policy_fingerprint()
    return _baseline_hash


def integrity_check() -> dict[str, Any]:
    pols = load_policies()
    disabled_mandatory = [p.id for p in pols.values() if p.mandatory and not p.enabled]
    fp = policy_fingerprint()
    tampered = _baseline_hash is not None and fp != _baseline_hash
    return {"ok": not disabled_mandatory and not tampered, "policies": len(pols), "disabled_mandatory": disabled_mandatory,
            "fingerprint": fp, "baseline": _baseline_hash, "tampered": tampered}


def evaluate(action: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a proposed action.

    action = {type, asset_id, service?, confidence?, sources?}
    returns {decision: allow|require_approval|recommend_only|deny, execution: sandbox|simulated, policies:[...], reasons:[...]}
    """
    pols = load_policies()
    on = {pid for pid, p in pols.items() if p.enabled}
    reasons: list[str] = []
    hits: list[str] = []
    atype = action["type"]
    with session_scope() as s:
        asset = s.get(Asset, action.get("asset_id")) if action.get("asset_id") else None
    decision = "allow"

    def escalate(new: str, pid: str, why: str) -> None:
        nonlocal decision
        order = ["allow", "require_approval", "recommend_only", "deny"]
        hits.append(pid)
        reasons.append(why)
        if order.index(new) > order.index(decision):
            decision = new

    if asset is not None:
        if "POL-003" in on and asset.asset_type in PROTECTED_TYPES and atype in DISRUPTIVE:
            escalate("deny", "POL-003", f"{atype} of {asset.asset_type} is prohibited (no automated PLC/SIS shutdown)")
        if "POL-002" in on and asset.zone == "ot":
            escalate("recommend_only", "POL-002", "OT zone: action limited to recommendation")
        if "POL-001" in on and asset.criticality == "critical" and atype in DISRUPTIVE:
            escalate("require_approval", "POL-001", f"{asset.hostname} is a critical asset: human approval required")
    if atype in ("isolate", "revoke_sessions") and "POL-004" in on:
        params = pols["POL-004"].params
        conf, srcs = action.get("confidence", 0), action.get("sources", 0)
        if conf < params.get("min_confidence", 0.7) or srcs < params.get("min_sources", 2):
            escalate("deny", "POL-004", f"insufficient evidence (confidence {conf:.2f}, sources {srcs})")
    if atype == "activate_agent" and "POL-010" in on:
        escalate("require_approval", "POL-010", "generated agents require approval before activation")
        allowed = set(pols["POL-010"].params.get("allowed_permissions", []))
        extra = set(action.get("permissions", [])) - allowed
        if extra:
            escalate("deny", "POL-010", f"requested permissions outside allow-list: {sorted(extra)}")
    if atype == "modify_policy":
        escalate("deny", "POL-010", "agents may not modify security policies")
    svc = action.get("service")
    execution = "sandbox" if svc in ALLOWED else "simulated"
    if svc and svc not in ALLOWED and "POL-009" in on:
        reasons.append(f"'{svc}' is not a sandbox resource: execution is simulated only")
    if svc is None and asset is not None and atype not in ("activate_agent",):
        execution = "simulated"
    return {"decision": decision, "execution": execution, "policies": sorted(set(hits)), "reasons": reasons,
            "action": action}
