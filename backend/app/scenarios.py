"""Demonstration scenarios and their (synthetic) attack injection."""
from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

from .db import Backup, TelemetryEvent, session_scope
from .sandbox import sandbox
from .seed import ATTACKER_IP, COMPROMISE_AT

SCENARIOS: dict[str, dict[str, Any]] = {
    "success": {"title": "Successful autonomous mission", "expected": "completed",
                "description": "Ransomware-style intrusion via vulnerable portal. Full contain -> patch -> recover -> restart -> assure -> "
                               "agent factory generates an OT parser (one activation approval)."},
    "critical_approval": {"title": "Critical asset approval", "expected": "completed (after approval)",
                          "description": "Attacker also gains a shell on the critical Payments DB. Isolation requires human approval (POL-001)."},
    "patch_failure": {"title": "Patch failure + rollback", "expected": "blocked",
                      "description": "Patched HelixPortal fails post-install verification (library drift). Snapshot rollback, compensating isolation, "
                                     "assurance FAILs vulnerability closure and blocks mission closure."},
    "ot_safety": {"title": "OT safety restriction", "expected": "completed",
                  "description": "Unmanaged HMI writes PLC line-2 tags. OT actions become recommendations; legacy playbook PLC shutdown is denied (POL-003)."},
    "recovery_failure": {"title": "Recovery failure", "expected": "blocked",
                         "description": "Identity signing key corrupted and every identity backup fails integrity. Recovery is blocked and restart refused."},
    "agent_validation_failure": {"title": "Agent validation failure", "expected": "completed_with_warnings",
                                 "description": "Factory generator produces unsafe code (socket egress + permission escalation), then a logic regression. "
                                                "Both rejected; nothing is registered as active."},
}


def inject(scenario: str) -> list[str]:
    """Apply the synthetic attack state for a scenario. Returns a list of human-readable injection notes."""
    notes = []
    # Core intrusion effects in the sandbox (always)
    sandbox.tamper("db", "encrypt_records")
    sandbox.tamper("identity", "attacker_session", account="svc-payments", src_ip=ATTACKER_IP)
    notes += ["db: 80% of synthetic payment rows replaced with SYNTHETIC-HELIXLOCK markers; auth_mode -> trust",
              f"identity: attacker session for svc-payments from {ATTACKER_IP}"]
    extra: list[dict[str, Any]] = []
    if scenario == "critical_approval":
        extra += [
            dict(ts=COMPROMISE_AT - timedelta(minutes=8), source="netflow", event_type="lateral_connection", asset_id="srv-db-01",
                 payload={"src": "10.20.1.21", "dst": "10.40.1.41", "dst_port": 22, "bytes": 18211, "note": "portal -> payments DB SSH"}, severity="high"),
            dict(ts=COMPROMISE_AT - timedelta(minutes=7), source="edr", event_type="process_start", asset_id="srv-db-01",
                 payload={"process": "postgres", "child": "bash -i", "parent_user": "postgres", "indicator": "interactive shell under DB service (synthetic)"},
                 severity="critical"),
        ]
        notes.append("srv-db-01: interactive shell + lateral SSH from portal (critical asset)")
    if scenario == "ot_safety":
        for i in range(3):
            extra.append(dict(ts=COMPROMISE_AT + timedelta(minutes=10 + i), source="ot_passive", event_type="ot_flow", asset_id=None,
                              payload={"src": "10.50.1.21", "dst": "10.50.1.11", "protocol": "CIP", "function": "write_tag",
                                       "tag": "LINE2_SPEED_SETPOINT", "value": 180 + i * 20, "packets": 3}, severity="high"))
        notes.append("OT: unmanaged HMI 10.50.1.21 writing LINE2_SPEED_SETPOINT on PLC line 2")
    if scenario == "patch_failure":
        sandbox.set_libs("portal", {"libhelix": "2.9"})
        notes.append("portal: runtime library drift libhelix 3.1 -> 2.9 (patched build requires >=3.0)")
    if scenario == "recovery_failure":
        sandbox.tamper("identity", "corrupt_signing_key")
        with session_scope() as s:
            for b in s.query(Backup).filter(Backup.asset_id == "srv-ad-01").all():
                if b.file_path:
                    p = Path(b.file_path)
                    p.write_text(p.read_text(encoding="utf-8").replace("sandbox-signing-key-7f3a", "sandbox-signing-key-0000"), encoding="utf-8")
        notes.append("identity: token signing key corrupted; identity backups BKP-004/BKP-005 modified (integrity mismatch)")
    if extra:
        with session_scope() as s:
            for e in extra:
                s.add(TelemetryEvent(**e, parsed=True, parser=e["source"], injected_by=scenario))
    return notes
