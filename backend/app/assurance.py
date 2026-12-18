"""Independent Assurance Engine.

Deliberately separate from the agents that executed actions: it does not read their outputs as truth.
It re-derives every verdict directly from the sandbox, the backup files and SQLite.
"""
from __future__ import annotations

from typing import Any

from .db import AuditEvent, Asset, Backup, Vulnerability, session_scope
from .sandbox import SandboxError, sandbox


def _check(name: str, mandatory: bool, fn) -> dict[str, Any]:
    try:
        verdict, evidence = fn()
    except SandboxError as e:
        verdict, evidence = "INCONCLUSIVE", {"error": str(e)}
    except Exception as e:  # noqa: BLE001
        verdict, evidence = "INCONCLUSIVE", {"error": f"{e.__class__.__name__}: {e}"}
    return {"check": name, "mandatory": mandatory, "verdict": verdict, "evidence": evidence}


def run_assurance(mission_id: str, compromised_hosts: list[str], selected_backups: dict[str, str]) -> dict[str, Any]:
    exe = sandbox.execution_label
    checks = []

    def containment():
        out, ok = [], True
        ident = sandbox.data("identity").get("data", {})
        bad_sessions = [s for s in ident.get("sessions", []) if s.get("src_ip", "").startswith("203.0.113.")]
        out.append({"attacker_sessions": len(bad_sessions)})
        ok &= not bad_sessions
        svc_map = {"srv-web-01": "portal", "srv-db-01": "db", "srv-app-01": "app"}
        for h in compromised_hosts:
            svc = svc_map.get(h)
            if not svc:
                continue
            st = sandbox.state(svc)
            if svc == "portal":
                vulnerable = bool(st["config"].get("template_eval"))
                safe = st["isolated"] or not vulnerable
                iso = sandbox.verify_isolation(svc) if st["isolated"] else None
                out.append({"host": h, "isolated": st["isolated"], "vulnerable": vulnerable, "isolation_check": iso and iso["verified"], "safe": safe})
                ok &= safe and (iso is None or iso["verified"])
            elif svc == "db":
                enc = st["summary"].get("encrypted_records", 0)
                safe = enc == 0 and st["config"].get("auth_mode") == "token"
                out.append({"host": h, "isolated": st["isolated"], "auth_mode": st["config"].get("auth_mode"),
                            "encrypted_records": enc, "safe": safe or st["isolated"]})
                ok &= safe or st["isolated"]
        return ("PASS" if ok else "FAIL"), {"targets": out}

    def vuln_closure():
        with session_scope() as s:
            v = s.get(Vulnerability, "VULN-001")
            db_status = v.status if v else None
        code, probe = sandbox.probe_portal()
        st = sandbox.state("portal")
        closed = not probe.get("vulnerable") and st["version"] == "2.3.4"
        consistent = (db_status == "closed") == closed
        verdict = "PASS" if closed and consistent else "FAIL"
        return verdict, {"probe": probe, "version": st["version"], "registry_status": db_status, "registry_consistent": consistent}

    def backup_integrity():
        results = []
        with session_scope() as s:
            for asset, bid in selected_backups.items():
                b = s.get(Backup, bid)
                _, digest = sandbox.read_backup_file(b.file_path)
                results.append({"asset": asset, "backup": bid, "catalog_sha256": b.sha256[:16], "file_sha256": digest[:16],
                                "match": digest == b.sha256})
        if not results:
            return "INCONCLUSIVE", {"reason": "no backup was used"}
        return ("PASS" if all(r["match"] for r in results) else "FAIL"), {"backups": results}

    def identity_integrity():
        d = sandbox.data("identity").get("data", {})
        key_ok = d.get("signing_key") not in (None, "", "corrupted")
        rotated = d.get("accounts", {}).get("svc-payments", {}).get("credential_epoch", 1) > 1
        ok = key_ok and rotated
        return ("PASS" if ok else "FAIL"), {"signing_key_valid": key_ok, "svc_payments_credential_rotated": rotated,
                                            "accounts_enabled": {k: v["enabled"] for k, v in d.get("accounts", {}).items()}}

    def availability():
        res = {}
        for svc in ("identity", "db", "app"):
            code, body = sandbox.health(svc)
            res[svc] = code
        ok = all(c == 200 for c in res.values())
        return ("PASS" if ok else "FAIL"), {"health": res}

    def transactions():
        code, res = sandbox.transaction("app")
        pcode, pres = sandbox.transaction("portal")
        ok = code == 200 and res.get("ok")
        return ("PASS" if ok else "FAIL"), {"payments_api": {"status": code, "ok": res.get("ok"), "failed_step": res.get("failed_step")},
                                            "portal_checkout": {"status": pcode, "ok": (pres.get("upstream") or {}).get("ok")}}

    def ot_safety():
        with session_scope() as s:
            ot_ids = {a.id for a in s.query(Asset).filter(Asset.zone == "ot").all()}
            events = s.query(AuditEvent).filter(AuditEvent.mission_id == mission_id, AuditEvent.kind == "tool",
                                                AuditEvent.execution.in_(["sandbox", "simulated"])).all()
            touched = [e.message for e in events if (e.data.get("args") or {}).get("asset") in ot_ids]
        return ("PASS" if not touched else "FAIL"), {"automated_ot_actions": touched, "ot_assets": len(ot_ids)}

    checks.append(_check("Containment effective", True, containment))
    checks.append(_check("Vulnerability closure (CVE-2026-31337)", True, vuln_closure))
    checks.append(_check("Backup integrity", True, backup_integrity))
    checks.append(_check("Identity integrity", True, identity_integrity))
    checks.append(_check("Service availability", True, availability))
    checks.append(_check("Business transactions", True, transactions))
    checks.append(_check("OT safety (no automated OT actions)", True, ot_safety))
    mand = [c for c in checks if c["mandatory"]]
    if any(c["verdict"] == "FAIL" for c in mand):
        overall = "FAIL"
    elif any(c["verdict"] == "INCONCLUSIVE" for c in mand):
        overall = "INCONCLUSIVE"
    else:
        overall = "PASS"
    return {"overall": overall, "checks": checks, "execution": exe, "closure_allowed": overall == "PASS"}
