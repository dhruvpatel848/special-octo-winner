"""Windows patch assessment and hardening for the live host defense mission.

Design:
  assess_*  - read-only posture checks (safe to call repeatedly)
  apply_*   - configuration changes (some need elevation)
  verify_*  - post-change validation

Each apply_ returns a dict with 'ok', 'detail', 'needs_admin', 'needs_reboot'.
"""
from __future__ import annotations

import json
import subprocess
import time
from typing import Any

from . import probe, workload

IS_WINDOWS = probe.IS_WINDOWS

# Maps posture finding IDs to auto-applicable remediation functions
_REMEDIATIONS: dict[str, str] = {
    "POS-AV-RTP":    "enable_defender_rtp",
    "POS-AV-SIG":    "update_defender_signatures",
    "POS-AV-TAMPER": "enable_tamper_protection",
    "POS-SMB1":      "disable_smb1",
    "POS-GUEST":     "disable_guest_account",
    "WL-LOCKOUT":    "harden_workload_credential",
}
# Findings that require admin to fix
_NEEDS_ADMIN = {"POS-AV-RTP", "POS-AV-TAMPER", "POS-SMB1", "POS-FW-Domain", "POS-FW-Private", "POS-FW-Public"}


def _ps_set(command: str, timeout: float = 20.0) -> dict[str, Any]:
    """Run a PowerShell command that mutates state. Returns {ok, output, error}."""
    if not IS_WINDOWS:
        return {"ok": False, "output": "", "error": "not Windows"}
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             f"$ProgressPreference='SilentlyContinue'; {command}"],
            capture_output=True, text=True, timeout=timeout,
            creationflags=probe.CREATE_NO_WINDOW,
        )
        out = (r.stdout or "").strip()
        err = (r.stderr or "").strip()
        return {"ok": r.returncode == 0, "output": out[:500], "error": err[:300] if err else None}
    except Exception as e:
        return {"ok": False, "output": "", "error": str(e)[:300]}


# ---------------------------------------------------------------------------- read-only assessment

def assess_pending_windows_updates() -> dict[str, Any]:
    """Query WUA for pending security updates (read-only). May take 5-15 s on slow machines."""
    if not IS_WINDOWS:
        return {"available": [], "count": 0, "critical": 0, "error": "not Windows"}
    raw = probe._ps(
        "try {"
        "  $s=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher();"
        "  $r=$s.Search(\"IsInstalled=0 AND Type='Software' AND IsHidden=0\");"
        "  $r.Updates | Select Title,MsrcSeverity,IsMandatory,MaxDownloadSize | ConvertTo-Json -Depth 2 -Compress"
        "} catch { Write-Output '[]' }",
        timeout=30,
    )
    updates = []
    if raw:
        rows = raw if isinstance(raw, list) else ([raw] if isinstance(raw, dict) else [])
        for u in rows:
            updates.append({
                "title": u.get("Title", ""),
                "severity": u.get("MsrcSeverity") or "unspecified",
                "mandatory": bool(u.get("IsMandatory")),
                "size_mb": round((u.get("MaxDownloadSize") or 0) / 2**20, 1),
            })
    critical = sum(1 for u in updates if u["severity"] in ("Critical", "Important"))
    return {"available": updates, "count": len(updates), "critical": critical}


def assess_patchable_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Classify posture findings by whether this platform can auto-remediate them."""
    is_admin = probe.is_admin()
    auto, recommend, manual = [], [], []
    for f in findings:
        fid = f["id"]
        fn = _REMEDIATIONS.get(fid)
        if not fn:
            # Firewall profiles have dynamic IDs
            if fid.startswith("POS-FW-"):
                fn = "enable_firewall_profile"
            elif fid.startswith("POS-NOPW-"):
                fn, recommend = None, recommend + [{"id": fid, "reason": "password policy change requires admin", "recommendation": f["fixed_version"]}]
                continue
        if fn is None:
            manual.append({"id": fid, "reason": "no automated remediation", "recommendation": f["fixed_version"]})
            continue
        needs_admin = fid in _NEEDS_ADMIN
        if needs_admin and not is_admin:
            recommend.append({"id": fid, "fn": fn, "reason": "requires elevation", "recommendation": f["fixed_version"]})
        else:
            auto.append({"id": fid, "fn": fn, "title": f["title"], "cvss": f["cvss"], "finding": f})
    # Sort by CVSS descending
    auto.sort(key=lambda x: -x["cvss"])
    return {"auto_apply": auto, "recommend": recommend, "manual": manual,
            "counts": {"auto": len(auto), "recommend": len(recommend), "manual": len(manual)}}


# ---------------------------------------------------------------------------- apply operations

def enable_defender_rtp() -> dict[str, Any]:
    r = _ps_set("Set-MpPreference -DisableRealtimeMonitoring $false")
    if r["ok"]:
        # verify
        time.sleep(1)
        st = probe._ps("Get-MpComputerStatus | Select RealTimeProtectionEnabled") or {}
        r["verified"] = bool(st.get("RealTimeProtectionEnabled"))
    return {"action": "enable_defender_rtp", **r, "needs_reboot": False}


def update_defender_signatures() -> dict[str, Any]:
    r = _ps_set("Update-MpSignature", timeout=120)
    if r["ok"]:
        time.sleep(2)
        st = probe._ps("Get-MpComputerStatus | Select AntivirusSignatureAge,AntivirusSignatureVersion") or {}
        r["verified"] = (st.get("AntivirusSignatureAge") or 999) <= 1
        r["detail"] = st
    return {"action": "update_defender_signatures", **r, "needs_reboot": False}


def enable_tamper_protection() -> dict[str, Any]:
    # Tamper protection can only be managed via MDM/Intune on managed devices;
    # on standalone machines the registry key is writable when elevated.
    r = _ps_set(
        r"Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Features' "
        r"-Name 'TamperProtection' -Value 5 -Type DWord -Force -ErrorAction SilentlyContinue"
    )
    if r["ok"]:
        time.sleep(1)
        st = probe._ps("Get-MpComputerStatus | Select IsTamperProtected") or {}
        r["verified"] = bool(st.get("IsTamperProtected"))
    return {"action": "enable_tamper_protection", **r, "needs_reboot": False}


def disable_smb1() -> dict[str, Any]:
    r = _ps_set("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force")
    if r["ok"]:
        time.sleep(0.5)
        st = probe._ps("Get-SmbServerConfiguration | Select EnableSMB1Protocol") or {}
        r["verified"] = st.get("EnableSMB1Protocol") is False
    return {"action": "disable_smb1", **r, "needs_reboot": True}


def enable_firewall_profile(profile: str = "Domain") -> dict[str, Any]:
    r = _ps_set(f"Set-NetFirewallProfile -Profile {profile} -Enabled True")
    if r["ok"]:
        time.sleep(0.5)
        st = probe._ps(f"Get-NetFirewallProfile -Name {profile} | Select Enabled") or {}
        r["verified"] = bool(st.get("Enabled"))
    return {"action": f"enable_firewall_{profile}", **r, "needs_reboot": False}


def disable_guest_account() -> dict[str, Any]:
    r = _ps_set("Disable-LocalUser -Name 'Guest' -ErrorAction SilentlyContinue")
    if r["ok"]:
        time.sleep(0.3)
        st = probe._ps("Get-LocalUser -Name 'Guest' | Select Enabled") or {}
        r["verified"] = st.get("Enabled") is False
    return {"action": "disable_guest", **r, "needs_reboot": False}


def harden_workload_credential() -> dict[str, Any]:
    try:
        result = workload.harden()
        code = workload.try_login("admin", workload.INITIAL_PASSWORD)
        cfg = workload.config_state()
        verified_ok = bool(result.get("rotated")) and (code in (401, 423) or code == 0) and bool(cfg.get("lockout_threshold"))
        result["action"] = "harden_workload_credential"
        result["ok"] = verified_ok
        result["needs_reboot"] = False
        result["verified"] = verified_ok
        result["old_password_http"] = code
        return result
    except Exception as e:
        return {"action": "harden_workload_credential", "ok": False, "error": str(e), "needs_reboot": False}


_FN_MAP = {
    "enable_defender_rtp": enable_defender_rtp,
    "update_defender_signatures": update_defender_signatures,
    "enable_tamper_protection": enable_tamper_protection,
    "disable_smb1": disable_smb1,
    "enable_firewall_profile": enable_firewall_profile,
    "disable_guest_account": disable_guest_account,
    "harden_workload_credential": harden_workload_credential,
}


def apply_patch_item(item: dict[str, Any]) -> dict[str, Any]:
    """Execute the remediation function for a patchable finding."""
    fn_name = item["fn"]
    fid = item["id"]
    t0 = time.time()
    fn = _FN_MAP.get(fn_name)
    if fn is None:
        # firewall profile fix
        if fn_name == "enable_firewall_profile":
            profile = fid.replace("POS-FW-", "")
            result = enable_firewall_profile(profile)
        else:
            result = {"ok": False, "error": f"unknown remediation: {fn_name}"}
    else:
        try:
            result = fn()
        except Exception as e:
            result = {"ok": False, "error": str(e)[:300]}
    fnd = item.get("finding") or {}
    result["vuln_id"] = fid
    result["patch_id"] = f"HRD-{fid}"
    result["execution"] = "host"
    result["from_version"] = fnd.get("installed_version", "unhardened")
    result["to_version"] = fnd.get("fixed_version", "hardened")
    result["verification"] = {"verified": bool(result.get("verified")), "vulnerable": not bool(result.get("verified"))}
    result["elapsed_s"] = round(time.time() - t0, 2)
    result["status"] = "verified" if result.get("verified") else ("applied" if result.get("ok") else "failed")
    return result


def apply_all(patchable: dict[str, Any]) -> list[dict[str, Any]]:
    """Apply all auto-applicable remediations in CVSS order."""
    results = []
    for item in patchable["auto_apply"]:
        results.append(apply_patch_item(item))
        time.sleep(0.3)
    return results


def verify_re_scan(original_findings: list[dict[str, Any]], listeners: list[dict[str, Any]]) -> dict[str, Any]:
    """Re-collect posture and compare to find what was closed."""
    from . import sync
    post = sync.collect_posture(light=True)
    new_findings = sync.posture_findings(post, listeners)
    orig_ids = {f["id"] for f in original_findings}
    new_ids = {f["id"] for f in new_findings}
    closed = orig_ids - new_ids
    persisting = orig_ids & new_ids
    return {
        "closed": sorted(closed),
        "persisting": sorted(persisting),
        "new": sorted(new_ids - orig_ids),
        "findings_before": len(original_findings),
        "findings_after": len(new_findings),
        "remaining": new_findings,
    }
