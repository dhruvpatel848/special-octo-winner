"""Local rule-based detection + evidence correlation over synthetic telemetry stored in SQLite."""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Any

from .db import Alert, Asset, TelemetryEvent, Vulnerability, session_scope, utcnow
from .graphsvc import business_impact

SEV_ORDER = ["info", "low", "medium", "high", "critical"]

RULES = {
    "R-AUTH-BRUTE": ("Brute force then successful login", "Credential Access", "T1110", 0.8),
    "R-EDR-SHELL": ("Service process spawned interactive shell", "Execution", "T1059", 0.85),
    "R-NET-LATERAL": ("Lateral movement between application tiers", "Lateral Movement", "T1021", 0.6),
    "R-NET-EXFIL": ("Outbound volume far above baseline", "Exfiltration", "T1048", 0.75),
    "R-CFG-UNAUTH": ("Security configuration changed without ticket", "Defense Evasion", "T1562", 0.85),
    "R-FIM-RANSOM": ("Mass high-entropy file modification", "Impact", "T1486", 0.92),
    "R-VULN-KEV": ("Known-exploited vulnerable software observed", "Initial Access", "T1190", 0.7),
    "R-OT-UNAUTH-WRITE": ("Unauthorised write to PLC tags from unmanaged device", "Impair Process Control", "T0855", 0.8),
}


def _ip_map(s) -> dict[str, str]:
    return {a.ip: a.id for a in s.query(Asset).all() if a.ip}


def run_detection(mission_id: str | None = None) -> dict[str, Any]:
    with session_scope() as s:
        events = s.query(TelemetryEvent).filter(TelemetryEvent.parsed.is_(True)).order_by(TelemetryEvent.ts).all()
        assets = {a.id: a for a in s.query(Asset).all()}
        ipmap = _ip_map(s)
        vulns = s.query(Vulnerability).filter(Vulnerability.status.in_(["open", "in_progress"])).all()
        hits: list[dict[str, Any]] = []

        def hit(rule: str, asset: str | None, evs: list[TelemetryEvent], extra: dict[str, Any]) -> None:
            title, tactic, tech, conf = RULES[rule]
            hits.append({"rule": rule, "title": title, "tactic": tactic, "technique": tech, "base_confidence": conf,
                         "asset_id": asset, "sources": sorted({e.source for e in evs}),
                         "event_ids": [e.id for e in evs], "first_seen": min(e.ts for e in evs).isoformat() + "Z",
                         "details": extra})

        # R-AUTH-BRUTE
        fails: dict[tuple[str, str], list[TelemetryEvent]] = defaultdict(list)
        for e in events:
            if e.source != "auth":
                continue
            key = (e.payload.get("account"), e.payload.get("src_ip"))
            if e.event_type == "auth_failure":
                fails[key].append(e)
            elif e.event_type == "auth_success" and len(fails.get(key, [])) >= 10:
                recent = [f for f in fails[key] if e.ts - f.ts <= timedelta(minutes=60)]
                if len(recent) >= 10:
                    hit("R-AUTH-BRUTE", e.asset_id, recent + [e], {"account": key[0], "src_ip": key[1], "failures": len(recent),
                                                                   "mfa": e.payload.get("mfa")})
        for e in events:
            p = e.payload
            if e.source == "edr" and e.event_type == "process_start" and "sh" in str(p.get("child", "")).split(" ")[0][-4:]:
                hit("R-EDR-SHELL", e.asset_id, [e], {"process": p.get("process"), "child": p.get("child"), "indicator": p.get("indicator")})
            elif e.source == "netflow" and e.event_type == "lateral_connection":
                hit("R-NET-LATERAL", e.asset_id, [e], {"src": p.get("src"), "dst": p.get("dst"), "dst_asset": ipmap.get(p.get("dst")),
                                                       "dst_port": p.get("dst_port")})
            elif e.source == "netflow" and e.event_type == "outbound_volume" and p.get("bytes", 0) > 20 * max(p.get("baseline_bytes", 1), 1):
                hit("R-NET-EXFIL", e.asset_id, [e], {"dst": p.get("dst"), "ratio": round(p["bytes"] / max(p["baseline_bytes"], 1), 1)})
            elif e.source == "config" and e.event_type == "config_change" and not p.get("ticket"):
                hit("R-CFG-UNAUTH", e.asset_id, [e], {"file": p.get("file"), "change": p.get("change"), "actor": p.get("actor")})
            elif e.source == "ot_passive" and p.get("function") == "write_tag":
                src_asset = ipmap.get(p.get("src"))
                managed = assets[src_asset].managed if src_asset in assets else False
                if not managed:
                    hit("R-OT-UNAUTH-WRITE", ipmap.get(p.get("dst")), [e], {"src": p.get("src"), "src_asset": src_asset,
                                                                            "tag": p.get("tag"), "value": p.get("value")})
        fim = [e for e in events if e.source == "fim" and e.event_type == "mass_file_modification" and e.payload.get("entropy", 0) > 7.5]
        by_asset: dict[str, list[TelemetryEvent]] = defaultdict(list)
        for e in fim:
            by_asset[e.asset_id].append(e)
        for aid, evs in by_asset.items():
            if len(evs) >= 3:
                hit("R-FIM-RANSOM", aid, evs, {"files_changed": max(e.payload["files_changed"] for e in evs),
                                               "extension": evs[0].payload.get("extension")})
        for e in events:
            if e.source == "vuln_scan" and e.event_type == "software_observed":
                for v in vulns:
                    if v.asset_id == e.asset_id and v.software == e.payload.get("software") and v.known_exploited:
                        hit("R-VULN-KEV", e.asset_id, [e], {"cve": v.cve, "vuln_id": v.id, "version": v.installed_version})

        # -------------------------------------------------- correlation per asset
        per_asset: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for h in hits:
            if h["asset_id"]:
                per_asset[h["asset_id"]].append(h)
        findings = []
        for aid, hs in per_asset.items():
            conf = 1.0
            for h in hs:
                conf *= (1 - h["base_confidence"])
            conf = round(1 - conf, 3)
            sources = sorted({src for h in hs for src in h["sources"]})
            rules = {h["rule"] for h in hs}
            a = assets.get(aid)
            asset_vulns = [v for v in vulns if v.asset_id == aid]
            kev = any(v.known_exploited for v in asset_vulns)
            role = "impacted"
            if rules & {"R-EDR-SHELL", "R-AUTH-BRUTE"}:
                role = "compromised"
            if "R-OT-UNAUTH-WRITE" in rules:
                role = "ot_targeted"
            sev_score = max(SEV_ORDER.index(_rule_sev(r)) for r in rules)
            if a and a.criticality == "critical":
                sev_score = min(4, sev_score + 1)
            findings.append({
                "id": f"DET-{aid}", "asset_id": aid, "hostname": a.hostname if a else aid, "role": role,
                "asset_criticality": a.criticality if a else "unknown", "zone": a.zone if a else None,
                "severity": SEV_ORDER[sev_score], "confidence": conf, "sources": sources, "rules": sorted(rules),
                "kev_exposed": kev, "vulnerabilities": [v.id for v in asset_vulns],
                "hits": hs,
            })
        findings.sort(key=lambda f: (-SEV_ORDER.index(f["severity"]), -f["confidence"]))

        attacker_ips = sorted({h["details"].get("src_ip") for h in hits if h["details"].get("src_ip", "").startswith("203.0.113.")})
        accounts = sorted({h["details"].get("account") or h["details"].get("actor") for h in hits
                           if (h["details"].get("account") or h["details"].get("actor")) in ("svc-payments", "adm-ops", "svc-backup")})
        compromised_hosts = [f["asset_id"] for f in findings if f["role"] == "compromised"]
        data_impact = [f["asset_id"] for f in findings if "R-FIM-RANSOM" in f["rules"] or "R-CFG-UNAUTH" in f["rules"]]
        ot_targets = [f for f in findings if f["role"] == "ot_targeted"]
        impact = business_impact(sorted(set(compromised_hosts + data_impact + [f["asset_id"] for f in ot_targets])))

        # persist detection-engine alerts + correlate SIEM alerts
        now = utcnow()
        for f in findings:
            aid = f["asset_id"]
            existing = s.get(Alert, f["id"])
            if existing is None:
                s.add(Alert(id=f["id"], ts=now, rule="+".join(f["rules"]), title=f"Correlated threat on {f['hostname']}",
                            asset_id=aid, severity=f["severity"], confidence=f["confidence"],
                            tactic=f["hits"][0]["tactic"], technique=f["hits"][0]["technique"], status="correlated",
                            evidence={"rules": f["rules"], "sources": f["sources"]}, source="detection_engine", mission_id=mission_id))
            else:
                existing.mission_id, existing.status, existing.confidence, existing.severity = mission_id, "correlated", f["confidence"], f["severity"]
            for al in s.query(Alert).filter(Alert.asset_id == aid, Alert.source == "siem", Alert.status == "new").all():
                al.status, al.mission_id = "correlated", mission_id
    return {
        "rules_evaluated": len(RULES), "events_scanned": len(events), "rule_hits": len(hits), "findings": findings,
        "compromised_hosts": compromised_hosts, "compromised_identities": [f"id-{a}" for a in accounts],
        "accounts": accounts, "attacker_ips": attacker_ips, "data_impact": data_impact,
        "ot_targets": [f["asset_id"] for f in ot_targets], "business_impact": impact,
    }


def _rule_sev(rule: str) -> str:
    return {"R-FIM-RANSOM": "critical", "R-EDR-SHELL": "high", "R-AUTH-BRUTE": "high", "R-CFG-UNAUTH": "high",
            "R-NET-EXFIL": "high", "R-OT-UNAUTH-WRITE": "critical", "R-VULN-KEV": "high"}.get(rule, "medium")
