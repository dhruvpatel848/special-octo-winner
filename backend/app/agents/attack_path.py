"""Specialist Agent: Attack Path Intelligence & Configuration Item (CI) Validator.

Implements the 'Attack CI' lifecycle capability:
- Builds a directed attacker-movement graph over GCP Cloud + Host + OT/IT CIs
- Predicts multi-hop attack paths from external/exposed entry CIs to Crown Jewel CIs
- Identifies weak-link chokepoints ranked by path-breaking leverage
- Runs safe, non-destructive Attack CI exploitability validation probes
"""
from __future__ import annotations

import time
from typing import Any

import networkx as nx

from ..config import settings
from ..db import Asset, BusinessService, Dependency, Vulnerability, session_scope
from ..graphsvc import business_impact
from ..runtime import MissionRuntime
from .common import AgentInsight, think

_AP_CACHE: dict[str, Any] = {"ts": 0.0, "max_paths": 0, "data": None}

REL_TECHNIQUE: dict[str, tuple[str, str, float]] = {
    "exposes":            ("T1190", "Exploit Public-Facing Application", 0.92),
    "can_reach":          ("T1021", "East-West Tag Firewall Traversal", 0.78),
    "same_subnet":        ("T1021.002", "Subnet Lateral Movement", 0.80),
    "hosts_runtime":      ("T1078", "Cloud-to-Host Runtime Pivot", 0.88),
    "hosted_on_cloud_vm": ("T1580", "Host-to-Cloud Metadata/SA Pivot", 0.74),
    "connects_to":        ("T1071", "Command & Control / Outbound Channel", 0.72),
    "authenticates_via":  ("T1550", "Use Alternate Authentication Material", 0.82),
    "stores_data_in":     ("T1213", "Data Repository Access", 0.84),
    "controls":           ("T0855", "Unauthorized Command Message (OT)", 0.76),
    "runs_on":            ("T1068", "Local Service-to-Host Escalation", 0.80),
    "opened_by":          ("T1571", "Non-Standard Port Implant Binding", 0.90),
    "routes_through":     ("T1599", "Network Boundary Traversal", 0.62),
}


def build_attack_graph() -> tuple[nx.DiGraph, dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    """Construct a directed attacker-traversal graph where u -> v means an attacker at u can pivot to v."""
    ag = nx.DiGraph()
    assets_map: dict[str, dict[str, Any]] = {}
    vulns_by_asset: dict[str, list[dict[str, Any]]] = {}

    with session_scope() as s:
        assets = [a.to_dict() for a in s.query(Asset).filter(Asset.known.is_(True)).all()]
        deps = [d.to_dict() for d in s.query(Dependency).all()]
        vulns = [v.to_dict() for v in s.query(Vulnerability).filter(Vulnerability.status == "open").all()]

    for v in vulns:
        vulns_by_asset.setdefault(v["asset_id"], []).append(v)

    for a in assets:
        aid = a["id"]
        assets_map[aid] = a
        ag.add_node(aid, **a)

    def add_hop(u: str, v: str, rel: str) -> None:
        if u not in assets_map or v not in assets_map or u == v:
            return
        tech, label, base_p = REL_TECHNIQUE.get(rel, ("T1021", rel.replace("_", " ").title(), 0.65))
        target_vulns = vulns_by_asset.get(v, [])
        vuln_boost = min(0.18, max((x["exploitability"] * 0.18 for x in target_vulns), default=0.0))
        prob = round(min(0.98, base_p + vuln_boost), 2)
        cost = round(max(0.05, 1.0 - prob), 3)
        if not ag.has_edge(u, v) or ag[u][v]["cost"] > cost:
            ag.add_edge(u, v, relation=rel, technique=tech, label=label, probability=prob, cost=cost)

    for d in deps:
        src, dst, rel = d["source"], d["target"], d["relation"]
        if rel in ("exposes", "can_reach", "same_subnet", "hosts_runtime", "hosted_on_cloud_vm", "controls", "stores_data_in", "authenticates_via"):
            add_hop(src, dst, rel)
        elif rel == "runs_on":
            # Service or untrusted process running on host can pivot to host, and host compromise reaches workloads running on it
            add_hop(src, dst, "runs_on")
            add_hop(dst, src, "runs_on")
        elif rel == "opened_by":
            add_hop(src, dst, "opened_by")
            add_hop(dst, src, "opened_by")
        elif rel == "connects_to":
            # Malicious remote / C2 or compromised process interaction
            add_hop(src, dst, "connects_to")
            add_hop(dst, src, "connects_to")
        elif rel == "routes_through":
            # Only allow routing hops between VMs and subnets when traversing cloud network segments
            if dst.startswith("gcp-sub-") or src.startswith("gcp-sub-"):
                add_hop(src, dst, "routes_through")
                add_hop(dst, src, "routes_through")

    return ag, assets_map, vulns_by_asset


def analyze_attack_paths(max_paths: int = 8, live_probe: bool = False, *, fresh: bool = False) -> dict[str, Any]:
    """Compute prioritized multi-hop attack paths, weak-link chokepoints, and CI validation verdicts."""
    now = time.time()
    if not fresh and not live_probe and _AP_CACHE["data"] is not None and _AP_CACHE["max_paths"] == max_paths and (now - _AP_CACHE["ts"]) < 3.0:
        return _AP_CACHE["data"]
    ag, assets_map, vulns_by_asset = build_attack_graph()

    with session_scope() as s:
        services = [bs.to_dict() for bs in s.query(BusinessService).all()]

    svc_by_asset: dict[str, list[str]] = {}
    crown_jewels: set[str] = set()
    for bs in services:
        for aid in bs.get("assets") or []:
            svc_by_asset.setdefault(aid, []).append(bs["name"])
            if bs.get("tier") == "tier0":
                crown_jewels.add(aid)

    for aid, a in assets_map.items():
        sw = a.get("software") or {}
        cls = sw.get("asset_class", "")
        if a.get("criticality") == "critical" or cls in ("workload", "dfir_forensics", "cicd_orchestrator", "database", "identity"):
            if aid != "gcp-internet" and a.get("category") != "network":
                crown_jewels.add(aid)

    entry_points: list[str] = []
    for aid, a in assets_map.items():
        tags = set(a.get("tags") or [])
        if (
            aid == "gcp-internet"
            or "internet-exposed" in tags
            or a.get("zone") == "exposed"
            or a.get("category") == "process"
            or a.get("status") in ("compromised", "suspicious")
        ):
            entry_points.append(aid)

    raw_paths: list[dict[str, Any]] = []
    seen_signatures: set[tuple[str, ...]] = set()

    for src in entry_points:
        for dst in crown_jewels:
            if src == dst or not ag.has_node(src) or not ag.has_node(dst):
                continue
            try:
                path = nx.shortest_path(ag, src, dst, weight="cost")
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                continue
            if len(path) < 2 or len(path) > 7:
                continue
            # Avoid redundant subpaths if gcp-internet -> X -> Y already exists
            sig = tuple(path)
            if sig in seen_signatures:
                continue
            seen_signatures.add(sig)

            hops = []
            cum_prob = 1.0
            for i in range(len(path) - 1):
                u, v = path[i], path[i + 1]
                ed = ag[u][v]
                cum_prob *= ed["probability"]
                hops.append({
                    "from": u,
                    "from_name": assets_map[u].get("hostname", u),
                    "to": v,
                    "to_name": assets_map[v].get("hostname", v),
                    "relation": ed["relation"],
                    "technique": ed["technique"],
                    "label": ed["label"],
                    "probability": ed["probability"],
                })

            target_asset = assets_map[dst]
            entry_asset = assets_map[src]
            impacted_svcs = sorted({svc for node_id in path for svc in svc_by_asset.get(node_id, [])})
            active_compromise = any(assets_map[n].get("status") in ("compromised", "suspicious") for n in path)
            risk_score = min(100, int(round(cum_prob * 68 + (22 if active_compromise else 0) + (12 if impacted_svcs else 0))))

            fix_target, recommendation = _recommend_break(path, assets_map, vulns_by_asset)
            raw_paths.append({
                "id": f"AP-{len(raw_paths) + 1:03d}",
                "entry_id": src,
                "entry_name": entry_asset.get("hostname", src),
                "target_id": dst,
                "target_name": target_asset.get("hostname", dst),
                "nodes": path,
                "node_names": [assets_map[n].get("hostname", n) for n in path],
                "hops": hops,
                "hop_count": len(hops),
                "likelihood": round(cum_prob, 2),
                "risk_score": risk_score,
                "severity": "critical" if risk_score >= 75 else "high" if risk_score >= 55 else "medium",
                "active_exploitation": active_compromise,
                "impacted_services": impacted_svcs,
                "recommended_break": recommendation,
                "fix_target": fix_target,
            })

    # De-duplicate paths sharing identical target by keeping the highest-risk distinct entry routes
    raw_paths.sort(key=lambda p: (-int(p["active_exploitation"]), -p["risk_score"], p["hop_count"]))
    selected_paths: list[dict[str, Any]] = []
    target_counts: dict[str, int] = {}
    for p in raw_paths:
        tc = target_counts.get(p["target_id"], 0)
        if tc >= 2:
            continue
        target_counts[p["target_id"]] = tc + 1
        p["id"] = f"AP-{len(selected_paths) + 1:03d}"
        selected_paths.append(p)
        if len(selected_paths) >= max_paths:
            break

    # Weak links / chokepoint CIs across all discovered attack paths
    chokepoint_hits: dict[str, int] = {}
    for p in raw_paths:
        for nid in p["nodes"]:
            if nid == "gcp-internet":
                continue
            chokepoint_hits[nid] = chokepoint_hits.get(nid, 0) + 1

    weak_links: list[dict[str, Any]] = []
    for nid, hits in chokepoint_hits.items():
        a = assets_map.get(nid, {})
        avulns = vulns_by_asset.get(nid, [])
        sw = a.get("software") or {}
        max_cvss = max((v["cvss"] for v in avulns), default=0.0)
        ci_risk = int(sw.get("risk_score") or 40)
        leverage_score = min(100, int(ci_risk * 0.6 + min(30, hits * 6) + max_cvss * 1.5))
        weak_links.append({
            "asset_id": nid,
            "hostname": a.get("hostname", nid),
            "asset_type": a.get("asset_type", ""),
            "zone": a.get("zone", ""),
            "classification_tier": sw.get("classification_tier", "known_managed"),
            "paths_traversed": hits,
            "open_vulns": len(avulns),
            "max_cvss": max_cvss,
            "leverage_score": leverage_score,
            "remediation": avulns[0]["fixed_version"] if avulns and avulns[0].get("fixed_version") else "Enforce network segmentation & least-privilege IAM",
        })
    weak_links.sort(key=lambda w: (-w["leverage_score"], -w["paths_traversed"]))

    validations = run_ci_validations(assets_map, vulns_by_asset, live_probe=live_probe)
    exposed_cis = sum(1 for v in validations if v["verdict"] == "EXPOSED")

    out = {
        "paths": selected_paths,
        "total_paths_analyzed": len(raw_paths),
        "critical_paths": sum(1 for p in selected_paths if p["severity"] == "critical"),
        "active_compromise_paths": sum(1 for p in selected_paths if p["active_exploitation"]),
        "weak_links": weak_links[:8],
        "ci_validations": validations,
        "summary": {
            "entry_points": len(entry_points),
            "crown_jewels": len(crown_jewels),
            "paths_found": len(selected_paths),
            "weak_links": len(weak_links[:8]),
            "ci_exposed_count": exposed_cis,
            "top_chokepoint": weak_links[0]["hostname"] if weak_links else None,
        },
    }
    if not live_probe and not fresh:
        _AP_CACHE.update(ts=now, max_paths=max_paths, data=out)
    return out


def _recommend_break(path: list[str], assets_map: dict[str, Any], vulns_by_asset: dict[str, list[dict[str, Any]]]) -> tuple[str, str]:
    for nid in path:
        if nid == "gcp-internet":
            continue
        av = vulns_by_asset.get(nid, [])
        if av and av[0].get("fixed_version"):
            return nid, f"{assets_map[nid].get('hostname', nid)}: {av[0]['fixed_version']}"
        a = assets_map.get(nid, {})
        if a.get("category") == "process":
            return nid, f"Terminate untrusted process {a.get('hostname', nid)} and quarantine executable"
    return path[-1], "Enforce micro-segmentation & credential lockout on target CI"


def run_ci_validations(
    assets_map: dict[str, dict[str, Any]],
    vulns_by_asset: dict[str, list[dict[str, Any]]],
    *,
    live_probe: bool = False,
) -> list[dict[str, Any]]:
    """Run safe, non-destructive Attack CI exploitability checks against live workspace & cloud CIs."""
    checks: list[dict[str, Any]] = []

    if settings.data_source == "live":
        from ..host import detect, probe, workload

        host_id = detect.host_asset_id()
        cfg = workload.config_state()
        lockout = cfg.get("lockout_threshold")
        fim = workload.fim_diff()
        hlth = workload.health(0.4)
        if live_probe:
            lst = probe.listeners()
            pub_ports = sorted({l["port"] for l in lst if l.get("public") and l["port"] in probe.EXPOSURE_PORTS})
            c2_ports = sorted({l["port"] for l in lst if l["port"] in probe.SUSPICIOUS_PORTS})
        else:
            pub_ports, c2_ports = [], []
            for aid, a in assets_map.items():
                if aid.startswith("svc-") and a.get("category") == "service":
                    try:
                        pt = int(aid.replace("svc-", "").split("-")[0])
                        if a.get("zone") == "exposed" and pt in probe.EXPOSURE_PORTS:
                            pub_ports.append(pt)
                        if pt in probe.SUSPICIOUS_PORTS:
                            c2_ports.append(pt)
                    except ValueError:
                        pass
            pub_ports = sorted(set(pub_ports))
            c2_ports = sorted(set(c2_ports))

        checks.append({
            "ci_id": workload.ASSET_ID,
            "ci_name": "Operations Portal (:8088)",
            "check": "Credential Brute-Force & Lockout Guard",
            "technique": "T1110.003",
            "verdict": ("HARDENED" if lockout else "EXPOSED") if cfg else "UNKNOWN",
            "detail": f"HTTP {hlth.get('status_code') or 'DOWN'} · lockout_threshold={lockout or ('disabled' if cfg else 'unknown')}",
            "execution": "host",
        })
        checks.append({
            "ci_id": workload.ASSET_ID,
            "ci_name": "Operations Portal Web Root",
            "check": "Cryptographic Baseline Integrity (FIM)",
            "technique": "T1505.003",
            "verdict": ("HARDENED" if fim.get("clean") else "EXPOSED") if fim.get("available") else "UNKNOWN",
            "detail": "No baseline registered" if not fim.get("available") else (
                "All SHA-256 hashes match golden manifest" if fim.get("clean")
                else f"Modified or untracked files: {fim.get('modified', []) + fim.get('added', [])}"
            ),
            "execution": "host",
        })
        checks.append({
            "ci_id": host_id,
            "ci_name": probe.host_identity().get("hostname", host_id),
            "check": "Lateral Movement & C2 Socket Surface",
            "technique": "T1021 / T1571",
            "verdict": "EXPOSED" if (pub_ports or c2_ports) else "HARDENED",
            "detail": (
                f"Public admin ports {pub_ports or 'none'} · Implant ports {c2_ports or 'none'}"
            ),
            "execution": "host",
        })

    # Cloud GCP Attack CI checks
    gcp_exposed = [
        a for a in assets_map.values()
        if a["id"].startswith("gcp-vm-") and "internet-exposed" in (a.get("tags") or [])
    ]
    if gcp_exposed:
        vm = gcp_exposed[0]
        sw = vm.get("software") or {}
        default_sa = "default_compute_service_account" in (sw.get("governance_gaps") or [])
        checks.append({
            "ci_id": vm["id"],
            "ci_name": f"{vm['hostname']} (GCP {sw.get('zone', 'cloud')})",
            "check": "Cloud Perimeter Ingress & Service Account Blast Radius",
            "technique": "T1190 / T1078.004",
            "verdict": "EXPOSED",
            "detail": f"0.0.0.0/0 firewall ingress open · Default Compute SA={'attached' if default_sa else 'isolated'} · Subnet {vm.get('ip')}",
            "execution": "cloud_readonly",
        })

    if not checks:
        # Synthetic mode fallback CI checks
        for aid, vlist in list(vulns_by_asset.items())[:4]:
            a = assets_map.get(aid, {})
            top_v = vlist[0]
            checks.append({
                "ci_id": aid,
                "ci_name": a.get("hostname", aid),
                "check": top_v["title"],
                "technique": top_v["cve"],
                "verdict": "EXPOSED" if top_v.get("known_exploited") or top_v["cvss"] >= 7.5 else "MONITORED",
                "detail": f"CVSS {top_v['cvss']} · exploitability {top_v['exploitability']}",
                "execution": "sandbox",
            })

    return checks


def run_stage(rt: MissionRuntime, target_assets: list[str], execution: str = "host") -> dict[str, Any]:
    """Execute the Attack Path Intelligence & Attack CI validation stage inside a mission."""
    intel = rt.tool(
        "attack_path.predict_and_validate_ci",
        lambda: analyze_attack_paths(live_probe=True),
        execution=execution,
        pace=0.18,
        summarize=lambda r: r["summary"],
    )
    imp = rt.tool(
        "graph.business_impact",
        lambda: business_impact(target_assets or [w["asset_id"] for w in intel["weak_links"][:2]]),
        execution=execution,
        pace=0.12,
        summarize=lambda r: {"blast_radius": r["blast_radius"], "services": [x["name"] for x in r["services"]]},
    )

    for v in intel["ci_validations"]:
        rt.evidence(
            f"Attack CI Check [{v['verdict']}]: {v['ci_name']} — {v['check']}",
            execution=v["execution"],
            result="fail" if v["verdict"] == "EXPOSED" else "pass",
            asset_id=v["ci_id"],
            data=v,
        )

    top_path = intel["paths"][0] if intel["paths"] else None
    rationale = [
        f"{p['id']} ({p['severity'].upper()}, score {p['risk_score']}): {' -> '.join(p['node_names'])}"
        for p in intel["paths"][:4]
    ]
    recs = [p["recommended_break"] for p in intel["paths"][:3]] or ["Maintain zero-trust network segmentation"]
    summary_txt = (
        f"Mapped {intel['summary']['paths_found']} exploitable attack paths across GCP & host CIs "
        f"({intel['summary']['ci_exposed_count']} CIs verified EXPOSED). "
        + (f"Highest-risk path: {' → '.join(top_path['node_names'])} (score {top_path['risk_score']}/100)." if top_path else "")
    )
    insight = think(
        rt,
        "attack-path-intelligence",
        "Predict attack paths, rank weak-link CIs, and recommend chain-breaking controls.",
        {"summary": intel["summary"], "top_paths": intel["paths"][:3], "weak_links": intel["weak_links"][:3], "impact": imp},
        AgentInsight(
            summary=summary_txt,
            rationale=rationale or ["Evaluated all cloud-to-host traversal edges"],
            recommendations=recs,
            risk="critical" if intel["critical_paths"] else "high" if intel["paths"] else "medium",
        ),
    )
    return {**intel, "business_impact": imp, "insight": insight}
