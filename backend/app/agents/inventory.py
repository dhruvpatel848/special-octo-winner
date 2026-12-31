"""Agent 1 - Autonomous Asset Inventory."""
from __future__ import annotations

import ipaddress
import socket
from collections import defaultdict
from typing import Any

import psutil

from ..config import settings
from ..db import Asset, Dependency, TelemetryEvent, session_scope, utcnow
from ..events import bus
from ..runtime import MissionRuntime
from ..sandbox import SERVICES, sandbox
from .common import AgentInsight, think

SOURCES = ["dhcp", "dns", "edr", "cloud_inventory", "ot_passive"]
ZONES = [("10.20.0.0/16", "dmz", "net-dmz-sw"), ("10.50.0.0/16", "ot", "net-ot-fw"), ("10.30.0.0/16", "app", "net-core-sw-01"),
         ("10.40.0.0/16", "data", "net-core-sw-01"), ("10.10.0.0/16", "corp", "net-core-sw-01")]


def _zone(ip: str) -> tuple[str, str | None]:
    for net, zone, gw in ZONES:
        if ipaddress.ip_address(ip) in ipaddress.ip_network(net):
            return zone, gw
    return "unknown", None


def coverage_metrics(counts=None) -> dict[str, Any]:
    with session_scope() as s:
        if counts is None:
            from ..read_snapshot import telemetry_counts
            counts = telemetry_counts(s)
        total = sum(counts.values())
        unparsed = sum(n for (_,parsed),n in counts.items() if not parsed)
        ot = s.query(Asset).filter(Asset.category == "ot", Asset.known.is_(True)).all()
        verified = [a for a in ot if "ot_passive_identity" in (a.discovery_sources or [])]
        incomplete = [a.id for a in ot if not (a.vendor and a.model and a.firmware)]
        known = s.query(Asset).filter(Asset.known.is_(True)).count()
        edges = s.query(Dependency).count()
    return {"telemetry_total": total, "telemetry_unparsed": unparsed,
            "telemetry_parse_coverage": round(100 * (total - unparsed) / max(total, 1), 1),
            "ot_assets": len(ot), "ot_passively_verified": len(verified),
            "ot_identity_coverage": round(100 * len(verified) / max(len(ot), 1), 1),
            "ot_attribute_gaps": incomplete, "known_assets": known, "dependency_edges": edges}


def run(rt: MissionRuntime, state: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as s:
        assets = {a.id: a.to_dict() for a in s.query(Asset).all()}
        by_source: dict[str, list[dict]] = defaultdict(list)
        for e in s.query(TelemetryEvent).filter(TelemetryEvent.source.in_(SOURCES + ["netflow"])).all():
            by_source[e.source].append(e.to_dict())
        unparsed = s.query(TelemetryEvent).filter(TelemetryEvent.parsed.is_(False)).all()
        unparsed_formats: dict[str, int] = defaultdict(int)
        for e in unparsed:
            unparsed_formats[e.payload.get("format", "unknown")] += 1
    ip_to_asset = {a["ip"]: aid for aid, a in assets.items() if a["ip"] and a["known"]}
    baseline = coverage_metrics()

    # 1) collect from each synthetic source
    observations: dict[str, dict[str, Any]] = defaultdict(lambda: {"sources": set(), "signals": [], "peers": set()})
    for src in SOURCES:
        evs = by_source.get(src, [])

        def collect(evs=evs, src=src) -> dict[str, Any]:
            seen = 0
            for e in evs:
                p = e["payload"]
                ip = p.get("ip") or p.get("client_ip") or p.get("src")
                if not ip and e["asset_id"]:
                    ip = assets[e["asset_id"]]["ip"]
                if not ip:
                    if e["asset_id"]:
                        observations[f"asset:{e['asset_id']}"]["sources"].add(src)
                    continue
                o = observations[ip]
                o["sources"].add(src)
                seen += 1
                if src == "dhcp" and p.get("hostname"):
                    o["signals"].append(("hostname", p["hostname"]))
                if src == "dns" and "ubuntu" in p.get("query", ""):
                    o["signals"].append(("os_hint", "Ubuntu Linux (package mirror lookups)"))
                if src == "ot_passive":
                    o["signals"].append(("ot_protocol", p.get("protocol")))
                    if p.get("dst"):
                        o["peers"].add(p["dst"])
            return {"events": len(evs), "observations": seen}

        rt.tool(f"collect_{src}", collect, execution="synthetic", args={"source": src}, pace=0.35)
    for e in by_source.get("netflow", []):
        p = e["payload"]
        if p.get("src") and p["src"] not in ip_to_asset:
            observations[p["src"]]["sources"].add("netflow")
            observations[p["src"]]["peers"].add(p.get("dst"))

    # 2) restricted local discovery (psutil) - only project-owned sandbox ports are inspected
    def local_discovery() -> dict[str, Any]:
        ports = {settings.sandbox_base_port + m["offset"]: n for n, m in SERVICES.items()}
        found = {}
        try:
            for c in psutil.net_connections(kind="tcp"):
                if c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port in ports:
                    found[ports[c.laddr.port]] = {"port": c.laddr.port, "pid": c.pid}
        except (psutil.AccessDenied, PermissionError):
            pass
        if not found and sandbox.mode != "local":
            found = {n: {"port": None, "pid": None, "mode": sandbox.mode} for n in SERVICES}
        return {"collector": socket.gethostname(), "interfaces": len(psutil.net_if_addrs()),
                "sandbox_services_observed": found, "mode": sandbox.mode}

    local = rt.tool("restricted_local_inventory", local_discovery, execution=sandbox.execution_label,
                    summarize=lambda r: {"interfaces": r["interfaces"], "sandbox_services": sorted(r["sandbox_services_observed"])}, pace=0.4)
    for svc in local["sandbox_services_observed"]:
        observations[f"asset:{SERVICES[svc]['asset']}"]["sources"].add("local_inventory")

    # 2b) read-only cloud discovery (GCP Compute API via service account), if configured
    from ..connectors import gcp
    cloud = None
    if gcp.enabled():
        cloud = rt.tool("gcp_compute_inventory_readonly", gcp.sync, execution="cloud",
                        summarize=lambda r: {"projects": r.get("projects"), "assets_added": r.get("assets_added"),
                                             "edges": r.get("edges"), "errors": len(r.get("errors") or [])}, pace=0.6)
        if cloud.get("errors"):
            e = cloud["errors"][0]
            rt.decision(f"GCP discovery incomplete for {e['project']}: {e['resource']} -> HTTP {e['status']} "
                        f"({e['message'][:120]}). {e.get('hint') or ''} Continuing with remaining sources.",
                        data={"errors": cloud["errors"]})
        if cloud.get("by_type"):
            rt.evidence(f"GCP read-only inventory: {', '.join(f'{n} {t}' for t, n in cloud['by_type'].items())}; "
                        f"{cloud.get('edges', 0)} relationships; {len(cloud.get('exposures') or [])} internet exposures",
                        execution="cloud", data={k: cloud.get(k) for k in ("projects", "by_type", "edges", "exposures")})

    # 3) normalize / deduplicate / correlate
    def correlate() -> dict[str, Any]:
        matched, unknown = 0, []
        for key, o in observations.items():
            if key.startswith("asset:") or key in ip_to_asset:
                matched += 1
            else:
                unknown.append(key)
        return {"unique_observations": len(observations), "matched_to_cmdb": matched, "unmatched": sorted(unknown)}

    corr = rt.tool("normalize_dedupe_correlate", correlate, execution="synthetic", pace=0.5)

    # 4) classify unknowns
    discovered = []
    for ip in corr["unmatched"]:
        o = observations[ip]
        try:
            zone, gw = _zone(ip)
        except ValueError:
            continue
        cand = next((aid for aid, a in assets.items() if a["ip"] == ip and not a["known"]), None)
        if not cand:
            continue
        signals = dict(o["signals"])
        if zone == "ot":
            cls, conf = "OT HMI (candidate)", 0.62
            reasons = ["CIP session to PLC line 2 (read_tag polling cadence matches HMI)", "Located in OT cell 10.50.1.0/24",
                       "Vendor/model/firmware unknown: passive summaries carry no device identity"]
        else:
            cls = "Linux server (unmanaged)"
            conf = round(min(0.95, 0.35 + 0.2 * ("hostname" in signals) + 0.18 * ("os_hint" in signals) + 0.05 * len(o["sources"])), 2)
            reasons = [f"DHCP lease hostname '{signals.get('hostname')}'", signals.get("os_hint", "no OS hint"),
                       "Not present in CMDB / EDR coverage", "SSH session towards customer portal"]
        discovered.append({"asset_id": cand, "ip": ip, "zone": zone, "gateway": gw, "classification": cls, "confidence": conf,
                           "sources": sorted(o["sources"]), "reasons": reasons, "peers": sorted(p for p in o["peers"] if p),
                           "owner": None, "managed": False})

    rt.sleep(0.5)
    new_edges = []
    for d in discovered:
        aid = d["asset_id"]
        hostname = signals_host if (signals_host := dict(observations[d["ip"]]["signals"]).get("hostname")) else f"hmi-{d['ip'].replace('.', '-')}"
        rt.set_asset(aid, "discovered", known=True, managed=False, classification_confidence=d["confidence"],
                     discovery_sources=d["sources"], first_seen=utcnow(), hostname=hostname,
                     tags=[d["zone"], "unmanaged", "ownership-gap"])
        with session_scope() as s:
            if d["gateway"] and not s.query(Dependency).filter_by(source=aid, target=d["gateway"]).first():
                s.add(Dependency(source=aid, target=d["gateway"], relation="routes_through", criticality="medium", discovered=True))
                new_edges.append((aid, d["gateway"], "routes_through"))
            if d["zone"] == "ot":
                if not s.query(Dependency).filter_by(source=aid, target="ot-plc-line2").first():
                    s.add(Dependency(source=aid, target="ot-plc-line2", relation="communicates_with", criticality="high", discovered=True))
                    new_edges.append((aid, "ot-plc-line2", "communicates_with"))
        bus.publish("graph", {"mission_id": rt.mission_id, "op": "asset_discovered", "asset_id": aid,
                              "edges": [{"source": a, "target": b, "relation": r} for a, b, r in new_edges if a == aid]})
        rt.evidence(f"Discovered unknown asset {hostname} ({d['ip']}) - {d['classification']}", execution="synthetic",
                    asset_id=aid, data=d)
        rt.sleep(0.8)

    # mark sandbox-backed assets as locally verified
    with session_scope() as s:
        for svc in local["sandbox_services_observed"]:
            a = s.get(Asset, SERVICES[svc]["asset"])
            if a and "local_inventory" not in (a.discovery_sources or []):
                a.discovery_sources = list(a.discovery_sources or []) + ["local_inventory"]
    after = coverage_metrics()
    gaps = [{"format": f, "events": n, "reason": "no parser registered for proprietary passive OT format"} for f, n in unparsed_formats.items()]
    if gaps:
        rt.decision(f"Capability gap: {sum(g['events'] for g in gaps)} passive OT frames in unsupported format "
                    f"{', '.join(g['format'] for g in gaps)} - queued for Agent Factory", data={"gaps": gaps})

    insight = think(rt, "asset-inventory", "Summarise discovery results, ownership gaps and risks.",
                    {"discovered": discovered, "coverage": after, "gaps": gaps},
                    AgentInsight(summary=f"Inventory reconciled: {after['known_assets']} assets known, {len(discovered)} previously unknown assets discovered "
                                         f"({', '.join(d['classification'] for d in discovered)}).",
                                 rationale=[f"{d['ip']}: {d['reasons'][0]}" for d in discovered] +
                                           [f"{baseline['telemetry_unparsed']} telemetry events unparseable (OT identity coverage {after['ot_identity_coverage']}%)"],
                                 recommendations=["Assign owners to unmanaged assets and enrol in EDR",
                                                  "Generate passive parser for CIPX/2 frames to complete OT identity"],
                                 risk="high"))
    return {"discovered": discovered, "new_edges": [list(e) for e in new_edges], "baseline": baseline, "coverage": after,
            "local_inventory": {"collector": local["collector"], "services": sorted(local["sandbox_services_observed"])},
            "capability_gaps": gaps, "cloud": cloud, "insight": insight}
