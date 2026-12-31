"""Synchronises the platform database with the real state of this machine.

full_sync()        - posture + topology + telemetry backfill (PowerShell/CIM queries, a few seconds)
refresh_topology() - fast psutil-only refresh of listeners, connections and untrusted processes
"""
from __future__ import annotations

import hashlib
import os
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

import psutil
from sqlalchemy import or_

from ..config import settings
from ..db import (
    AgentVersion, Alert, Approval, Asset, Backup, Base, BusinessService, Dependency, Patch, Policy, TelemetryEvent, Vulnerability,
    engine, session_scope, utcnow,
)
from ..events import bus
from . import probe, workload
from .detect import host_asset_id

LIVE_POLICIES = [
    ("HP-001", "Never terminate OS-critical or security processes", "Processes such as lsass, csrss, services, svchost, MsMpEng and explorer, and PIDs 0/4, can never be terminated by an agent.", "containment",
     {"protected_names": sorted(probe.PROTECTED_PROCESS_NAMES)}),
    ("HP-002", "The defense platform cannot act on itself", "Agents may not terminate or modify the processes that run the defense platform.", "containment", {}),
    ("HP-003", "Process termination requires human approval", "Terminating any process on the live host requires an explicit human approval (or an operator-enabled autopilot).", "containment", {}),
    ("HP-004", "Evidence threshold for containment", "Containment requires correlated evidence with confidence >= threshold from at least two independent telemetry sources.", "detection",
     {"min_confidence": 0.7, "min_sources": 2}),
    ("HP-005", "Quarantine scope", "Files may only be quarantined from user-writable locations (%TEMP%, Downloads, Public) or the protected web root. System and program files are out of scope.", "containment", {}),
    ("HP-006", "Registry remediation scope", "Autorun remediation is automatic for HKCU. HKLM changes need elevation and become recommendations when the platform is not elevated.", "containment", {}),
    ("HP-007", "Network blocking needs elevation", "Windows Firewall rules are only created when the platform runs elevated; otherwise the block is issued as a recommendation.", "containment", {}),
    ("HP-008", "Restart and restore limited to registered workloads", "Only workloads registered with the platform (Operations Portal) may be restarted or restored automatically.", "recovery",
     {"allow": [workload.ASSET_ID]}),
    ("HP-009", "Trusted recovery source", "Restores must come from a golden baseline whose manifest and every file hash verify.", "recovery", {}),
    ("HP-010", "Agents cannot modify policies", "Policies are fingerprinted; agents and generated detectors cannot change them.", "governance", {}),
    ("HP-011", "Mission closure requires assurance PASS", "A mission is only successful when an independent re-scan of the host passes every mandatory check.", "assurance", {}),
]

LIVE_AGENTS = [
    ("defense-orchestrator", "Self-Adaptive Defense Orchestrator: plans mission, adapts autonomy & selects specialist agents", ["mission_planning", "adaptive_autonomy", "agent_selection", "policy_enforcement"]),
    ("asset-inventory", "Autonomous Asset & Cloud Discovery (Agent 1): GCP, IT, OT, processes, sockets & 2x2 CI classification", ["gcp_compute_api", "psutil", "arp", "winreg", "cim", "ci_classification"]),
    ("continuous-monitor", "Continuous Telemetry Monitor (Agent 2): real-time socket, process, event-log & cloud VPC flow streaming", ["live_metrics", "telemetry_correlation", "drift_detection"]),
    ("threat-detection", "Behavioural & Cloud Threat Identification (Agent 3): MITRE ATT&CK multi-source noisy-OR fusion", ["user_writable_exec", "c2_listener", "beaconing", "autorun_persistence", "fim", "auth_abuse", "learned_ioc"]),
    ("attack-path-intelligence", "Attack Path & CI Intelligence (Agent 4): multi-hop kill-chain prediction, weak-link scoring & Attack CI validation", ["graph_attack_paths", "chokepoint_ranking", "ci_exploitability_probe", "blast_radius"]),
    ("threat-containment", "Autonomous Containment (Agent 5): policy-gated process tree isolation, persistence removal & quarantine", ["process_termination", "autorun_removal", "file_quarantine", "cloud_isolation_runbook"]),
    ("autonomous-patching", "Intelligent Patching & Hardening (Agent 6): credential rotation, lockout policy & posture remediation", ["credential_rotation", "lockout_policy", "posture_remediation", "config_verification"]),
    ("cyber-recovery", "Trusted Cyber Recovery (Agent 7): cryptographic golden-baseline verification & clean web-root restore", ["baseline_verification", "file_restore", "web_shell_removal"]),
    ("autonomous-restart", "Authorized Service Restart (Agent 8): dependency-ordered restart & live HTTP content verification", ["service_restart", "health_probe", "content_verification"]),
    ("independent-assurance", "Independent Assurance (Agent 9): zero-trust fresh host & cloud re-scan before mission closure", ["process_check", "network_check", "persistence_check", "integrity_check", "availability_check"]),
    ("recursive-agent-factory", "Recursive Agent Factory (Agent 10): gap detection, Python code synthesis, AST & sandbox testing, live replay", ["gap_detection", "code_synthesis", "ast_validation", "sandbox_harness", "telemetry_replay"]),
]

_lock = threading.RLock()
_rdns: dict[str, str | None] = {}
_posture: dict[str, Any] = {}


def _dt(ts: float | None) -> datetime | None:
    return datetime.fromtimestamp(ts, timezone.utc).replace(tzinfo=None) if ts else None


def delete_asset(s, asset_id: str) -> bool:
    """Remove an asset and its graph edges; assets still referenced by findings/backups are kept."""
    if s.query(Vulnerability).filter(Vulnerability.asset_id == asset_id).count() or s.query(Backup).filter(Backup.asset_id == asset_id).count():
        return False
    s.query(Dependency).filter((Dependency.source == asset_id) | (Dependency.target == asset_id)).delete(synchronize_session=False)
    a = s.get(Asset, asset_id)
    if a is not None:
        s.delete(a)
    return True


def reset_tables(full: bool) -> None:
    tables = [m.__table__ for m in (Asset, Dependency, BusinessService, TelemetryEvent, Vulnerability, Patch, Backup, Alert, Policy)]
    if full:
        Base.metadata.drop_all(engine)
    else:
        Base.metadata.drop_all(engine, tables=tables)
    Base.metadata.create_all(engine)
    with session_scope() as s:
        s.query(Approval).filter(Approval.status == "pending").update({"status": "expired"})


# ----------------------------------------------------------------------------- posture
def collect_posture(light: bool = False) -> dict[str, Any]:
    """light=True re-reads the fast-changing items and reuses cached hotfix/event-log results."""
    with ThreadPoolExecutor(max_workers=9) as ex:
        futs = {"identity": ex.submit(probe.host_identity), "defender": ex.submit(probe.defender_status),
                "firewall": ex.submit(probe.firewall_profiles), "accounts": ex.submit(probe.local_accounts),
                "smb1": ex.submit(probe.smb1_enabled), "gateways": ex.submit(probe.default_gateways), "arp": ex.submit(probe.arp_neighbors)}
        if not light or not _posture.get("hotfixes"):
            futs["hotfixes"] = ex.submit(probe.hotfixes)
            futs["events"] = ex.submit(probe.recent_system_events)
        out = {"hotfixes": _posture.get("hotfixes"), "events": _posture.get("events")}
        for k, f in futs.items():
            try:
                out[k] = f.result(timeout=60)
            except Exception:
                out[k] = None
    out["collected_at"] = time.time()
    _posture.update(out)
    return out


def posture() -> dict[str, Any]:
    return dict(_posture)


def posture_findings(p: dict[str, Any], listeners: list[dict[str, Any]]) -> list[dict[str, Any]]:
    host = host_asset_id()
    out: list[dict[str, Any]] = []

    def add(fid, title, asset, software, installed, fixed, cvss, technique, kev=False):
        out.append({"id": fid, "cve": technique, "title": title, "asset_id": asset, "software": software, "installed_version": installed,
                    "fixed_version": fixed, "cvss": cvss, "exploitability": round(min(1.0, cvss / 10), 2), "known_exploited": kev})

    for lst in listeners:
        if lst["public"] and lst["port"] in probe.EXPOSURE_PORTS:
            name, cvss, tech = probe.EXPOSURE_PORTS[lst["port"]]
            add(f"EXP-{lst['port']}", f"{name} (TCP {lst['port']}) listening on all interfaces", f"svc-{lst['port']}", name,
                ", ".join(lst["binds"]), "Restrict to management network / firewall scope", cvss, tech, kev=lst["port"] in (3389, 445))
    d = p.get("defender") or {}
    if d:
        if not d.get("RealTimeProtectionEnabled"):
            add("POS-AV-RTP", "Microsoft Defender real-time protection is disabled", host, "Microsoft Defender", "RTP off", "Enable RTP", 9.0, "T1562.001")
        age = d.get("AntivirusSignatureAge") or 0
        if age > 3:
            add("POS-AV-SIG", f"Defender signatures are {age} days old", host, "Microsoft Defender", f"{d.get('AntivirusSignatureVersion')}", "Update signatures", 5.5, "T1562.001")
        if d.get("IsTamperProtected") is False:
            add("POS-AV-TAMPER", "Defender tamper protection is off", host, "Microsoft Defender", "off", "Enable tamper protection", 6.0, "T1562.001")
    for fw in p.get("firewall") or []:
        if not fw["enabled"]:
            add(f"POS-FW-{fw['name']}", f"Windows Firewall {fw['name']} profile is disabled", host, "Windows Firewall", "disabled", "Enable profile", 7.5, "T1562.004")
    if p.get("smb1") is True:
        add("POS-SMB1", "SMBv1 protocol is enabled", host, "SMB server", "SMB1 on", "Disable SMB1", 8.1, "T1210", kev=True)
    hf = [h for h in (p.get("hotfixes") or []) if h.get("installed_on")]
    if hf:
        age_days = int((time.time() - hf[0]["installed_on"]) / 86400)
        if age_days > 45:
            add("POS-PATCH-AGE", f"Last Windows update installed {age_days} days ago ({hf[0]['id']})", host, "Windows Update", hf[0]["id"],
                "Install latest cumulative update", 7.8, "T1190")
    for acct in p.get("accounts") or []:
        if acct["name"].lower() == "guest" and acct["enabled"]:
            add("POS-GUEST", "Built-in Guest account is enabled", host, "Local accounts", "enabled", "Disable Guest", 6.5, "T1078.001")
        if acct["enabled"] and not acct["password_required"]:
            add(f"POS-NOPW-{acct['name']}", f"Local account '{acct['name']}' does not require a password", host, "Local accounts", "no password", "Require password", 7.0, "T1078.003")
    if settings.legacy_host_writes and not workload.config_state().get("lockout_threshold"):
        add("WL-LOCKOUT", "Operations Portal admin login has no account lockout", workload.ASSET_ID, "Operations Portal", "lockout disabled",
            "Enable lockout + rotate credential", 7.3, "T1110")
    return out


# ----------------------------------------------------------------------------- topology
def _rdns_cached(ip: str) -> str | None:
    # A resolver can block indefinitely and can disclose internal addresses.
    if os.getenv("AEGIS_REVERSE_DNS") != "1":
        return None
    if ip not in _rdns:
        _rdns[ip] = probe.reverse_dns(ip)
    return _rdns[ip]


def topology() -> dict[str, Any]:
    """Build the live asset graph (nodes + edges) from the current machine state."""
    ident = probe.host_identity()
    host = host_asset_id()
    procs = probe.process_table()
    socks = probe.sockets()
    lst = probe.listeners(socks, procs)
    platform = probe.platform_pids()
    p = _posture
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def node(nid, **kw):
        nodes[nid] = {"id": nid, **kw}

    def edge(src, dst, rel, crit="medium", **meta):
        edges.append({"source": src, "target": dst, "relation": rel, "criticality": crit, "meta": meta})

    d = p.get("defender") or {}
    node(host, hostname=ident["hostname"], category="server", asset_type="Observed runtime", environment="it", ip=ident["primary_ip"],
         mac=(ident["macs"][0]["mac"] if ident["macs"] else None), os=ident["os"], vendor=ident.get("manufacturer"), model=ident.get("model"),
         owner=ident.get("user"), criticality="critical", zone="host",
         software={"python": ident["python"], "defender_signatures": d.get("AntivirusSignatureVersion"), "cpus": ident["cpus"], "memory_gb": ident["memory_gb"]},
         tags=["this-host", "admin" if ident["admin"] else "standard-user"], discovery_sources=["psutil", "cim"])

    # protected workload
    if settings.legacy_host_writes:
        wl_pid = workload.pid()
        node(workload.ASSET_ID, hostname="Operations Portal", category="workload", asset_type="Protected web workload", environment="it",
             ip=f"127.0.0.1:{workload.PORT}", os=None, vendor="Emberwatch", model="stdlib http", owner=ident.get("user"), criticality="critical", zone="workload",
             software={"port": workload.PORT, "pid": wl_pid}, tags=["protected"], discovery_sources=["registration", "http-probe"])
        edge(workload.ASSET_ID, host, "runs_on", "critical")

    # listeners
    local_groups: dict[str, list[dict]] = {}
    for l in lst:
        if settings.legacy_host_writes and l["port"] == workload.PORT:
            continue
        proc = procs.get(l["pid"] or -1, {})
        untrusted = probe.in_user_writable(proc.get("exe")) or any(probe.in_user_writable(x) for x in probe.cmdline_paths(proc.get("cmdline") or []))
        if l["public"] and l["port"] >= 49152 and l["process"] in ("lsass.exe", "wininit.exe", "services.exe", "svchost.exe", "spoolsv.exe", "System", "?"):
            local_groups.setdefault("rpc-dynamic", []).append(l)
            continue
        if not l["public"] and not untrusted and l["port"] not in probe.SUSPICIOUS_PORTS:
            key = "aegis" if l["pid"] in platform or l["port"] in (5173, 8000) else l["process"].lower()
            local_groups.setdefault(key, []).append(l)
            continue
        sid = f"svc-{l['port']}"
        exp = l["port"] in probe.EXPOSURE_PORTS and l["public"]
        node(sid, hostname=f"{l['service'] or l['process']} :{l['port']}", category="service",
             asset_type=l["service"] or f"TCP listener ({l['process']})", environment="it", ip=", ".join(l["binds"]), criticality="high" if exp or untrusted else "medium",
             zone="exposed" if l["public"] else "local", software={"process": l["process"], "pid": l["pid"], "exe": l["exe"]},
             tags=["listener", "public" if l["public"] else "loopback"] + (["untrusted-process"] if untrusted else []),
             discovery_sources=["psutil.net_connections"])
        edge(sid, host, "runs_on", "high" if exp else "medium", port=l["port"], process=l["process"], pid=l["pid"])
    for key, items in local_groups.items():
        ports = sorted({i["port"] for i in items})
        sid = f"svc-local-{key.replace('.exe', '').replace(' ', '-')}"[:60]
        label = {"rpc-dynamic": "RPC dynamic ports", "aegis": "Emberwatch platform (API/UI)"}.get(key, items[0]["process"])
        node(sid, hostname=f"{label} ({len(ports)} port{'s' if len(ports) != 1 else ''})", category="service",
             asset_type="Windows RPC" if key == "rpc-dynamic" else "Local listener group", environment="it",
             ip=", ".join(str(x) for x in ports[:6]) + ("…" if len(ports) > 6 else ""), criticality="low" if key != "aegis" else "medium",
             zone="exposed" if key == "rpc-dynamic" else "local", software={"ports": ports, "process": items[0]["process"]},
             tags=["listener-group"], discovery_sources=["psutil.net_connections"])
        edge(sid, host, "runs_on", "low", ports=ports)

    # untrusted processes with network activity get their own node
    net_pids = {s["pid"] for s in socks if s["pid"] and s["status"] in (psutil.CONN_LISTEN, psutil.CONN_SYN_SENT, psutil.CONN_ESTABLISHED)}
    for pid in net_pids:
        if pid in platform:
            continue
        pr = procs.get(pid, {})
        paths = [x for x in [pr.get("exe")] + probe.cmdline_paths(pr.get("cmdline") or []) if x]
        if not any(probe.in_user_writable(x) for x in paths):
            continue
        nid = f"proc-{pid}"
        node(nid, hostname=f"{pr.get('name')} (PID {pid})", category="process", asset_type="Untrusted process (user-writable path)", environment="it",
             ip=None, criticality="high", zone="host", software={"pid": pid, "exe": pr.get("exe"), "cmdline": " ".join(pr.get("cmdline") or [])[:300]},
             tags=["untrusted-process"], discovery_sources=["psutil.process_iter"])
        edge(nid, host, "runs_on", "high", pid=pid)
        for l in lst:
            if l["pid"] == pid:
                edge(f"svc-{l['port']}", nid, "opened_by", "high", pid=pid)

    # gateways and LAN neighbours
    gws = p.get("gateways") or []
    for gw in gws:
        node(f"net-gw-{gw}", hostname=_rdns_cached(gw) or f"gateway {gw}", category="network", asset_type="Default gateway", environment="network",
             ip=gw, criticality="high", zone="lan", tags=["gateway"], discovery_sources=["route-table"])
        edge(host, f"net-gw-{gw}", "routes_through", "high")
    for n in (p.get("arp") or [])[:25]:
        if n["ip"] in gws:
            nodes[f"net-gw-{n['ip']}"]["mac"] = n["mac"]
            continue
        nid = f"lan-{n['ip']}"
        meta_svc = n["ip"] == "169.254.169.254"
        node(nid, hostname="Cloud metadata service" if meta_svc else (_rdns_cached(n["ip"]) or n["ip"]), category="network",
             asset_type="Cloud instance metadata endpoint" if meta_svc else "LAN neighbour (ARP)", environment="network", ip=n["ip"],
             mac=n["mac"], criticality="low", zone="lan", known=True, managed=False, tags=["arp"], discovery_sources=["arp"])
        if gws:
            edge(nid, f"net-gw-{gws[0]}", "same_segment", "low")
        else:
            edge(nid, host, "same_segment", "low")

    # remote endpoints (aggregated per remote IP)
    remotes: dict[str, dict[str, Any]] = {}
    for s in socks:
        if not s["raddr"] or s["type"] != "tcp" or s["status"] not in (psutil.CONN_ESTABLISHED, psutil.CONN_SYN_SENT):
            continue
        cls = probe.classify_ip(s["raddr"])
        if cls in ("loopback", "special", "invalid", "none"):
            continue
        r = remotes.setdefault(s["raddr"], {"ports": set(), "procs": set(), "states": set(), "cls": cls, "count": 0, "pids": set()})
        r["ports"].add(s["rport"])
        r["procs"].add(procs.get(s["pid"] or -1, {}).get("name") or "?")
        r["states"].add(s["status"])
        r["pids"].add(s["pid"])
        r["count"] += 1
    ranked = sorted(remotes.items(), key=lambda kv: (kv[1]["cls"] != "documentation", "SYN_SENT" not in kv[1]["states"], -kv[1]["count"]))[:24]
    for ip, r in ranked:
        nid = f"ip-{ip}"
        if nid in nodes or f"lan-{ip}" in nodes:
            target = nid if nid in nodes else f"lan-{ip}"
        else:
            target = nid
            node(nid, hostname=_rdns_cached(ip) or ip, category="remote", asset_type="Remote endpoint" if r["cls"] != "documentation" else "Unroutable address (TEST-NET)",
                 environment="network", ip=ip, criticality="medium" if r["cls"] == "internet" else "low", zone="internet" if r["cls"] in ("internet", "documentation") else "lan",
                 managed=False, tags=[r["cls"]], software={"ports": sorted(r["ports"]), "processes": sorted(r["procs"])}, discovery_sources=["psutil.net_connections"])
        src = host
        for pid in r["pids"]:
            if f"proc-{pid}" in nodes:
                src = f"proc-{pid}"
        edge(src, target, "connects_to", "medium", ports=sorted(r["ports"]), processes=sorted(r["procs"]), states=sorted(r["states"]), connections=r["count"])
    from . import classifier
    classifier.enrich_topology_nodes(nodes)
    return {"nodes": nodes, "edges": edges, "listeners": lst}


def apply_topology(topo: dict[str, Any], *, discovered_marker: bool = True) -> dict[str, Any]:
    """Upsert nodes/edges; preserve GCP cloud inventory & edges; drop stale healthy host-local ones."""
    added, removed = [], []
    with _lock, session_scope() as s:
        existing = {a.id: a for a in s.query(Asset).all()}
        now = utcnow()
        for nid, n in topo["nodes"].items():
            a = existing.get(nid)
            fields = {k: v for k, v in n.items() if k not in ("id", "first_seen", "last_seen")}
            tier = (fields.get("software") or {}).get("classification_tier", "known_managed")
            default_managed = tier == "known_managed"
            if a is None:
                a = Asset(id=nid, status="healthy", known=fields.pop("known", True), managed=fields.pop("managed", default_managed),
                          classification_confidence=1.0, first_seen=now, **{k: v for k, v in fields.items()})
                if discovered_marker and existing:
                    a.status = "discovered"
                    a.tags = list(a.tags or []) + ["new"]
                s.add(a)
                added.append(nid)
            else:
                fields.pop("known", None)
                for k, v in fields.items():
                    if k == "tags" and "new" in (a.tags or []):
                        v = list(v) + ["new"]
                    setattr(a, k, v)
            a.last_seen = now
        # Only replace host-local edges; preserve GCP cloud edges
        s.query(Dependency).filter(
            ~(Dependency.source.like("gcp-%") | Dependency.target.like("gcp-%"))
        ).delete(synchronize_session=False)
        s.flush()
        for aid, a in existing.items():
            if aid.startswith(("gcp-", "inv-")):
                continue
            if aid not in topo["nodes"] and a.status in ("healthy", "discovered", "recovered") and a.category in ("service", "remote", "process", "network"):
                if delete_asset(s, aid):
                    removed.append(aid)
        s.flush()
        keep = set(topo["nodes"]) | {a for a in existing if a not in removed}
        existing_gcp_edges = {(d.source, d.target, d.relation) for d in s.query(Dependency).all()}
        seen = set(existing_gcp_edges)

        # Ensure cloud-to-host bridge edge if matching GCP VM is present
        ident = probe.host_identity()
        host_id = host_asset_id()
        for aid, a in existing.items():
            if aid.startswith("gcp-vm-") and (
                (a.ip and a.ip == ident.get("primary_ip")) or (a.hostname and a.hostname.lower() == ident.get("hostname", "").lower())
            ):
                topo["edges"] = list(topo["edges"]) + [
                    {"source": host_id, "target": aid, "relation": "hosted_on_cloud_vm", "criticality": "critical"},
                    {"source": aid, "target": host_id, "relation": "hosts_runtime", "criticality": "critical"},
                ]

        for e in topo["edges"]:
            k = (e["source"], e["target"], e["relation"])
            if k in seen or e["source"] not in keep or e["target"] not in keep:
                continue
            seen.add(k)
            s.add(Dependency(source=e["source"], target=e["target"], relation=e["relation"], criticality=e["criticality"],
                             discovered=e["source"] in added or e["target"] in added, meta=e.get("meta") or {}))
    if added or removed:
        from ..graphsvc import invalidate_cache
        invalidate_cache()
        # Only broadcast live graph WS event if non-ephemeral CIs changed (prevents 3s outbound IP churn jitter)
        meaningful = [x for x in (added + removed) if not x.startswith("ip-") or "203.0.113." in x]
        if meaningful:
            bus.publish("graph", {"reason": "topology", "added": added, "removed": removed})
    return {"added": added, "removed": removed}


def refresh_topology() -> dict[str, Any]:
    topo = topology()
    diff = apply_topology(topo)
    _update_services(topo["listeners"])
    return {**diff, "nodes": len(topo["nodes"]), "edges": len(topo["edges"])}


# ----------------------------------------------------------------------------- services, vulns, patches, backups, telemetry
def _update_services(listeners: list[dict[str, Any]]) -> None:
    host = host_asset_id()
    ports = {l["port"] for l in listeners}
    wl_up = settings.legacy_host_writes and workload.health(0.8).get("up")
    d = (_posture.get("defender") or {})
    spec = [
        (workload.SERVICE_ID, "Operations Portal", "Protected internal web workload served from this host (127.0.0.1:%d)." % workload.PORT, "tier0",
         5, [workload.ASSET_ID, host], workload.ASSET_ID, "operational" if wl_up else "down"),
        ("svc-remote-admin", "Remote administration", "RDP / WinRM / SMB management surfaces of this host.", "tier1", 30,
         [f"svc-{p}" for p in (3389, 5985, 5986, 445) if p in ports] + [host], host, "operational" if ports & {3389, 5985} else "degraded"),
        ("svc-endpoint-protection", "Endpoint protection", "Microsoft Defender antivirus and real-time protection.", "tier0", 15, [host], host,
         "operational" if d.get("RealTimeProtectionEnabled") else ("degraded" if d else "unknown")),
        ("svc-aegis", "Emberwatch defense platform", "Observed platform runtime.", "tier1", 10, ["svc-local-aegis", host], host, "operational"),
    ]
    if not settings.legacy_host_writes:
        spec = [row for row in spec if row[0] != workload.SERVICE_ID
                and (row[0] != "svc-endpoint-protection" or d)
                and (row[0] != "svc-remote-admin" or ports & {3389, 5985, 5986, 445})]
    changed = []
    with session_scope() as s:
        if not settings.legacy_host_writes:
            legacy = s.get(Asset, workload.ASSET_ID)
            if legacy:
                legacy.known = False
            current = {row[0] for row in spec}
            for retired in {workload.SERVICE_ID, "svc-endpoint-protection", "svc-remote-admin"} - current:
                s.query(BusinessService).filter(BusinessService.id == retired).delete()
        gcp_soc_vms = [a.id for a in s.query(Asset).filter(Asset.id.like("gcp-vm-%")).all()
                       if any(k in (a.hostname or "").lower() for k in ("ai-soc", "dfir", "rem-orch"))]
        if gcp_soc_vms:
            spec.append((
                "svc-gcp-secops",
                "GCP SecOps & DFIR Cloud Plane",
                f"Google Cloud AI-SOC, DFIR forensics & remediation fleet ({len(gcp_soc_vms)} cloud VMs).",
                "tier0",
                15,
                gcp_soc_vms,
                gcp_soc_vms[0],
                "operational",
            ))
        for sid, name, desc, tier, rto, assets, entry, status in spec:
            bs = s.get(BusinessService, sid)
            if bs is None:
                s.add(BusinessService(id=sid, name=name, description=desc, tier=tier, owner=probe.host_identity().get("user") or "operator",
                                      rto_minutes=rto, revenue_per_hour=0, assets=assets, entry_asset=entry, status=status))
                changed.append(sid)
            else:
                bs.assets = assets
                # mission runtimes own transitional states (recovering); the monitor only reflects hard up/down
                if bs.status != status and bs.status != "recovering":
                    bs.status = status
                    changed.append(sid)
    for sid in changed:
        bus.publish("service", {"id": sid})


def write_findings(p: dict[str, Any], listeners: list[dict[str, Any]]) -> int:
    found = posture_findings(p, listeners)
    with session_scope() as s:
        assets = {a.id for a in s.query(Asset).all()}
        existing = {v.id: v for v in s.query(Vulnerability).all()}
        for f in found:
            if f["asset_id"] not in assets:
                f["asset_id"] = host_asset_id()
            v = existing.get(f["id"])
            if v is None:
                s.add(Vulnerability(**f, status="open"))
            elif v.status not in ("closed", "mitigated"):
                for k, val in f.items():
                    setattr(v, k, val)
        ids = {f["id"] for f in found}
        for vid, v in existing.items():
            if vid.startswith("GCP-"):
                continue  # cloud posture findings are managed by gcp.sync()
            if vid not in ids and v.status == "open":
                v.status = "closed"
                v.closed_evidence = {"by": "re-scan", "ts": time.time(), "note": "condition no longer observed on host"}
    return len(found)


def write_patches(p: dict[str, Any]) -> int:
    hf = p.get("hotfixes") or []
    with session_scope() as s:
        s.query(Patch).delete()
        for h in hf:
            s.add(Patch(id=h["id"] or "KB?", name=h.get("description") or "Update", software="Windows", from_version="-",
                        to_version=h["id"] or "-", approved=True, requires_reboot=True, maintenance_window="installed",
                        compatible_os=[probe.host_identity()["os"]],
                        sha256=hashlib.sha256(json.dumps(h, sort_keys=True, default=str).encode()).hexdigest(),
                        config_changes={"installed_on": h.get("installed_on"), "installed_by": h.get("installed_by")}))
    return len(hf)


def write_backups() -> None:
    info = workload.baseline_info()
    autoruns = probe.autoruns()
    path = workload.ROOT / "autoruns_baseline.json"
    if not path.exists():
        path.write_text(json.dumps(autoruns, indent=2), encoding="utf-8")
    ab = path.read_text(encoding="utf-8")
    with session_scope() as s:
        s.query(Backup).delete()
        s.add(Backup(id="BKP-WL-GOLDEN", asset_id=workload.ASSET_ID, created_at=_dt(info["created"]), kind="snapshot", immutable=True,
                     size_mb=max(0, info["size_bytes"] // 2**20), sha256=info["manifest_sha256"], location=info["path"],
                     file_path=str(workload.BASE / "manifest.json"), malware_scan="clean", status="available"))
        s.add(Backup(id="BKP-AUTORUN-BASE", asset_id=host_asset_id(), created_at=_dt(path.stat().st_mtime), kind="snapshot", immutable=False,
                     size_mb=0, sha256=hashlib.sha256(ab.encode()).hexdigest(), location=str(path.parent), file_path=str(path),
                     malware_scan="clean", status="available"))


def write_policies_and_agents() -> None:
    with session_scope() as s:
        s.query(Policy).delete()
        for pid, name, desc, cat, params in LIVE_POLICIES:
            s.add(Policy(id=pid, name=name, description=desc, category=cat, params=params))
        have = {a.name: a for a in s.query(AgentVersion).filter(AgentVersion.kind == "core").all()}
        for name, desc, caps in LIVE_AGENTS:
            act_perms = ["host:act (policy-gated)"] if name in ("threat-containment", "autonomous-patching", "cyber-recovery", "autonomous-restart") else ["host:read", "cloud:read"]
            if name not in have:
                s.add(AgentVersion(name=name, version="1.0.0", kind="core", status="active", description=desc, capabilities=caps,
                                   permissions=act_perms, activated_at=utcnow(), generated_by="built-in"))
            else:
                have[name].status = "active"
                have[name].description = desc
                have[name].capabilities = caps


def telemetry(source: str, event_type: str, payload: dict[str, Any], *, asset_id: str | None = None, severity: str = "info",
              raw: str | None = None, ts: float | None = None) -> None:
    with session_scope() as s:
        s.add(TelemetryEvent(ts=_dt(ts or time.time()), source=source, asset_id=asset_id, event_type=event_type, severity=severity,
                             payload=payload, raw=raw, parsed=True, parser=source))


def trim_telemetry(keep: int = 6000) -> None:
    if keep < 1:
        raise ValueError("Host retention must be positive")
    # Only the collector owns this rolling window. Preserve cloud evidence and
    # externally ingested records, even when a source name overlaps.
    local = or_(
        TelemetryEvent.source.in_(("process","socket_inventory","autoruns","fim","web_access",
                                   "availability","windows_eventlog")) & (TelemetryEvent.parser == TelemetryEvent.source),
        TelemetryEvent.source.in_(("netconn","socket_inventory")) & (TelemetryEvent.parser == "psutil"),
        (TelemetryEvent.source == "autoruns") & (TelemetryEvent.parser == "winreg"),
    )
    with session_scope() as s:
        rows = s.query(TelemetryEvent).filter(local, TelemetryEvent.injected_by.is_(None))
        cutoff = rows.with_entities(TelemetryEvent.id).order_by(TelemetryEvent.id.desc()).offset(keep).limit(1).scalar()
        if cutoff is not None:
            rows.filter(TelemetryEvent.id <= cutoff).delete(synchronize_session=False)


def backfill_telemetry(p: dict[str, Any], topo: dict[str, Any]) -> None:
    host = host_asset_id()
    level = {"Error": "high", "Critical": "critical", "Warning": "medium"}
    with session_scope() as s:
        for e in p.get("events") or []:
            s.add(TelemetryEvent(ts=_dt(e["ts"]) or utcnow(), source="windows_eventlog", asset_id=host, event_type=f"{e['log']}/{e['id']}",
                                 severity=level.get(e.get("level") or "", "info"), payload={k: e[k] for k in ("provider", "level", "log", "id")},
                                 raw=e["message"], parsed=True, parser="windows_eventlog"))
        for l in topo["listeners"]:
            s.add(TelemetryEvent(ts=utcnow(), source="socket_inventory", asset_id=host, event_type="listener", severity="info",
                                 payload={"port": l["port"], "process": l["process"], "binds": l["binds"], "public": l["public"]}, parsed=True, parser="psutil"))
        for e in topo["edges"]:
            if e["relation"] == "connects_to":
                s.add(TelemetryEvent(ts=utcnow(), source="netconn", asset_id=e["target"], event_type="connection", severity="info",
                                     payload=e["meta"], parsed=True, parser="psutil"))
        for ar in probe.autoruns():
            s.add(TelemetryEvent(ts=utcnow(), source="autoruns", asset_id=host, event_type="autorun_entry", severity="medium" if ar["user_writable_target"] else "info",
                                 payload=ar, parsed=True, parser="winreg"))


def full_sync(reset: bool = False, full: bool = False) -> dict[str, Any]:
    with _lock:
        t0 = time.time()
        if reset:
            reset_tables(full)
        if settings.legacy_host_writes:
            workload.provision()
            if not workload.health().get("up"):
                try:
                    workload.start()
                except Exception:
                    pass
        write_policies_and_agents()
        p = collect_posture()
        topo = topology()
        apply_topology(topo, discovered_marker=not reset)
        _update_services(topo["listeners"])
        nf = write_findings(p, topo["listeners"])
        npatch = write_patches(p)
        if settings.legacy_host_writes and (workload.BASE / "manifest.json").exists():
            write_backups()
        if reset:
            backfill_telemetry(p, topo)
        # Auto-sync Google Cloud inventory (read-only) so cloud CIs, classification & attack paths are always live
        gcp_res = None
        try:
            from ..connectors import gcp
            if gcp.enabled():
                gcp_res = gcp.sync()
                _update_services(topo["listeners"])
        except Exception:
            gcp_res = None
        trim_telemetry()
        res = {"nodes": len(topo["nodes"]), "edges": len(topo["edges"]), "findings": nf, "hotfixes": npatch,
               "gcp": gcp_res, "duration_s": round(time.time() - t0, 2)}
    bus.publish("graph", {"reason": "full_sync"})
    bus.publish("asset", {"reason": "full_sync"})
    return res


def counts() -> dict[str, int]:
    from ..db import Mission
    with session_scope() as s:
        return {"assets": s.query(Asset).count(), "known_assets": s.query(Asset).count(), "dependencies": s.query(Dependency).count(),
                "telemetry": s.query(TelemetryEvent).count(), "vulnerabilities": s.query(Vulnerability).count(), "alerts": s.query(Alert).count(),
                "patches": s.query(Patch).count(), "backups": s.query(Backup).count(), "business_services": s.query(BusinessService).count(),
                "policies": s.query(Policy).count(), "missions": s.query(Mission).count()}
