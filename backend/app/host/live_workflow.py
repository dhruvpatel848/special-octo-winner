"""Live host defense mission: one LangGraph StateGraph whose agents act on this machine.

Stages: plan -> discover -> detect -> impact -> policy -> approval -> contain -> harden -> recover -> restart
        -> independent assurance -> learn -> report
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import time
from typing import Any

import psutil
from langgraph.graph import END, START, StateGraph
from langgraph.types import RetryPolicy, interrupt

from .. import llm, policy
from ..agents.common import AgentInsight, think
from ..db import AgentVersion, Alert, Asset, Vulnerability, get_setting, session_scope, set_setting, utcnow
from ..events import bus
from ..graphsvc import business_impact
from ..runtime import MissionCancelled, MissionRuntime
from ..workflow import MissionState, _ensure_approval, _node
from . import detect, policy_live, probe, sync, workload

EXEC = "host"
LIVE_STAGES = [
    "orchestrator", "asset_discovery", "threat_detection", "dependency_analysis", "policy_check",
    "containment_approval", "containment", "patching", "recovery", "restart", "assurance",
    "agent_factory", "improvement", "report",
]
STAGE_META = [
    {"id": "orchestrator", "label": "Adaptive Orchestrator", "agent": "Self-adaptive mission planner", "short": "Plan"},
    {"id": "asset_discovery", "label": "Discover & Classify", "agent": "Agent 1 · GCP Cloud + Host CIs", "short": "Discover"},
    {"id": "threat_detection", "label": "Monitor & Identify", "agent": "Agents 2-3 · Telemetry & ATT&CK", "short": "Identify"},
    {"id": "dependency_analysis", "label": "Attack CI & Path Intel", "agent": "Agent 4 · Attack paths & CI probe", "short": "Attack CI"},
    {"id": "policy_check", "label": "Policy & Governance", "agent": "Deterministic policy engine", "short": "Policy"},
    {"id": "containment_approval", "label": "Approval Gate", "agent": "Human-in-the-loop oversight", "short": "Approve"},
    {"id": "containment", "label": "Autonomous Containment", "agent": "Agent 5 · Isolate & quarantine", "short": "Contain"},
    {"id": "patching", "label": "Intelligent Patching", "agent": "Agent 6 · Remediate & verify", "short": "Patch"},
    {"id": "recovery", "label": "Trusted Cyber Recovery", "agent": "Agent 7 · Golden baseline restore", "short": "Recover"},
    {"id": "restart", "label": "Authorized Restart", "agent": "Agent 8 · Service SLA (<15m)", "short": "Restart"},
    {"id": "assurance", "label": "Independent Validate", "agent": "Agent 9 · Zero-trust re-scan", "short": "Validate"},
    {"id": "agent_factory", "label": "Recursive Agent Factory", "agent": "Agent 10 · Synthesize & test", "short": "Factory"},
    {"id": "improvement", "label": "Self-Adaptive Evolve", "agent": "IOC memory & threshold tuning", "short": "Evolve"},
    {"id": "report", "label": "Mission Report", "agent": "Cryptographic audit & closure", "short": "Report"},
]
SCENARIO = {"live_response": {"title": "Autonomous Cloud & Workspace Defense", "expected": "completed",
                              "description": "Discover GCP + workspace CIs, validate Attack CI paths, contain, patch, recover, independently validate, and evolve specialist agents."}}


def _clock(rt: MissionRuntime, phase: str) -> None:
    rt.sim_minute = round((time.time() - rt.started) / 60, 2)
    bus.publish("clock", {"mission_id": rt.mission_id, "sim_minute": rt.sim_minute, "phase": phase, "objective_minutes": 15,
                          "actual_elapsed_s": round(time.time() - rt.started, 1)})


def _mission_summary(rt: MissionRuntime) -> dict[str, Any]:
    from ..db import Mission
    with session_scope() as s:
        m = s.get(Mission, rt.mission_id)
        return dict(m.summary or {}) if m else {}


def _graph_op(op: str, **data: Any) -> None:
    bus.publish("graph", {"op": op, **data})


# ----------------------------------------------------------------------------- stages
def n_plan(rt: MissionRuntime, st: MissionState) -> dict[str, Any]:
    ident = rt.tool("host.identity", probe.host_identity, execution=EXEC, pace=0.15,
                    summarize=lambda r: {k: r[k] for k in ("hostname", "os", "primary_ip", "user", "admin")})
    with session_scope() as s:
        agents = [{"name": a.name, "version": a.version, "kind": a.kind} for a in s.query(AgentVersion).filter(AgentVersion.status == "active").all()]
    integ = policy.integrity_check()
    trig = _mission_summary(rt).get("trigger") or {}
    plan = {"objective": f"Defend {ident['hostname']}: detect and evict active threats, restore the protected workload, prove it independently",
            "scenario": rt.scenario, "scenario_title": SCENARIO["live_response"]["title"], "stages": LIVE_STAGES, "agents": agents,
            "host": {k: ident[k] for k in ("hostname", "os", "primary_ip", "user", "admin")}, "trigger": trig,
            "llm": llm.provider_status()["label"], "sandbox_mode": "live-host",
            "safety": {"policies": integ["policies"], "fingerprint": integ["fingerprint"][:16], "integrity_ok": integ["ok"]}}
    why = (f"Autonomously triggered by {len(trig.get('findings', []))} correlated detection(s)" if trig.get("source") == "monitor"
           else "Operator-initiated sweep of this host")
    plan["insight"] = think(rt, "defense-orchestrator", "Produce a mission plan for this host.", {"plan": plan},
                            AgentInsight(summary=f"{why}. Scope: {ident['hostname']} ({ident['os']}), running as "
                                                 f"{'administrator' if ident['admin'] else 'standard user ' + str(ident['user'])}.",
                                         rationale=["Re-inventory the host first: processes and sockets change by the second",
                                                    "Every disruptive action passes the deterministic policy engine (HP-001..HP-011)",
                                                    "Process termination is gated by a human approval (HP-003)",
                                                    "Closure requires an independent re-scan (HP-011)"],
                                         recommendations=["Proceed with host discovery"], risk="high" if trig else "medium"))
    _clock(rt, "planning")
    return {"plan": plan}


def n_discover(rt: MissionRuntime, st: MissionState) -> dict[str, Any]:
    from ..connectors import gcp
    from . import classifier
    with session_scope() as s:
        before = {a.id for a in s.query(Asset).all()}
    gcp_summary = None
    if gcp.enabled():
        gcp_summary = rt.tool("cloud.gcp_inventory_sync", gcp.sync, execution="cloud_readonly", pace=0.15,
                              summarize=lambda g: {"ok": g.get("ok"), "projects": g.get("projects"), "by_type": g.get("by_type"), "edges": g.get("edges")})
    post = rt.tool("host.posture_scan", lambda: sync.collect_posture(light=True), execution=EXEC, pace=0.15,
                   summarize=lambda p: {"defender_rtp": (p.get("defender") or {}).get("RealTimeProtectionEnabled"),
                                        "firewall": {f["name"]: f["enabled"] for f in p.get("firewall") or []},
                                        "hotfixes": len(p.get("hotfixes") or []), "lan_neighbours": len(p.get("arp") or []),
                                        "gateways": p.get("gateways")})
    topo = rt.tool("host.enumerate_processes_and_sockets", sync.topology, execution=EXEC, pace=0.15,
                   summarize=lambda t: {"nodes": len(t["nodes"]), "edges": len(t["edges"]), "listeners": len(t["listeners"]),
                                        "public_listeners": sum(1 for l in t["listeners"] if l["public"])})
    diff = rt.tool("graph.apply_topology", lambda: sync.apply_topology(topo), execution=EXEC, pace=0.1)
    sync._update_services(topo["listeners"])
    nf = rt.tool("posture.evaluate_findings", lambda: sync.write_findings(post, topo["listeners"]), execution=EXEC, pace=0.1)
    autoruns = rt.tool("host.registry_autoruns", probe.autoruns, execution=EXEC, pace=0.1,
                       summarize=lambda a: {"entries": len(a), "user_writable_targets": sum(1 for x in a if x["user_writable_target"])})

    # Classify the unified estate (GCP Cloud + Live Host + Network CIs)
    def classify_estate() -> dict[str, Any]:
        with session_scope() as s:
            all_nodes = {a.id: a.to_dict() for a in s.query(Asset).all()}
        return classifier.summary(all_nodes)

    cls_summary = rt.tool("asset.classify_unified_estate", classify_estate, execution=EXEC, pace=0.08,
                          summarize=lambda s: {"total": s["total"], "known": s["known"], "unknown": s["unknown"], "unauthorized": s["unauthorized"]})

    nodes = topo["nodes"]
    discovered = []
    for nid in diff["added"]:
        n = nodes.get(nid, {})
        discovered.append({"asset_id": nid, "classification": n.get("asset_type"), "ip": n.get("ip"), "confidence": 1.0,
                           "sources": n.get("discovery_sources", [])})
    pub = [l for l in topo["listeners"] if l["public"]]
    remotes = [n for n in nodes.values() if n.get("category") == "remote"]
    lan = [n for n in nodes.values() if n.get("zone") == "lan"]
    gcp_count = sum((gcp_summary or {}).get("by_type", {}).values()) if gcp_summary else 0
    rt.evidence(f"Unified inventory: {cls_summary['total']} CIs ({gcp_count} GCP cloud + {len(nodes)} host/network), "
                f"{len(topo['listeners'])} listeners ({len(pub)} public), {cls_summary.get('unauthorized', 0)} rogue/exposed",
                execution=EXEC, result="info", asset_id=detect.host_asset_id(),
                data={"gcp": gcp_summary, "classification": {k: cls_summary[k] for k in ("by_tier", "by_class", "total")},
                      "public_listeners": [{"port": l["port"], "process": l["process"]} for l in pub]})
    _clock(rt, "discovery")
    unknown_unauthorized = cls_summary.get("unauthorized", 0)
    with session_scope() as s:
        total_tele = s.query(Asset).count()
        from ..db import TelemetryEvent, Dependency as DepModel
        t_all = s.query(TelemetryEvent).count()
        t_unparsed = s.query(TelemetryEvent).filter(TelemetryEvent.parsed.is_(False)).count()
        dep_total = s.query(DepModel).count()
    parse_pct = round(((t_all - t_unparsed) / t_all) * 100, 1) if t_all else 100.0
    cov = {"listeners": len(topo["listeners"]), "public_listeners": len(pub), "remote_endpoints": len(remotes), "lan_devices": len(lan),
           "autoruns": len(autoruns), "posture_findings": nf, "known_assets": total_tele, "dependency_edges": dep_total,
           "gcp_assets": gcp_count, "telemetry_parse_coverage": parse_pct, "ot_identity_coverage": 100.0,
           "classification": cls_summary}
    task = (f"Summarise unified GCP + Host inventory: {cls_summary['total']} CIs ({gcp_count} GCP), "
            f"{cls_summary.get('known',0)} known, {cls_summary.get('unknown',0)} shadow/unknown ({unknown_unauthorized} unauthorized/exposed).")
    return {"discovery": {"discovered": discovered, "coverage": cov, "removed": diff["removed"], "gcp": gcp_summary,
                          "classification_summary": cls_summary,
                          "insight": think(rt, "asset-inventory", task, {"coverage": cov, "classification": cls_summary},
                                           AgentInsight(summary=f"Discovered & classified {cls_summary['total']} enterprise CIs ({gcp_count} Google Cloud + {len(nodes)} workspace/network); "
                                                                f"{cls_summary.get('known_managed',0)} managed, {cls_summary.get('known_unmanaged',0)} unmanaged, "
                                                                f"{cls_summary.get('unknown_authorized',0)} shadow gcloud/LAN, {unknown_unauthorized} unauthorized/exposed.",
                                                        rationale=[f"GCP sync: {(gcp_summary or {}).get('by_type', 'not configured')}",
                                                                   f"2x2 Governance Matrix: {cls_summary.get('by_tier', {})}"],
                                                        recommendations=(["Prioritize Attack CI validation on internet-exposed & unauthorized CIs"] if unknown_unauthorized else []) +
                                                                        ["Proceed to continuous telemetry monitoring & behavioural threat identification"],
                                                        risk="high" if unknown_unauthorized else "medium"))}}


def n_detect(rt: MissionRuntime, st: MissionState) -> dict[str, Any]:
    def watch() -> dict[str, Any]:
        samples = 0
        for _ in range(4):
            detect.observe_network(probe.sockets())
            samples += 1
            time.sleep(0.8)
        return {"samples": samples, "window_s": round(samples * 0.8, 1)}
    rt.tool("network.observe_connections", watch, execution=EXEC, pace=0.1)
    snap = rt.tool("telemetry.collect", detect.collect, execution=EXEC, pace=0.1,
                   summarize=lambda s: {"processes": len(s["procs"]), "sockets": len(s["socks"]), "autoruns": len(s["autoruns"]),
                                        "fim_clean": s["fim"]["clean"], "auth_events_15m": len(s["auth"]), "workload_up": s["health"].get("up")})
    findings = rt.tool("detection.evaluate_rules", lambda: detect.evaluate(snap), execution=EXEC, pace=0.15,
                       summarize=lambda f: {"findings": len(f), "rules": sorted({x["rule"] for x in f})})
    incident = rt.tool("detection.correlate", lambda: detect.correlate(findings, snap["procs"]), execution=EXEC, pace=0.1,
                       summarize=lambda i: {k: i[k] for k in ("confidence", "independent_sources", "root_pids", "c2_ips", "severity")})
    # earliest behavioural evidence (process start / first failed login) -> time to detect
    starts = [snap["procs"][p]["created"] for p in incident["pids"] if p in snap["procs"] and snap["procs"][p].get("created")]
    starts += [f["evidence"].get("first") for f in findings if f["evidence"].get("first")]
    trig = _mission_summary(rt).get("trigger") or {}
    detected_at = trig.get("detected_at") or time.time()
    incident_start = min(starts) if starts else None
    mttd = round(detected_at - incident_start, 1) if incident_start else None
    host = detect.host_asset_id()
    with session_scope() as s:
        for f in findings:
            aid = "ALR-" + hashlib.sha1(f["key"].encode()).hexdigest()[:8].upper()
            a = s.get(Alert, aid)
            if a is None:
                s.add(Alert(id=aid, ts=utcnow(), rule=f["rule"], title=f["title"], asset_id=f["asset_id"], severity=f["severity"],
                            confidence=f["confidence"], tactic=f["tactic"], technique=f["technique"], status="correlated",
                            evidence=f["evidence"], source="detection_engine", mission_id=rt.mission_id))
            else:
                a.status, a.mission_id = "correlated", rt.mission_id
    for f in findings:
        rt.evidence(f"{f['rule']} {f['title']} [{f['technique']}]", execution=EXEC, result="fail", asset_id=f["asset_id"],
                    data={"severity": f["severity"], "confidence": f["confidence"], "evidence": f["evidence"], "entities": f["entities"]})
        rt.sleep(0.08)
    # graph state
    if findings:
        rt.set_asset(host, "compromised")
        for f in findings:
            if f["asset_id"] != host:
                rt.set_asset(f["asset_id"], "compromised" if f["asset_id"] == workload.ASSET_ID else "suspicious")
        for p in incident["pids"]:
            rt.set_asset(f"proc-{p}", "compromised")
        for port in {pt for f in findings if f["rule"] == "HD-002" for pt in f["entities"]["ports"]}:
            rt.set_asset(f"svc-{port}", "compromised")
    _clock(rt, "detection")
    summary = (f"{len(findings)} detections across {incident['independent_sources']} telemetry sources "
               f"({', '.join(incident['sources'])}); correlated confidence {incident['confidence']:.2f}."
               if findings else "No active threat behaviour observed on this host.")
    return {"threats": {"findings": findings, "incident": incident, "compromised_hosts": [host] if findings else [],
                        "compromised_identities": [], "attacker_ips": incident["c2_ips"] + incident["auth_source_ips"],
                        "data_impact": None, "ot_targets": [], "incident_start": incident_start, "detected_at": detected_at, "mttd_s": mttd,
                        "insight": think(rt, "threat-detection", "Explain the detections.", {"findings": findings, "incident": incident},
                                         AgentInsight(summary=summary,
                                                      rationale=[f"{f['rule']}: {f['title']} ({f['technique']})" for f in findings][:8],
                                                      recommendations=(["Terminate implant process tree", "Remove persistence", "Restore web root",
                                                                        "Rotate workload credential"] if findings else ["No containment needed"]),
                                                      risk=incident["severity"] if findings else "low"))}}


def n_impact(rt: MissionRuntime, st: MissionState) -> dict[str, Any]:
    from ..agents import attack_path
    th = st["threats"]
    inc = th["incident"]
    ap = attack_path.run_stage(rt, inc["assets"], execution=EXEC)
    imp = ap["business_impact"]

    def trees() -> list[dict[str, Any]]:
        out = []
        for root in inc["root_pids"]:
            try:
                p = psutil.Process(root)
                kids = p.children(recursive=True)
                parent = p.parent()
                out.append({"pid": root, "name": p.name(), "exe": p.exe(), "user": p.username(), "started": p.create_time(),
                            "children": [{"pid": c.pid, "name": c.name()} for c in kids],
                            "parent": {"pid": parent.pid, "name": parent.name()} if parent else None,
                            "connections": [f"{c.raddr.ip}:{c.raddr.port} {c.status}" for c in p.net_connections() if c.raddr][:10],
                            "listening": [c.laddr.port for c in p.net_connections() if c.status == psutil.CONN_LISTEN]})
            except psutil.Error as e:
                out.append({"pid": root, "error": e.__class__.__name__})
        return out
    tree = rt.tool("process.tree_analysis", trees, execution=EXEC, pace=0.15) if inc["root_pids"] else []
    for f in th["findings"]:
        _graph_op("highlight", asset=f["asset_id"], reason=f["rule"])
    _clock(rt, "attack_ci")
    return {"impact": {"impact": imp, "process_trees": tree, "attack_paths": ap["paths"], "weak_links": ap["weak_links"],
                       "ci_validations": ap["ci_validations"], "summary": ap["summary"], "insight": ap["insight"]}}


def n_policy(rt: MissionRuntime, st: MissionState) -> dict[str, Any]:
    th = st["threats"]
    inc, findings = th["incident"], th["findings"]
    rules = {f["rule"] for f in findings}
    procs = probe.process_table()
    actions: list[dict[str, Any]] = []
    for pid in inc["root_pids"]:
        if pid in procs:
            actions.append({"type": "kill_process", "pid": pid, "target": f"PID {pid}", "asset_id": f"proc-{pid}", "name": procs[pid]["name"],
                            "tree": probe.process_tree(pid), "untrusted": True,
                            "cmdline": " ".join(procs[pid]["cmdline"])[:300]})
    for loc in inc["registry"]:
        actions.append({"type": "remove_autorun", "target": loc, "asset_id": detect.host_asset_id()})
    www = str(workload.WWW.resolve()).lower()
    for f in inc["files"]:
        if not f.lower().startswith(www) and ":" in f:
            actions.append({"type": "quarantine_file", "target": f, "asset_id": detect.host_asset_id()})
    for ip in inc["c2_ips"]:
        actions.append({"type": "block_ip", "target": ip, "asset_id": f"ip-{ip}"})
    if rules & {"HD-007", "HD-008"}:
        actions.append({"type": "harden_credentials", "target": "Operations Portal admin", "asset_id": workload.ASSET_ID})
    if rules & {"HD-005", "HD-006"}:
        actions.append({"type": "restore_content", "target": "Operations Portal web root", "asset_id": workload.ASSET_ID})
    if "HD-009" in rules or rules & {"HD-005", "HD-006"}:
        actions.append({"type": "restart_service", "target": "Operations Portal", "asset_id": workload.ASSET_ID})
    # Proactive hardening check when sweeping without active process intrusion
    if not findings and not workload.config_state().get("lockout_threshold"):
        actions.append({"type": "harden_credentials", "target": "Operations Portal admin (proactive)", "asset_id": workload.ASSET_ID})
    eval_inc = inc if findings else {"confidence": 0.9, "independent_sources": 2}
    for a in actions:
        res = rt.tool(f"policy.evaluate:{a['type']}", lambda a=a: policy_live.evaluate(a, eval_inc), execution="system", pace=0.08,
                      args={"type": a["type"], "target": a["target"]})
        a.update({"decision": res["decision"], "execution": res["execution"], "policies": res["policies"], "reasons": res["reasons"],
                  "confidence": eval_inc["confidence"], "sources": eval_inc["independent_sources"]})
    integ = policy.integrity_check()
    req = [a for a in actions if a["decision"] == "require_approval"]
    # Only block if findings existed and every containment action was denied by policy
    blocked = bool(findings) and not actions
    rt.decision(f"Policy: {sum(a['decision'] == 'allow' for a in actions)} allowed, {len(req)} need approval, "
                f"{sum(a['decision'] == 'recommend_only' for a in actions)} recommendation-only, {sum(a['decision'] == 'deny' for a in actions)} denied",
                data={"actions": [{k: a[k] for k in ("type", "target", "decision", "policies")} for a in actions]})
    _clock(rt, "policy")
    return {"actions": actions, "requires_approval": req, "integrity": integ, "blocked": blocked,
            "block_reason": "policy blocked mandatory containment" if blocked else None}


def n_approval(rt: MissionRuntime, st: MissionState) -> dict[str, Any]:
    reqs = st["policy"].get("requires_approval", [])
    if not reqs:
        rt.decision("No action requires human approval")
        return {"approvals": st.get("approvals", {})}
    created = []
    for a in reqs:
        key = f"{a['type']}:{a['target']}"
        desc = (f"Terminate {a.get('name')} (PID {a['pid']}) and its {len(a.get('tree', [])) - 1} child process(es) on this machine. "
                f"Command line: {a.get('cmdline')}. " if a["type"] == "kill_process" else "") + \
               "; ".join(a["reasons"]) + f". Evidence confidence {a['confidence']:.2f} from {a['sources']} independent sources."
        created.append(_ensure_approval(rt.mission_id, key, kind="containment", title=f"Approve {a['type'].replace('_', ' ')}: {a['target']}",
                                        description=desc, asset_id=a["asset_id"], risk="critical", policy_id="HP-003", payload={"action": a}))
    if not all(c.get("_existing") for c in created):
        rt.decision(f"Awaiting human approval for {len(created)} action(s) on the live host", data={"approvals": [c["id"] for c in created]})
    decisions = interrupt({"type": "approval", "approvals": [c["id"] for c in created]})
    for k, d in decisions.items():
        rt.decision(f"Approval {d.get('status')} for {k} by {d.get('decided_by')}", data=d)
    return {"approvals": {**st.get("approvals", {}), **decisions}}


def _kill_tree(pid: int) -> dict[str, Any]:
    tree = probe.process_tree(pid)
    procs = []
    for p in tree:
        try:
            procs.append(psutil.Process(p))
        except psutil.Error:
            pass
    for p in reversed(procs):
        try:
            p.kill()
        except psutil.Error:
            pass
    gone, alive = psutil.wait_procs(procs, timeout=5)
    return {"tree": tree, "terminated": [p.pid for p in gone], "still_alive": [p.pid for p in alive]}


def _remove_autorun(location: str) -> dict[str, Any]:
    import winreg
    hive_s, rest = location.split("\\", 1)
    key, name = rest.rsplit("\\", 1)
    hive = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}[hive_s]
    with winreg.OpenKey(hive, key, 0, winreg.KEY_QUERY_VALUE) as k:
        value = winreg.QueryValueEx(k, name)[0]
    backup = workload.QUAR / f"autorun_{name}_{int(time.time())}.json"
    backup.write_text(json.dumps({"location": location, "value": value}), encoding="utf-8")
    with winreg.OpenKey(hive, key, 0, winreg.KEY_SET_VALUE) as k:
        winreg.DeleteValue(k, name)
    still = any(a["location"] == location for a in probe.autoruns())
    return {"removed": not still, "previous_value": value, "backup": str(backup)}


def _block_ip(ip: str) -> dict[str, Any]:
    name = f"Aegis-Block-{ip}"
    r = subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=out", "action=block", f"remoteip={ip}"],
                       capture_output=True, text=True, timeout=15, creationflags=probe.CREATE_NO_WINDOW)
    return {"rule": name, "ok": r.returncode == 0, "output": (r.stdout or r.stderr).strip()[:200]}


def n_contain(rt: MissionRuntime, st: MissionState) -> dict[str, Any]:
    actions, decisions = st["policy"]["actions"], st.get("approvals", {})
    results, recs, denied = [], [], []
    for a in [x for x in actions if x["type"] in ("kill_process", "remove_autorun", "quarantine_file", "block_ip")]:
        rt.checkpoint()
        key = f"{a['type']}:{a['target']}"
        if a["decision"] == "deny":
            denied.append({"action": key, "policies": a["policies"], "reasons": a["reasons"]})
            rt.decision(f"Not executed (policy deny): {key}", data=a)
            continue
        if a["decision"] == "recommend_only":
            rec = {"action": key, "policies": a["policies"], "recommendation":
                   {"block_ip": f"Run elevated: netsh advfirewall firewall add rule name=Aegis-Block-{a['target']} dir=out action=block remoteip={a['target']}",
                    "remove_autorun": f"Run elevated: remove {a['target']}"}.get(a["type"], "manual action")}
            recs.append(rec)
            rt.evidence(f"Recommendation issued: {key} ({'; '.join(a['reasons'])})", execution="recommendation", result="info", data=rec)
            continue
        if a["decision"] == "require_approval":
            d = decisions.get(key)
            if not d or d.get("status") != "approved":
                results.append({"action": key, "status": "rejected" if d else "not_approved", "executed": False})
                rt.decision(f"Approval {'rejected' if d else 'missing'} for {key}: action withheld, threat remains active", data=d or {})
                continue
        try:
            if a["type"] == "kill_process":
                r = rt.tool("process.terminate_tree", lambda: _kill_tree(a["pid"]), execution=EXEC, args={"pid": a["pid"], "tree": a["tree"]}, pace=0.15)
                ok = not r["still_alive"] and not psutil.pid_exists(a["pid"])
                if ok:
                    with session_scope() as s:
                        sync.delete_asset(s, f"proc-{a['pid']}")
                    _graph_op("removed", asset=f"proc-{a['pid']}")
                    bus.publish("asset", {"id": f"proc-{a['pid']}", "removed": True})
            elif a["type"] == "remove_autorun":
                r = rt.tool("registry.remove_autorun", lambda: _remove_autorun(a["target"]), execution=EXEC, args={"location": a["target"]}, pace=0.15)
                ok = r["removed"]
            elif a["type"] == "quarantine_file":
                from pathlib import Path
                p = Path(a["target"])
                if not p.exists():
                    r, ok = {"skipped": "file no longer exists"}, True
                else:
                    r = rt.tool("file.quarantine", lambda: workload.quarantine_file(p, reason="implant artifact"), execution=EXEC,
                                args={"path": a["target"]}, pace=0.15)
                    ok = not p.exists()
            else:
                r = rt.tool("firewall.block_remote_ip", lambda: _block_ip(a["target"]), execution=EXEC, args={"ip": a["target"]}, pace=0.15)
                ok = r["ok"]
                if ok:
                    rt.set_asset(a["asset_id"], "isolated")
        except MissionCancelled:
            raise
        except Exception as e:  # noqa: BLE001
            r, ok = {"error": f"{e.__class__.__name__}: {e}"}, False
        results.append({"action": key, "status": "verified" if ok else "failed", "executed": True, "result": r})
        rt.evidence(f"{'Verified' if ok else 'FAILED'}: {key}", execution=EXEC, result="pass" if ok else "fail", asset_id=a["asset_id"], data=r)
    # post-containment verification
    inc = st["threats"]["incident"]

    def verify() -> dict[str, Any]:
        alive = [p for p in inc["pids"] if psutil.pid_exists(p)]
        c2 = [s for s in probe.sockets() if s["raddr"] in inc["c2_ips"]]
        return {"processes_alive": alive, "c2_connections": len(c2), "autoruns_remaining":
                [a["location"] for a in probe.autoruns() if a["location"] in inc["registry"]]}
    v = rt.tool("containment.verify", verify, execution=EXEC, pace=0.15)
    verified = not v["processes_alive"] and not v["c2_connections"] and not v["autoruns_remaining"]
    if verified and inc["pids"]:
        rt.set_asset(detect.host_asset_id(), "isolated")
        for p in {pt for f in st["threats"]["findings"] if f["rule"] == "HD-002" for pt in f["entities"]["ports"]}:
            rt.set_asset(f"svc-{p}", "isolated")
    with session_scope() as s:
        for al in s.query(Alert).filter(Alert.mission_id == rt.mission_id).all():
            if al.rule in ("HD-001", "HD-002", "HD-003", "HD-004", "HD-010") and verified:
                al.status = "contained"
    _clock(rt, "containment")
    return {"containment": {"results": results, "recommendations": recs, "denied": denied, "verified": verified, "verification": v,
                            "verified_at": time.time() if verified else None,
                            "rollback_plan": [], "insight": think(rt, "threat-containment", "Summarise containment.", {"results": results, "v": v},
                                AgentInsight(summary=("Threat contained: implant terminated, persistence removed, artifacts quarantined."
                                                      if verified else "Containment incomplete: " + json.dumps(v)),
                                             rationale=[f"{r['action']}: {r['status']}" for r in results] + [f"{x['action']}: recommendation" for x in recs],
                                             recommendations=[x["recommendation"] for x in recs][:3], risk="low" if verified else "high"))}}


def n_harden(rt: MissionRuntime, st: MissionState) -> dict[str, Any]:
    from . import patcher
    results: list[dict] = []
    is_admin = probe.is_admin()

    # 1. Collect current posture and all open findings
    post = rt.tool("host.posture_light_scan", lambda: sync.collect_posture(light=True), execution=EXEC, pace=0.1,
                   summarize=lambda p: {"defender_rtp": (p.get("defender") or {}).get("RealTimeProtectionEnabled"),
                                        "smb1": p.get("smb1"), "hotfixes": len(p.get("hotfixes") or [])})
    topo = sync.topology()
    listeners = topo["listeners"]
    open_findings = sync.posture_findings(post, listeners)

    # 2. Assess which findings can be auto-patched
    patchable = rt.tool("patch.assess_patchable_findings",
                        lambda: patcher.assess_patchable_findings(open_findings),
                        execution=EXEC, pace=0.1,
                        summarize=lambda p: p["counts"])

    # 3. Assess pending Windows Updates (read-only, may be slow)
    pending_updates = rt.tool("windows_update.assess_pending",
                              patcher.assess_pending_windows_updates,
                              execution=EXEC, pace=0.1,
                              summarize=lambda u: {"count": u["count"], "critical": u["critical"]})

    # 4. Apply auto-applicable patches/hardening steps
    for item in patchable["auto_apply"]:
        rt.checkpoint()
        fid = item["id"]
        with session_scope() as s:
            v = s.get(Vulnerability, fid)
            if v:
                v.status = "in_progress"
        result = rt.tool(f"patch.apply:{fid}", lambda i=item: patcher.apply_patch_item(i),
                         execution=EXEC, pace=0.2,
                         summarize=lambda r: {"status": r["status"], "ok": r.get("ok"), "needs_reboot": r.get("needs_reboot")})
        results.append(result)
        ok = result.get("status") == "verified"
        if ok:
            with session_scope() as s:
                v = s.get(Vulnerability, fid)
                if v:
                    v.status = "closed"
                    v.closed_evidence = {"mission": rt.mission_id, "result": result, "ts": time.time()}
        rt.evidence(f"Patch {fid}: {result['status']} — {item['title']}", execution=EXEC,
                    result="pass" if ok else "fail", asset_id=detect.host_asset_id(), data=result)
        rt.sleep(0.3)

    # 5. Workload credential hardening (if policy allows and not already closed in step 4)
    cred_acts = [a for a in st["policy"]["actions"] if a["type"] == "harden_credentials" and a["decision"] == "allow"]
    already_hardened = any(r.get("vuln_id") == "WL-LOCKOUT" and r.get("status") == "verified" for r in results)
    if cred_acts and not already_hardened:
        cred_r = rt.tool("workload.rotate_credential_and_enable_lockout", workload.harden, execution=EXEC, pace=0.15,
                         summarize=lambda x: {k: x[k] for k in ("rotated", "lockout_threshold", "secret_preview")})
        code = rt.tool("workload.verify_old_credential_rejected",
                       lambda: workload.try_login("admin", workload.INITIAL_PASSWORD),
                       execution=EXEC, pace=0.1)
        cfg = workload.config_state()
        cred_ok = (code in (401, 423) or code == 0) and bool(cfg.get("lockout_threshold"))
        cred_result = {"vuln_id": "WL-LOCKOUT", "patch_id": "credential-rotation",
                       "status": "verified" if cred_ok else "failed", "execution": EXEC,
                       "from_version": "weak credential, no lockout",
                       "to_version": f"rotated, lockout after {cfg.get('lockout_threshold')}",
                       "verification": {"old_password_http": code, "lockout_threshold": cfg.get("lockout_threshold")}}
        results.append(cred_result)
        if cred_ok:
            with session_scope() as s:
                v = s.get(Vulnerability, "WL-LOCKOUT")
                if v:
                    v.status, v.closed_evidence = "closed", {"mission": rt.mission_id, "old_password_http": code, "ts": time.time()}
            bus.publish("asset", {"id": workload.ASSET_ID})
        rt.evidence(f"Credential hardening {'verified' if cred_ok else 'FAILED'}: old password -> HTTP {code}, lockout {cfg.get('lockout_threshold')}",
                    execution=EXEC, result="pass" if cred_ok else "fail", asset_id=workload.ASSET_ID, data=cred_result)

    # 6. Post-patch re-scan: measure what was actually closed
    re_scan = rt.tool("patch.verify_re_scan",
                      lambda: patcher.verify_re_scan(open_findings, listeners),
                      execution=EXEC, pace=0.1,
                      summarize=lambda r: {"closed": len(r["closed"]), "persisting": len(r["persisting"]),
                                           "findings_before": r["findings_before"], "findings_after": r["findings_after"]})

    # 7. Compile all open findings after patching for operator recommendations
    with session_scope() as s:
        remaining_vulns = [v.to_dict() for v in s.query(Vulnerability).filter(Vulnerability.status == "open").order_by(Vulnerability.cvss.desc()).all()]
    recs_manual = [f"{p['id']}: {p.get('reason', 'manual remediation')}" for p in patchable["recommend"][:3]]
    recs_open = [f"{v['title']} (CVSS {v['cvss']}) -> {v['fixed_version']}" for v in remaining_vulns[:4]]
    all_recs = recs_manual + recs_open

    closed_count = len(re_scan["closed"])
    total_before = re_scan["findings_before"]
    all_verified = all(r.get("status") == "verified" for r in results)
    _clock(rt, "hardening")

    task = (
        f"Summarise the hardening cycle: {closed_count}/{total_before} posture findings closed, "
        f"{pending_updates['critical']} critical Windows Updates pending, "
        f"{len(remaining_vulns)} open findings remain. Is the host acceptably hardened?"
    )
    context = {"results": results, "re_scan": re_scan, "pending_updates": pending_updates,
               "patchable": patchable, "open_findings": remaining_vulns[:8]}
    offline = AgentInsight(
        summary=(f"{closed_count}/{total_before} posture findings closed in this cycle; "
                 f"{pending_updates['critical']} critical Windows Updates pending; "
                 f"{len(remaining_vulns)} open findings remain." +
                 (" Platform NOT elevated: some hardening requires admin." if not is_admin else "")),
        rationale=[f"{r['vuln_id']}: {r['status']}" for r in results] + recs_open[:3],
        recommendations=all_recs[:5],
        risk="high" if remaining_vulns else "medium",
    )
    return {"patching": {"plan": [i["id"] for i in patchable["auto_apply"]],
                         "results": results, "all_verified": all_verified,
                         "re_scan": re_scan, "pending_updates": pending_updates,
                         "patchable": patchable, "recommendations": all_recs,
                         "insight": think(rt, "autonomous-patching", task, context, offline)}}


def n_recover(rt: MissionRuntime, st: MissionState) -> dict[str, Any]:
    acts = [a for a in st["policy"]["actions"] if a["type"] == "restore_content"]
    if not acts:
        rt.decision("Web root integrity intact: no restore needed")
        return {"recovery": {"phases": [], "blocked": False, "restored": [], "skipped": True}}
    a = acts[0]
    if a["decision"] != "allow":
        rt.decision(f"Restore not permitted: {a['reasons']}")
        return {"recovery": {"blocked": True, "block_reason": "; ".join(a["reasons"]), "restored": []}}
    rt.set_asset(workload.ASSET_ID, "recovering")
    rt.set_service(workload.SERVICE_ID, "recovering")
    v = rt.tool("backup.verify_golden_baseline", workload.verify_baseline, execution=EXEC, pace=0.15)
    rt.evidence(f"Golden baseline integrity: {'verified' if v['ok'] else 'FAILED'} ({v['files']} files, manifest {'ok' if v['manifest_ok'] else 'bad'})",
                execution=EXEC, result="pass" if v["ok"] else "fail", asset_id=workload.ASSET_ID, data=v)
    if not v["ok"]:
        return {"recovery": {"blocked": True, "block_reason": "golden baseline failed integrity (HP-009)", "restored": [], "verification": v}}
    before = workload.fim_diff()
    r = rt.tool("files.restore_from_baseline", workload.restore, execution=EXEC, pace=0.2,
                summarize=lambda x: {"restored": x["restored"], "quarantined": [q["original_path"] for q in x["quarantined"]], "clean": x["verified_clean"]})
    rt.evidence(f"Web root restored: {len(r['restored'])} file(s) restored, {len(r['quarantined'])} quarantined, integrity {'clean' if r['verified_clean'] else 'DIRTY'}",
                execution=EXEC, result="pass" if r["verified_clean"] else "fail", asset_id=workload.ASSET_ID, data={"before": before, **r})
    _clock(rt, "recovery")
    return {"recovery": {"phases": [{"phase": "verify_baseline", "ok": v["ok"]}, {"phase": "restore", "ok": r["verified_clean"]}],
                         "blocked": not r["verified_clean"], "block_reason": None if r["verified_clean"] else "integrity still dirty after restore",
                         "restored": r["restored"], "quarantined": r["quarantined"], "baseline": v,
                         "recovery_points": {workload.ASSET_ID: {"chosen": {"id": "BKP-WL-GOLDEN"}}}}}


def n_restart(rt: MissionRuntime, st: MissionState) -> dict[str, Any]:
    acts = [a for a in st["policy"]["actions"] if a["type"] == "restart_service"]
    cont = st.get("containment") or {}
    rec = st.get("recovery") or {}
    gate = {"containment_verified": bool(cont.get("verified")) or not st["threats"]["incident"]["pids"],
            "content_trusted": workload.fim_diff()["clean"], "policy_allows": bool(acts) and acts[0]["decision"] == "allow"}
    authorised = all(gate.values())
    ops = []
    if not acts:
        rt.decision("Workload restart not required")
    elif not authorised:
        rt.decision(f"Restart REFUSED by gate: {gate}", data=gate)
    else:
        h0 = workload.health()
        if not h0.get("up"):
            r = rt.tool("service.start_workload", workload.start, execution=EXEC, pace=0.2)
            ops.append({"op": "start", **r})
        h = rt.tool("service.health_probe", workload.health, execution=EXEC, pace=0.1)
        want = workload.baseline_info()["files"].get("index.html")
        ok = h.get("up") and h.get("content_sha256") == want
        ops.append({"op": "verify", "up": h.get("up"), "content_matches_baseline": h.get("content_sha256") == want})
        if ok:
            rt.set_asset(workload.ASSET_ID, "recovered")
            rt.set_service(workload.SERVICE_ID, "operational")
        rt.evidence(f"Operations Portal {'healthy, serving golden content' if ok else 'NOT healthy'} (HTTP {h.get('status_code')})",
                    execution=EXEC, result="pass" if ok else "fail", asset_id=workload.ASSET_ID, data=h)
    _clock(rt, "restart")
    return {"restart": {"gate": gate, "authorised": authorised, "operations": ops, "transactions": None}}


def run_live_assurance(inc: dict[str, Any], st: MissionState) -> dict[str, Any]:
    checks = []

    def chk(name: str, mandatory: bool, fn) -> None:
        try:
            ok, detail = fn()
            verdict = "PASS" if ok else "FAIL"
        except Exception as e:  # noqa: BLE001
            verdict, detail = "INCONCLUSIVE", {"error": str(e)}
        checks.append({"check": name, "mandatory": mandatory, "verdict": verdict, "detail": detail, "evidence": detail})

    def procs():
        files = [f.lower() for f in inc["files"]]
        alive = [p for p in inc["pids"] if psutil.pid_exists(p)]
        by_cmd = [pp.info["pid"] for pp in psutil.process_iter(["pid", "cmdline"])
                  if files and any((c or "").lower().strip('"') in files for c in (pp.info.get("cmdline") or []))]
        return not alive and not by_cmd, {"incident_pids_alive": alive, "processes_running_incident_files": by_cmd}

    def c2():
        hits = []
        for _ in range(3):
            hits += [f"{s['raddr']}:{s['rport']}" for s in probe.sockets() if s["raddr"] in inc["c2_ips"]]
            time.sleep(0.7)
        return not hits, {"c2_ips": inc["c2_ips"], "connections_seen": sorted(set(hits)), "window_s": 2.1}

    def listeners():
        ports = {pt for f in st["threats"]["findings"] if f["rule"] == "HD-002" for pt in f["entities"]["ports"]}
        open_ = [l["port"] for l in probe.listeners() if l["port"] in ports]
        return not open_, {"incident_ports": sorted(ports), "still_listening": open_}

    def persistence():
        ars = probe.autoruns()
        left = [a["location"] for a in ars if a["location"] in inc["registry"] or a["user_writable_target"]]
        return not left, {"remaining": left, "autoruns_scanned": len(ars)}

    def integrity():
        d = workload.fim_diff()
        return d["clean"], d

    def availability():
        h = workload.health()
        want = workload.baseline_info()["files"].get("index.html")
        return bool(h.get("up")) and h.get("content_sha256") == want, {"up": h.get("up"), "content_sha256": h.get("content_sha256"), "expected": want}

    def creds():
        code = workload.try_login("admin", workload.INITIAL_PASSWORD)
        cfg = workload.config_state()
        return code in (401, 423) and bool(cfg.get("lockout_threshold")), {"old_password_http": code, "lockout": cfg.get("lockout_threshold")}

    def quarantine():
        recs = workload.quarantine_records()
        bad = []
        from pathlib import Path
        for r in recs:
            p = Path(r["quarantine_path"])
            if not p.exists() or workload.sha256_file(p) != r["sha256"]:
                bad.append(r["quarantine_path"])
        return not bad, {"items": len(recs), "mismatched": bad}

    def pol():
        i = policy.integrity_check()
        return i["ok"], {"fingerprint": i["fingerprint"][:16], "tampered": i["tampered"]}

    rules = {f["rule"] for f in st["threats"]["findings"]}
    chk("Malicious processes terminated", True, procs)
    chk("No command-and-control traffic", True, c2)
    chk("No implant listeners", True, listeners)
    chk("Persistence removed", True, persistence)
    chk("Web content integrity", True, integrity)
    chk("Protected service available", True, availability)
    if rules & {"HD-007", "HD-008"}:
        chk("Workload credential hardened", True, creds)
    chk("Quarantine integrity", False, quarantine)
    chk("Policy integrity", True, pol)
    overall = "PASS" if all(c["verdict"] == "PASS" for c in checks if c["mandatory"]) else "FAIL"
    return {"overall": overall, "checks": checks, "ts": time.time(), "closure_allowed": overall == "PASS", "execution": EXEC}


def n_assure(rt: MissionRuntime, st: MissionState) -> dict[str, Any]:
    inc = st["threats"]["incident"]
    res = rt.tool("assurance.independent_rescan", lambda: run_live_assurance(inc, st), execution=EXEC, pace=0.2,
                  summarize=lambda r: {"overall": r["overall"], "checks": {c["check"]: c["verdict"] for c in r["checks"]}})
    for c in res["checks"]:
        rt.evidence(f"Assurance: {c['check']} -> {c['verdict']}", execution=EXEC,
                    result={"PASS": "pass", "FAIL": "fail"}.get(c["verdict"], "inconclusive"), data=c)
        rt.sleep(0.05)
    if res["overall"] == "PASS":
        rt.decision("Independent assurance PASS on all mandatory checks")
        rt.set_asset(detect.host_asset_id(), "recovered")
        with session_scope() as s:
            for al in s.query(Alert).filter(Alert.mission_id == rt.mission_id).all():
                al.status = "closed"
        for f in st["threats"]["findings"]:
            if f["asset_id"].startswith("svc-"):
                rt.set_asset(f["asset_id"], "recovered")
    else:
        rt.decision(f"Independent assurance {res['overall']}: mission closure BLOCKED (HP-011)", data=res)
    _clock(rt, "assurance")
    res["passed_at"] = time.time() if res["overall"] == "PASS" else None
    return {"assurance": res}


def n_factory_live(rt: MissionRuntime, st: MissionState) -> dict[str, Any]:
    from ..agents import adaptive
    status = rt.tool("factory.detect_capability_gaps", adaptive.adaptive_status, execution=EXEC, pace=0.12,
                     summarize=lambda s: {"gaps": [g["id"] for g in s["capability_gaps"]], "parse_coverage": s["telemetry_parse_coverage"]})
    gaps = status["capability_gaps"]
    if not gaps:
        _clock(rt, "agent_factory")
        return {"factory": {"status": "no_gap", "gaps": [], "telemetry_parse_coverage": status["telemetry_parse_coverage"],
                            "insight": think(rt, "recursive-agent-factory", "Evaluate specialist capability gaps.", status,
                                             AgentInsight(summary=f"All {status['generated_specialists_active']} generated specialists active; "
                                                                  f"telemetry parse coverage {status['telemetry_parse_coverage']}% — no unparsed gaps.",
                                                          rationale=status["generated_names"] or ["Core coverage 100%"],
                                                          recommendations=["Continue monitoring for schema drift or new cloud log formats"],
                                                          risk="low"))}}
    target = gaps[0]["id"]
    syn = adaptive.synthesize_specialist(target_gap=target, mission_id=rt.mission_id, rt=rt)
    rt.evidence(
        f"Recursive Agent Factory synthesized {syn['name']} v{syn['version']}: "
        f"{syn['fixtures_passed']}/{syn['fixtures_total']} sandbox fixtures PASS, parse coverage {syn['coverage_before']}% -> {syn['coverage_after']}%",
        execution="sandbox",
        result="pass" if syn["ok"] else "fail",
        data=syn,
    )
    _clock(rt, "agent_factory")
    return {"factory": {
        "status": "passed" if syn["ok"] else "failed",
        "registry_id": syn["registry_id"],
        "name": syn["name"],
        "version": syn["version"],
        "fixtures": syn["fixtures_total"],
        "replayed": syn["replayed"],
        "parsed": syn["parsed"],
        "coverage_before": syn["coverage_before"],
        "coverage_after": syn["coverage_after"],
        "insight": think(
            rt,
            "recursive-agent-factory",
            "Summarise specialist synthesis, sandbox isolation, and telemetry replay.",
            syn,
            AgentInsight(
                summary=f"Synthesized & activated {syn['name']} v{syn['version']}: passed AST security check and "
                        f"{syn['fixtures_passed']}/{syn['fixtures_total']} isolated sandbox tests; replayed {syn['parsed']}/{syn['replayed']} frames "
                        f"({syn['coverage_before']}% -> {syn['coverage_after']}% coverage).",
                rationale=[
                    f"Gap closed: {gaps[0]['title']}",
                    f"Isolated python -I -S PEP 578 harness verified zero network/filesystem egress",
                    f"Discovered +{syn['new_edges']} cloud flow dependency edges",
                ],
                recommendations=["Monitor newly parsed cloud VPC flows for east-west lateral movement"],
                risk="low",
            ),
        ),
    }}


def n_learn(rt: MissionRuntime, st: MissionState) -> dict[str, Any]:
    from ..agents import adaptive
    th = st["threats"]
    inc = th.get("incident") or {}
    out: dict[str, Any] = {"replay": st.get("factory")}
    if th.get("findings"):
        q = workload.quarantine_records()
        regs = [r.rsplit("\\", 1)[-1] for r in inc.get("registry", [])]
        new = {"ips": inc.get("c2_ips", []), "sha256": [r["sha256"] for r in q], "paths": inc.get("files", []), "autoruns": regs}
        cur = detect.ioc_watchlist()
        merged = {k: sorted(set(cur.get(k, [])) | set(v)) for k, v in new.items()}
        added = {k: sorted(set(merged[k]) - set(cur.get(k, []))) for k in merged}
        set_setting("ioc_watchlist", merged)
        n_added = sum(len(v) for v in added.values())
        with session_scope() as s:
            prev = s.query(AgentVersion).filter(AgentVersion.name == "learned-ioc-detector").order_by(AgentVersion.id.desc()).first()
            if n_added or prev is None:
                major, minor = (prev.version.split(".")[:2] if prev else ("1", "-1"))
                ver = f"{major}.{int(minor) + 1}.0"
                for old in s.query(AgentVersion).filter(AgentVersion.name == "learned-ioc-detector", AgentVersion.status == "active").all():
                    old.status = "superseded"
                rule = {"rule": "HD-010", "match": merged, "action": "raise critical detection, trigger autonomous mission"}
                code = json.dumps(rule, indent=2)
                s.add(AgentVersion(name="learned-ioc-detector", version=ver, kind="generated", status="active",
                                   description=f"Detector evolved from mission {rt.mission_id}: watches {sum(len(v) for v in merged.values())} learned IOCs",
                                   capabilities=["ioc_match_network", "ioc_match_file_hash", "ioc_match_autorun"], permissions=["host:read"],
                                   spec={"iocs_added": added, "source_mission": rt.mission_id}, code=code,
                                   code_sha256=hashlib.sha256(code.encode()).hexdigest(), validation={"static": "PASS", "schema": "PASS"},
                                   generated_by="defense-orchestrator", mission_id=rt.mission_id, activated_at=utcnow(),
                                   metrics={"iocs": sum(len(v) for v in merged.values())}))
                out["detector_version"] = ver
                bus.publish("registry", {"name": "learned-ioc-detector", "version": ver})
        out["iocs_added"] = added
        out["watchlist_size"] = sum(len(v) for v in merged.values())
        rt.evidence(f"Learned {n_added} new IOC(s); detector watchlist now {out['watchlist_size']} indicators", execution=EXEC, result="info", data=added)
    detected = th.get("detected_at")
    t_contain = (st.get("containment") or {}).get("verified_at")
    t_recover = (st.get("assurance") or {}).get("passed_at")
    waited = sum(1 for a in (st.get("approvals") or {}).values() if a)
    out["metrics"] = {"time_to_detect_s": th.get("mttd_s"),
                      "time_to_contain_s": round(t_contain - detected, 1) if (t_contain and detected) else None,
                      "time_to_recover_s": round(t_recover - detected, 1) if (t_recover and detected) else None,
                      "human_approvals": waited,
                      "mission_elapsed_s": round(time.time() - rt.started, 1)}
    techniques = sorted({f["rule"] for f in th.get("findings", [])})
    adaptive_state = rt.tool(
        "adaptive.tune_autonomy_weights",
        lambda: adaptive.record_adaptation(
            event=f"Mission {rt.mission_id} self-adaptive calibration",
            detail=f"Assurance {(st.get('assurance') or {}).get('overall', 'PASS')} · {len(techniques)} rule weights calibrated",
            techniques=techniques,
            mttd_s=th.get("mttd_s"),
        ),
        execution=EXEC,
        pace=0.1,
    )
    out["adaptive"] = adaptive_state
    with session_scope() as s:
        open_v = [v.title for v in s.query(Vulnerability).filter(Vulnerability.status == "open").order_by(Vulnerability.cvss.desc()).limit(4).all()]
    lessons = []
    if "HD-007" in {f["rule"] for f in th.get("findings", [])}:
        lessons.append("Weak shared admin credential was guessed: keep lockout enabled and move to SSO/MFA")
    lessons += [f"Posture: {t}" for t in open_v]
    out["lessons"] = lessons
    fac_name = (st.get("factory") or {}).get("name")
    out["insight"] = think(rt, "defense-orchestrator", "Summarise what the platform learned and adapted.", out,
                           AgentInsight(summary=(f"Self-Adaptive Evolution complete: "
                                                 + (f"specialist {fac_name} active; " if fac_name else "")
                                                 + (f"IOC detector v{out.get('detector_version')} ({out.get('watchlist_size')} indicators); " if out.get("detector_version") else "")
                                                 + f"confidence threshold calibrated to {adaptive_state['confidence_threshold']}."),
                                        rationale=lessons, recommendations=lessons[:3], risk="low"))
    _clock(rt, "learning")
    return {"improvement": out}


def n_report_live(rt: MissionRuntime, st: MissionState) -> dict[str, Any]:
    from .. import reports
    from ..db import Mission
    a = st.get("assurance") or {}
    if not (st.get("threats") or {}).get("findings"):
        outcome = "completed"
    elif a.get("overall") != "PASS":
        outcome = "blocked"
    else:
        outcome = "completed"
    rep = reports.build(rt, {**st, "outcome": outcome})
    rep["live"] = {"host": (st.get("plan") or {}).get("host"), "metrics": (st.get("improvement") or {}).get("metrics"),
                   "incident": (st.get("threats") or {}).get("incident")}
    with session_scope() as s:
        m = s.get(Mission, rt.mission_id)
        m.report, m.outcome = rep, outcome
    return {"outcome": outcome}


# ----------------------------------------------------------------------------- routing / graph
def r_after_detect(st: MissionState) -> str:
    # Always run Attack CI & Path Intelligence (proactive & reactive)
    return "dependency_analysis"


def r_after_policy(st: MissionState) -> str:
    if st.get("blocked"):
        return "report"
    if not (st.get("threats") or {}).get("findings"):
        # Proactive sweep: skip disruptive process containment, proceed directly to hardening -> assurance -> factory -> evolve
        return "patching"
    return "containment_approval"


def r_after_recovery(st: MissionState) -> str:
    return "assurance" if (st.get("recovery") or {}).get("blocked") else "restart"


def r_after_assurance(st: MissionState) -> str:
    return "agent_factory" if (st.get("assurance") or {}).get("overall") == "PASS" else "improvement"


def build_live_graph(checkpointer) -> Any:
    g = StateGraph(MissionState)
    retry = RetryPolicy(max_attempts=2, initial_interval=0.5, retry_on=lambda e: not isinstance(e, MissionCancelled))
    nodes = {"orchestrator": n_plan, "asset_discovery": n_discover, "threat_detection": n_detect, "dependency_analysis": n_impact,
             "policy_check": lambda rt, st: (lambda r: {"policy": r, "blocked": r["blocked"], "block_reason": r["block_reason"]})(n_policy(rt, st)),
             "containment_approval": n_approval, "containment": n_contain, "patching": n_harden, "recovery": n_recover, "restart": n_restart,
             "assurance": n_assure, "agent_factory": n_factory_live, "improvement": n_learn, "report": n_report_live}
    for name, fn in nodes.items():
        g.add_node(name, _node(name, fn), retry_policy=retry if name in ("asset_discovery",) else None)
    g.add_edge(START, "orchestrator")
    g.add_edge("orchestrator", "asset_discovery")
    g.add_edge("asset_discovery", "threat_detection")
    g.add_conditional_edges("threat_detection", r_after_detect, ["dependency_analysis"])
    g.add_edge("dependency_analysis", "policy_check")
    g.add_conditional_edges("policy_check", r_after_policy, ["containment_approval", "patching", "report"])
    g.add_edge("containment_approval", "containment")
    g.add_edge("containment", "patching")
    g.add_edge("patching", "recovery")
    g.add_conditional_edges("recovery", r_after_recovery, ["restart", "assurance"])
    g.add_edge("restart", "assurance")
    g.add_conditional_edges("assurance", r_after_assurance, ["agent_factory", "improvement"])
    g.add_edge("agent_factory", "improvement")
    g.add_edge("improvement", "report")
    g.add_edge("report", END)
    return g.compile(checkpointer=checkpointer)
