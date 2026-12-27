"""Behavioural detection rules over live host telemetry.

Rules look at *behaviour* (where a process runs from, what it listens on, where it connects, what
persists, what changed on disk, what the auth log shows). Nothing here keys on emulation internals.
"""
from __future__ import annotations

import collections
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any

import psutil

from ..config import settings
from ..db import get_setting
from . import probe, workload

RULES = {
    "HD-001": ("Process running from a user-writable location", "Execution", "T1204.002"),
    "HD-002": ("Listener on a C2-typical port / opened by an untrusted process", "Command and Control", "T1571"),
    "HD-003": ("Beaconing: repeated outbound attempts to a single external address", "Command and Control", "T1071.001"),
    "HD-004": ("Autorun persistence pointing to a user-writable location", "Persistence", "T1547.001"),
    "HD-005": ("Web content integrity violation (defacement)", "Impact", "T1491.001"),
    "HD-006": ("Server-side script added to the web root (possible web shell)", "Persistence", "T1505.003"),
    "HD-007": ("Password spraying / brute force against protected workload", "Credential Access", "T1110.003"),
    "HD-008": ("Successful login following brute force (valid account compromise)", "Initial Access", "T1078"),
    "HD-009": ("Protected service unavailable", "Impact", "T1489"),
    "HD-010": ("Known IOC observed (learned from a previous mission)", "Command and Control", "T1071"),
}
SCRIPT_EXT = (".aspx", ".asp", ".php", ".jsp", ".ps1", ".py", ".exe", ".dll", ".bat", ".cmd", ".js")

_beacons: dict[tuple, collections.deque] = collections.defaultdict(lambda: collections.deque(maxlen=50))
_block = threading.Lock()


def host_asset_id() -> str:
    return "host-" + probe.host_identity()["hostname"].lower()


def ioc_watchlist() -> dict[str, list[str]]:
    w = get_setting("ioc_watchlist") or {}
    return {"ips": w.get("ips", []), "sha256": w.get("sha256", []), "paths": w.get("paths", []), "autoruns": w.get("autoruns", [])}


# ----------------------------------------------------------------------------- collection
def parse_access_log(window_s: int = 900, max_lines: int = 3000) -> list[dict[str, Any]]:
    p = workload.WL / "access.log"
    if not p.exists():
        return []
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()[-max_lines:]
    cutoff = time.time() - window_s
    out = []
    for ln in lines:
        m = re.match(r"(\S+) (\S+) (\S+) (\S+) (\d{3})(.*)", ln)
        if not m:
            continue
        ts_s, ip, method, path, code, rest = m.groups()
        try:
            ts = datetime.strptime(ts_s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
        if ts < cutoff:
            continue
        kv = dict(re.findall(r"(\w+)=(\S+)", rest))
        out.append({"ts": ts, "ip": ip, "method": method, "path": path, "code": int(code), "user": kv.get("user"),
                    "result": kv.get("result"), "raw": ln})
    return out


def observe_network(socks: list[dict[str, Any]]) -> None:
    now = time.time()
    with _block:
        for s in socks:
            if s["type"] == "tcp" and s["raddr"] and s["status"] in (psutil.CONN_SYN_SENT, psutil.CONN_ESTABLISHED):
                if probe.classify_ip(s["raddr"]) in ("internet", "documentation"):
                    _beacons[(s["pid"], s["raddr"], s["rport"], s["status"])].append(now)


def collect() -> dict[str, Any]:
    procs = probe.process_table()
    socks = probe.sockets(strict=True)
    observe_network(socks)
    snapshot = {"ts": time.time(), "procs": procs, "socks": socks, "listeners": probe.listeners(socks, procs),
                "autoruns": probe.autoruns()}
    if settings.legacy_host_writes:
        snapshot.update(fim=workload.fim_diff(), auth=parse_access_log(), health=workload.health())
    return snapshot


# ----------------------------------------------------------------------------- rules
def _f(rule: str, key: str, severity: str, confidence: float, asset_id: str, entities: dict[str, list], evidence: dict[str, Any],
       source: str, title: str | None = None) -> dict[str, Any]:
    name, tactic, technique = RULES[rule]
    ents = {"pids": [], "files": [], "registry": [], "ips": [], "ports": []}
    ents.update(entities)
    return {"key": f"{rule}:{key}", "rule": rule, "title": title or name, "severity": severity, "confidence": round(confidence, 2),
            "tactic": tactic, "technique": technique, "asset_id": asset_id, "entities": ents, "evidence": evidence, "source": source}


def evaluate(snap: dict[str, Any]) -> list[dict[str, Any]]:
    host = host_asset_id()
    procs, socks = snap["procs"], snap["socks"]
    findings: list[dict[str, Any]] = []
    platform = probe.platform_pids()
    iocs = ioc_watchlist()
    net_by_pid: dict[int, list[dict]] = collections.defaultdict(list)
    for s in socks:
        if s["pid"]:
            net_by_pid[s["pid"]].append(s)

    # HD-001: processes executing from user-writable locations (image or script argument)
    suspicious_pids: set[int] = set()
    for pid, p in procs.items():
        if pid in platform or not p.get("cmdline"):
            continue
        paths = [x for x in [p.get("exe")] + probe.cmdline_paths(p["cmdline"]) if x]
        hits = [x for x in paths if probe.in_user_writable(x)]
        if not hits:
            continue
        net = net_by_pid.get(pid, [])
        has_net = any(n["status"] in (psutil.CONN_LISTEN, psutil.CONN_SYN_SENT, psutil.CONN_ESTABLISHED) for n in net)
        if not has_net and not any(h.lower() in [x.lower() for x in iocs["paths"]] for h in hits):
            continue  # installers/updaters in %TEMP% without network activity are noise
        suspicious_pids.add(pid)
        findings.append(_f("HD-001", str(pid), "high", 0.75, host, {"pids": [pid], "files": hits},
                           {"process": p["name"], "pid": pid, "ppid": p.get("ppid"), "cmdline": " ".join(p["cmdline"])[:400],
                            "user": p.get("user"), "network_sockets": len(net)}, "process"))

    # HD-002: listeners on implant-typical ports or opened by suspicious processes
    for lst in snap["listeners"]:
        if lst["pid"] in platform:
            continue
        if lst["port"] in probe.SUSPICIOUS_PORTS or lst["pid"] in suspicious_pids:
            findings.append(_f("HD-002", f"{lst['port']}:{lst['pid']}", "high", 0.8, host, {"pids": [lst["pid"]], "ports": [lst["port"]]},
                               {"port": lst["port"], "binds": lst["binds"], "process": lst["process"], "pid": lst["pid"]}, "network"))

    # HD-003 / HD-010: beaconing & IOC hits
    now = time.time()
    per_target: dict[tuple, list[float]] = collections.defaultdict(list)
    with _block:
        for (pid, rip, rport, status), dq in _beacons.items():
            per_target[(pid, rip, rport)] += [t for t in dq if t > now - 90]
    current = {(s["pid"], s["raddr"], s["rport"]) for s in socks if s["raddr"]}
    for (pid, rip, rport), ts in per_target.items():
        if pid in platform:
            continue
        cls = probe.classify_ip(rip)
        alive = (pid, rip, rport) in current
        if rip in iocs["ips"] and alive:
            findings.append(_f("HD-010", f"{rip}:{pid}", "critical", 0.97, f"ip-{rip}", {"pids": [pid], "ips": [rip]},
                               {"remote": f"{rip}:{rport}", "pid": pid, "process": procs.get(pid, {}).get("name")}, "network"))
        observations = len(ts)
        if (cls == "documentation" and alive) or (observations >= 3 and pid in suspicious_pids):
            findings.append(_f("HD-003", f"{rip}:{rport}:{pid}", "critical" if cls == "documentation" else "high",
                               0.9 if cls == "documentation" else 0.8, f"ip-{rip}", {"pids": [pid], "ips": [rip], "ports": [rport]},
                               {"remote": f"{rip}:{rport}", "address_class": cls, "observations_90s": observations, "pid": pid,
                                "process": procs.get(pid, {}).get("name"),
                                "note": "TEST-NET addresses are never legitimately routed" if cls == "documentation" else None}, "network"))

    # HD-004: autorun persistence to user-writable targets (or learned IOC autorun names)
    for ar in snap["autoruns"]:
        if ar["user_writable_target"] or ar["name"] in iocs["autoruns"]:
            targets = [a or b for a, b in re.findall(r'"([^"]+)"|(\S+)', ar["command"])]
            findings.append(_f("HD-004", ar["location"], "high", 0.85, host, {"registry": [ar["location"]],
                               "files": [x for x in probe.cmdline_paths(targets) if probe.in_user_writable(x)]},
                               {"location": ar["location"], "command": ar["command"][:400], "hive": ar["hive"]}, "registry"))

    if "fim" not in snap:
        return findings
    # HD-005 / HD-006: file integrity of the protected web root
    fim = snap["fim"]
    if fim["modified"] or fim["deleted"]:
        findings.append(_f("HD-005", "www", "critical", 0.95, workload.ASSET_ID, {"files": fim["modified"] + fim["deleted"]},
                           {"modified": fim["modified"], "deleted": fim["deleted"], "hashes": fim["hashes"]}, "fim"))
    shells = [f for f in fim["added"] if f.lower().endswith(SCRIPT_EXT)]
    if shells:
        findings.append(_f("HD-006", "www-added", "critical", 0.9, workload.ASSET_ID, {"files": shells},
                           {"added": shells, "hashes": {f: fim["hashes"].get(f) for f in shells}}, "fim"))

    # HD-007 / HD-008: auth abuse on the protected workload
    by_ip: dict[str, list[dict]] = collections.defaultdict(list)
    since = workload.config_state().get("updated") or 0  # credential rotation resets the auth evidence window
    for e in snap["auth"]:
        if e["path"] == "/login" and e["ts"] >= since - 1:
            by_ip[e["ip"]].append(e)
    for ip, evs in by_ip.items():
        fails = [e for e in evs if e["code"] == 401]
        if len(fails) >= 10:
            users = sorted({e["user"] for e in fails if e["user"]})
            findings.append(_f("HD-007", ip, "high", 0.85, workload.ASSET_ID, {"ips": [ip]},
                               {"source_ip": ip, "failures": len(fails), "users": users, "window_s": 900,
                                "first": fails[0]["ts"], "last": fails[-1]["ts"]}, "auth"))
            succ = [e for e in evs if e["code"] == 200 and e["ts"] >= fails[0]["ts"]]
            if succ:
                findings.append(_f("HD-008", ip, "critical", 0.9, workload.ASSET_ID, {"ips": [ip]},
                                   {"source_ip": ip, "user": succ[-1]["user"], "after_failures": len(fails), "ts": succ[-1]["ts"],
                                    "log_line": succ[-1]["raw"]}, "auth"))

    # HD-009: protected service down
    if not snap["health"].get("up"):
        findings.append(_f("HD-009", "portal", "high", 0.95, workload.ASSET_ID, {"ports": [workload.PORT]},
                           {"url": workload.url("/health"), "error": snap["health"].get("error") or snap["health"].get("status_code")},
                           "availability"))
    return findings


def correlate(findings: list[dict[str, Any]], procs: dict[int, dict] | None = None) -> dict[str, Any]:
    """Group findings into one incident: root processes, files, autoruns, IPs, affected assets, confidence."""
    procs = procs or probe.process_table()
    pids = {p for f in findings for p in f["entities"]["pids"] if p}
    # root of each suspicious process tree (walk up while the parent is also suspicious or shares the same image path)
    roots = set()
    for pid in pids:
        cur = pid
        while True:
            pp = procs.get(cur, {}).get("ppid")
            if pp and pp in pids:
                cur = pp
                continue
            break
        roots.add(cur)
    files = sorted({x for f in findings for x in f["entities"]["files"]})
    registry = sorted({x for f in findings for x in f["entities"]["registry"]})
    ips = sorted({x for f in findings for x in f["entities"]["ips"] if probe.classify_ip(x) in ("internet", "documentation")})
    auth_ips = sorted({x for f in findings if f["source"] == "auth" for x in f["entities"]["ips"]})
    sources = sorted({f["source"] for f in findings})
    sev_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    top = max((sev_rank[f["severity"]] for f in findings), default=0)
    conf = 0.0
    if findings:
        miss = 1.0
        for f in findings:
            miss *= (1 - f["confidence"] * 0.6)
        conf = round(min(0.99, 1 - miss), 2)
    return {"findings": len(findings), "root_pids": sorted(roots), "pids": sorted(pids),
            "processes": [{"pid": p, "name": procs.get(p, {}).get("name"), "exe": procs.get(p, {}).get("exe"),
                           "cmdline": " ".join(procs.get(p, {}).get("cmdline") or [])[:300]} for p in sorted(pids)],
            "files": files, "registry": registry, "c2_ips": ips, "auth_source_ips": auth_ips, "sources": sources,
            "independent_sources": len(sources), "confidence": conf,
            "severity": {v: k for k, v in sev_rank.items()}.get(top, "none"),
            "assets": sorted({f["asset_id"] for f in findings}),
            "techniques": sorted({f["technique"] for f in findings})}
