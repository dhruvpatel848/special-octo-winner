"""Continuous host monitor: every few seconds collect telemetry, run detections, record changes,
and - when autonomous response is on - launch a defense mission by itself.
"""
from __future__ import annotations

import threading
import time
from typing import Any

from ..config import settings
from ..db import Alert, get_setting, session_scope, utcnow
from ..events import bus
from . import detect, probe, sync, workload

TICK_S = 3.0
TOPOLOGY_EVERY_S = 9.0
QUIET_WINDOW_S = 7.0   # correlation window: wait until no new detections for this long before acting
MAX_WAIT_S = 30.0

_state: dict[str, Any] = {"findings": [], "first_seen": {}, "handled": set(), "pending_since": None, "last_new": None,
                          "last_tick": None, "ticks": 0, "triggered": [], "running": False}
_prev: dict[str, Any] = {"pids": None, "listen": None, "autoruns": None, "fim": None, "auth_lines": 0, "health": None}
_lock = threading.Lock()


def status() -> dict[str, Any]:
    with _lock:
        return {"collection_failed": _state.get("collection_failed", False), "running": _state["running"], "last_tick": _state["last_tick"], "ticks": _state["ticks"],
                "findings": _state["findings"], "first_seen": _state["first_seen"],
                "auto_response": settings.legacy_host_writes and bool(get_setting("auto_response")),
                "legacy_host_writes": settings.legacy_host_writes,
                "triggered": _state["triggered"][-10:], "pending_since": _state["pending_since"]}


def _record_changes(snap: dict[str, Any]) -> None:
    host = detect.host_asset_id()
    procs = snap["procs"]
    pids = set(procs)
    if _prev["pids"] is not None:
        for pid in sorted(pids - _prev["pids"])[:40]:
            p = procs[pid]
            untrusted = probe.in_user_writable(p.get("exe")) or any(probe.in_user_writable(x) for x in probe.cmdline_paths(p["cmdline"]))
            sync.telemetry("process", "process_start", {"pid": pid, "ppid": p.get("ppid"), "name": p["name"], "exe": p.get("exe"),
                                                         "cmdline": " ".join(p["cmdline"])[:300], "user": p.get("user")},
                           asset_id=host, severity="medium" if untrusted else "info", ts=p.get("created"))
    _prev["pids"] = pids
    listen = {(l["port"], l["process"]) for l in snap["listeners"]}
    if _prev["listen"] is not None:
        for port, proc in listen - _prev["listen"]:
            sync.telemetry("socket_inventory", "listener_opened", {"port": port, "process": proc}, asset_id=host,
                           severity="high" if port in probe.SUSPICIOUS_PORTS else "info")
        for port, proc in _prev["listen"] - listen:
            sync.telemetry("socket_inventory", "listener_closed", {"port": port, "process": proc}, asset_id=host)
    _prev["listen"] = listen
    ars = {a["location"]: a for a in snap["autoruns"]}
    if _prev["autoruns"] is not None:
        for loc in set(ars) - _prev["autoruns"]:
            sync.telemetry("autoruns", "autorun_added", ars[loc], asset_id=host, severity="high" if ars[loc]["user_writable_target"] else "medium")
        for loc in _prev["autoruns"] - set(ars):
            sync.telemetry("autoruns", "autorun_removed", {"location": loc}, asset_id=host)
    _prev["autoruns"] = set(ars)
    if "fim" not in snap:
        return
    fim_sig = (tuple(snap["fim"]["modified"]), tuple(snap["fim"]["added"]), tuple(snap["fim"]["deleted"]))
    if _prev["fim"] is not None and fim_sig != _prev["fim"]:
        sync.telemetry("fim", "web_root_changed", snap["fim"], asset_id=workload.ASSET_ID, severity="critical" if not snap["fim"]["clean"] else "info")
    _prev["fim"] = fim_sig
    log = workload.WL / "access.log"
    try:
        lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    if len(lines) < _prev["auth_lines"]:
        _prev["auth_lines"] = 0
    for ln in lines[_prev["auth_lines"]:][-200:]:
        parts = ln.split()
        code = int(parts[4]) if len(parts) > 4 and parts[4].isdigit() else 0
        sync.telemetry("web_access", "http_request", {"src": parts[1] if len(parts) > 1 else None, "method": parts[2] if len(parts) > 2 else None,
                                                      "path": parts[3] if len(parts) > 3 else None, "status": code},
                       asset_id=workload.ASSET_ID, severity="medium" if code in (401, 423) else "info", raw=ln)
    _prev["auth_lines"] = len(lines)
    up = bool(snap["health"].get("up"))
    if _prev["health"] is not None and up != _prev["health"]:
        sync.telemetry("availability", "service_up" if up else "service_down", {"url": workload.url("/health")}, asset_id=workload.ASSET_ID,
                       severity="info" if up else "high")
        bus.publish("service", {"id": workload.SERVICE_ID, "up": up})
    _prev["health"] = up


def _sync_alerts(findings: list[dict[str, Any]], active_mission: bool) -> None:
    import hashlib
    active_ids = {"ALR-" + hashlib.sha1(f["key"].encode()).hexdigest()[:8].upper() for f in findings}
    with session_scope() as s:
        for f in findings:
            aid = "ALR-" + hashlib.sha1(f["key"].encode()).hexdigest()[:8].upper()
            a = s.get(Alert, aid)
            if a is None:
                s.add(Alert(id=aid, ts=utcnow(), rule=f["rule"], title=f["title"], asset_id=f["asset_id"], severity=f["severity"],
                            confidence=f["confidence"], tactic=f["tactic"], technique=f["technique"], status="new", evidence=f["evidence"],
                            source="detection_engine"))
            elif a.status == "closed" and a.mission_id is None:
                a.status, a.evidence, a.ts = "new", f["evidence"], utcnow()
            elif (a.evidence or {}).get("unconfirmed_since"):
                a.evidence = {k:v for k,v in a.evidence.items() if k != "unconfirmed_since"}
        if not active_mission:
            for a in s.query(Alert).filter(Alert.source == "detection_engine", Alert.id.like("ALR-%"), Alert.status.in_(["new", "triaged"])).all():
                if a.id not in active_ids:
                    if not (a.evidence or {}).get("unconfirmed_since"):
                        a.evidence = {**(a.evidence or {}), "unconfirmed_since": utcnow().isoformat()+"Z"}
            # Absence alone is never proof of remediation.


def _maybe_trigger(findings: list[dict[str, Any]]) -> None:
    from ..workflow import get_manager
    if not settings.legacy_host_writes or not get_setting("auto_response"):
        return
    actionable = [f for f in findings if f["severity"] in ("high", "critical") and f["confidence"] >= 0.75 and f["key"] not in _state["handled"]]
    now = time.time()
    if not actionable:
        _state["pending_since"] = None
        return
    if _state["pending_since"] is None:
        _state["pending_since"] = now
        bus.publish("detection", {"state": "correlating", "findings": len(actionable), "window_s": QUIET_WINDOW_S})
    quiet = _state["last_new"] is None or now - _state["last_new"] >= QUIET_WINDOW_S
    if not (quiet or now - _state["pending_since"] >= MAX_WAIT_S):
        return
    mgr = get_manager()
    if mgr.active():
        return
    keys = [f["key"] for f in actionable]
    first = min(_state["first_seen"].get(k, now) for k in keys)
    trigger = {"source": "monitor", "findings": [{k: f[k] for k in ("key", "rule", "title", "severity", "technique")} for f in actionable],
               "detected_at": first, "triggered_at": now}
    try:
        res = mgr.start("live_response", None, trigger=trigger)
        _state["handled"].update(keys)
        _state["pending_since"] = None
        _state["triggered"].append({"mission_id": res["mission_id"], "ts": now, "findings": len(actionable)})
        bus.audit(f"Autonomous response: mission {res['mission_id']} launched for {len(actionable)} correlated detection(s)",
                  kind="decision", mission_id=res["mission_id"], agent="host-monitor", data=trigger)
    except Exception as e:  # noqa: BLE001
        bus.audit(f"Autonomous response failed to launch: {e}", kind="error", agent="host-monitor")


def _tick(last_topo: list[float]) -> None:
    from ..workflow import get_manager
    snap = detect.collect()
    findings = detect.evaluate(snap)
    now = time.time()
    with _lock:
        new = [f for f in findings if f["key"] not in _state["first_seen"]]
        for f in new:
            _state["first_seen"][f["key"]] = now
        if new:
            _state["last_new"] = now
        gone = set(_state["first_seen"]) - {f["key"] for f in findings}
        for k in gone:
            _state["first_seen"].pop(k, None)
            _state["handled"].discard(k)
        changed = new or gone
        _state["findings"] = findings
        _state["ticks"] += 1
    _record_changes(snap)
    active = get_manager().active() is not None
    _sync_alerts(findings, active)
    with _lock:
        changed = changed or _state.get("collection_failed", False)
        _state.update(last_tick=now, collection_failed=False)
    if changed:
        bus.publish("detection", {"state": "update", "findings": [{k: f[k] for k in ("key", "rule", "title", "severity", "technique", "asset_id")}
                                                                  for f in findings]})
        bus.publish("alert", {"count": len(findings)})
    if now - last_topo[0] >= TOPOLOGY_EVERY_S or new:
        last_topo[0] = now
        if not active:
            sync.refresh_topology()
            sync.trim_telemetry()
    _maybe_trigger(findings)


def _loop() -> None:
    last_topo = [0.0]
    while True:
        try:
            _tick(last_topo)
        except Exception:
            with _lock:
                first_failure = not _state.get("collection_failed")
                _state["collection_failed"] = True
            if first_failure:
                bus.publish("detection", {"state": "error", "error": "Host collection incomplete"})
        time.sleep(TICK_S)


def start() -> None:
    with _lock:
        if _state["running"]:
            return
        _state["running"] = True
    threading.Thread(target=_loop, name="host-monitor", daemon=True).start()
