"""Unified agentic workflow (LangGraph) driven by the Self-Evolving Defense Orchestrator.

One StateGraph, shared state, SQLite checkpoints, conditional routing, human-in-the-loop interrupts,
pause / resume / cancel, retries and rollback (inside the patching capability).
"""
from __future__ import annotations

import operator
import sqlite3
import threading
import time
import traceback
import uuid
from typing import Annotated, Any, Callable, TypedDict

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, RetryPolicy, interrupt

from . import llm, policy, reports
from .agents import analysis, containment, factory, inventory, patching, recovery, restart
from .agents.common import AgentInsight, think
from .assurance import run_assurance
from .config import settings
from .db import AgentVersion, Approval, Mission, get_setting, session_scope, utcnow
from .events import bus
from .runtime import RUNTIMES, MissionCancelled, MissionRuntime
from .sandbox import sandbox


def _require_live_writes(scenario: str) -> None:
    if scenario.startswith("live") and (settings.data_source != "live" or not settings.legacy_host_writes):
        raise ValueError("Legacy host writes are disabled")


class MissionState(TypedDict, total=False):
    mission_id: str
    scenario: str
    plan: dict[str, Any]
    discovery: dict[str, Any]
    threats: dict[str, Any]
    impact: dict[str, Any]
    policy: dict[str, Any]
    approvals: dict[str, Any]
    containment: dict[str, Any]
    patching: dict[str, Any]
    recovery: dict[str, Any]
    restart: dict[str, Any]
    assurance: dict[str, Any]
    factory: dict[str, Any]
    activation: dict[str, Any]
    improvement: dict[str, Any]
    blocked: bool
    block_reason: str | None
    outcome: str
    timeline: Annotated[list[dict[str, Any]], operator.add]


STAGES = ["orchestrator", "asset_discovery", "threat_detection", "dependency_analysis", "policy_check", "containment_approval",
          "containment", "patching", "recovery", "restart", "assurance", "agent_factory", "agent_approval", "agent_registration",
          "improvement", "report"]


def _node(stage: str, fn: Callable[[MissionRuntime, MissionState], dict[str, Any]]):
    def wrapped(state: MissionState) -> dict[str, Any]:
        rt = RUNTIMES[state["mission_id"]]
        rt.checkpoint()
        rt.set_stage(stage, "running")
        rt.emit("stage", f"Stage started: {stage}", stage=stage)
        t0 = time.time()
        update = fn(rt, state) or {}
        dur = round(time.time() - t0, 2)
        # Stage results nest their outcome (e.g. {"recovery": {"blocked": True}}), so check one level down too.
        nested_blocked = any(isinstance(v, dict) and v.get("blocked") is True for v in update.values())
        status = "blocked" if update.get("blocked") or nested_blocked else "completed"
        rt.set_stage(stage, status)
        rt.emit("stage", f"Stage {status}: {stage} ({dur}s)", stage=stage, data={"duration_s": dur, "status": status})
        update["timeline"] = [{"stage": stage, "status": status, "duration_s": dur, "sim_minute": rt.sim_minute,
                               "ended_at": utcnow().isoformat() + "Z"}]
        return update
    return wrapped


# ----------------------------------------------------------------------------- stage implementations
def n_orchestrator(rt: MissionRuntime, st: MissionState) -> dict[str, Any]:
    from .scenarios import SCENARIOS
    with session_scope() as s:
        agents = [{"name": a.name, "version": a.version, "kind": a.kind, "capabilities": a.capabilities}
                  for a in s.query(AgentVersion).filter(AgentVersion.status == "active").all()]
    integ = policy.integrity_check()
    plan = {"objective": "Detect, contain, remediate and recover from active intrusion; restore tier-0 services within 15 simulated minutes",
            "scenario": rt.scenario, "scenario_title": SCENARIOS[rt.scenario]["title"],
            "stages": STAGES, "agents": agents, "llm": llm.provider_status()["label"], "sandbox_mode": sandbox.mode,
            "safety": {"policies": integ["policies"], "fingerprint": integ["fingerprint"][:16], "integrity_ok": integ["ok"]}}
    rt.tool("registry.select_capabilities", lambda: {"active_agents": len(agents),
                                                      "generated": [a["name"] + "@" + a["version"] for a in agents if a["kind"] == "generated"]},
            execution="synthetic", pace=0.6)
    plan["insight"] = think(rt, "defense-orchestrator", "Produce a mission plan for this incident.",
                            {"plan": plan, "agents": agents},
                            AgentInsight(summary=f"Mission planned: {len(STAGES)} stages, {len(agents)} active capabilities, "
                                                 f"{integ['policies']} deterministic safety policies enforced.",
                                         rationale=["Inventory first: unknown assets change blast-radius and containment options",
                                                    "Policy gate precedes every disruptive action", "Independent assurance gates mission closure"],
                                         recommendations=["Proceed with asset discovery"], risk="high"))
    return {"plan": plan}


def n_discovery(rt, st):
    return {"discovery": inventory.run(rt, st)}


def n_detection(rt, st):
    return {"threats": analysis.detect(rt, st)}


def n_dependencies(rt, st):
    return {"impact": analysis.dependencies(rt, st)}


def n_policy(rt, st):
    res = analysis.policy_check(rt, st)
    return {"policy": res, "blocked": res["blocked"], "block_reason": res.get("block_reason")}


def _ensure_approval(mission_id: str, key: str, **fields: Any) -> dict[str, Any]:
    """Idempotent: nodes re-execute on resume, so approvals are looked up by (mission, key)."""
    with session_scope() as s:
        for a in s.query(Approval).filter(Approval.mission_id == mission_id).all():
            if a.payload.get("key") == key:
                return {**a.to_dict(), "_existing": True}
        a = Approval(id=f"APR-{uuid.uuid4().hex[:8]}", mission_id=mission_id, payload={**fields.pop("payload", {}), "key": key}, **fields)
        s.add(a)
        s.flush()
        out = a.to_dict()
    bus.publish("approval", out)
    bus.audit(f"Approval requested: {out['title']}", kind="approval", mission_id=mission_id, data=out)
    return out


def n_containment_approval(rt, st):
    reqs = st["policy"].get("requires_approval", [])
    if not reqs:
        rt.decision("No containment action requires human approval")
        return {"approvals": st.get("approvals", {})}
    created = []
    for a in reqs:
        key = f"{a['type']}:{a['asset_id']}"
        created.append(_ensure_approval(rt.mission_id, key, kind="containment", title=f"Approve {a['type']} of {a['asset_id']}",
                                        description="; ".join(a["reasons"]) + f". Evidence confidence {a.get('confidence', 0):.2f} "
                                                    f"from {a.get('sources', 0)} sources.", asset_id=a["asset_id"], risk="critical",
                                        policy_id="POL-001", payload={"action": a}))
    if not all(c.get("_existing") for c in created):
        rt.decision(f"Awaiting human approval for {len(created)} critical action(s)", data={"approvals": [c["id"] for c in created]})
    decisions = interrupt({"type": "approval", "approvals": [c["id"] for c in created]})
    for k, d in decisions.items():
        rt.decision(f"Approval {d.get('status')} for {k} by {d.get('decided_by')}", data=d)
    return {"approvals": {**st.get("approvals", {}), **decisions}}


def n_containment(rt, st):
    return {"containment": containment.run(rt, st)}


def n_patching(rt, st):
    return {"patching": patching.run(rt, st)}


def n_recovery(rt, st):
    res = recovery.run(rt, st)
    return {"recovery": res}


def n_restart(rt, st):
    return {"restart": restart.run(rt, st)}


def n_assurance(rt, st):
    rec = st.get("recovery") or {}
    selected = {a: sel["chosen"]["id"] for a, sel in (rec.get("recovery_points") or {}).items() if sel.get("chosen")}
    res = rt.tool("assurance.independent_verification",
                  lambda: run_assurance(rt.mission_id, st["threats"]["compromised_hosts"], selected),
                  execution=sandbox.execution_label, summarize=lambda r: {"overall": r["overall"],
                                                                          "checks": {c["check"]: c["verdict"] for c in r["checks"]}}, pace=1.0)
    for c in res["checks"]:
        rt.evidence(f"Assurance: {c['check']} -> {c['verdict']}", execution=sandbox.execution_label,
                    result={"PASS": "pass", "FAIL": "fail"}.get(c["verdict"], "inconclusive"), data=c)
        rt.sleep(0.25)
    if rec and not rec.get("blocked"):
        rt.sim_advance(15.0, "independent_assurance", steps=1, unit=0.5)
    if res["overall"] != "PASS":
        rt.decision(f"Independent assurance {res['overall']}: mission closure BLOCKED (POL-011)", data=res)
    else:
        rt.decision("Independent assurance PASS on all mandatory checks")
    return {"assurance": res}


def n_factory(rt, st):
    return {"factory": factory.run(rt, st)}


def n_agent_approval(rt, st):
    f = st["factory"]
    key = f"activate_agent:{f['registry_id']}"
    appr = _ensure_approval(rt.mission_id, key, kind="agent_activation",
                            title=f"Activate generated agent {factory.AGENT_NAME} v{f['version']}",
                            description=f"Passed static validation and {f['fixtures']}/{f['fixtures']} isolated sandbox tests. "
                                        "Permissions: read:telemetry, emit:asset_attributes, emit:relationships (POL-010).",
                            risk="medium", policy_id="POL-010", payload={"registry_id": f["registry_id"], "version": f["version"]})
    if not appr.get("_existing"):
        rt.decision("Awaiting approval to activate generated specialist agent", data={"approval": appr["id"]})
    decisions = interrupt({"type": "approval", "approvals": [appr["id"]]})
    return {"activation": decisions.get(key, {"status": "rejected"})}


def n_agent_registration(rt, st):
    f, act = st["factory"], st.get("activation") or {}
    res = rt.tool("registry.register_version", lambda: factory.activate(rt, f["registry_id"], act.get("status") == "approved",
                                                                         act.get("decided_by", "unknown")),
                  execution="synthetic", args={"registry_id": f["registry_id"]}, pace=0.6)
    rt.evidence(f"Agent registry: {factory.AGENT_NAME} v{f['version']} -> {res['status']}", execution="synthetic",
                result="pass" if res["status"] == "active" else "info", data=res)
    return {"activation": {**act, **res}}


def n_improvement(rt, st):
    f, act = st.get("factory") or {}, st.get("activation") or {}
    out: dict[str, Any] = {"replay": None}
    if act.get("status") == "active":
        out["replay"] = factory.replay(rt, f["registry_id"])
    lessons = []
    if st["discovery"]["discovered"]:
        lessons.append("Onboard unmanaged assets (unk-srv-17 carries KEV CVE-2026-9101) and assign owners")
    if any(fd.get("kev_exposed") for fd in st["threats"]["findings"]):
        lessons.append("Enforce MFA for service accounts used from the DMZ (svc-payments had MFA disabled)")
    if (st.get("patching") or {}).get("results") and not st["patching"]["all_verified"]:
        lessons.append("Add runtime library compatibility to patch pre-checks (libhelix drift)")
    if st["threats"]["ot_targets"]:
        lessons.append("Add allow-list of HMI write sources at the OT boundary firewall")
    if f.get("status") == "failed":
        lessons.append("Generator produced unsafe/incorrect code: keep human review and tighten generation prompt")
    out["lessons"] = lessons
    out["insight"] = think(rt, "defense-orchestrator", "Summarise continuous defense improvements from this mission.",
                           {"replay": out["replay"], "lessons": lessons},
                           AgentInsight(summary=("Discovery coverage improved: " +
                                                 f"telemetry parse {out['replay']['coverage_before']['telemetry_parse_coverage']}% -> "
                                                 f"{out['replay']['coverage_after']['telemetry_parse_coverage']}%, OT identity "
                                                 f"{out['replay']['coverage_before']['ot_identity_coverage']}% -> "
                                                 f"{out['replay']['coverage_after']['ot_identity_coverage']}%.")
                                        if out["replay"] else "No new capability activated in this mission; improvements recorded as lessons.",
                                        rationale=lessons, recommendations=lessons[:3], risk="low"))
    return {"improvement": out}


def n_report(rt, st):
    a = st.get("assurance") or {}
    f = st.get("factory") or {}
    if st.get("blocked") and not a:
        outcome = "blocked"
    elif a.get("overall") != "PASS":
        outcome = "blocked"
    elif f.get("status") == "failed":
        outcome = "completed_with_warnings"
    else:
        outcome = "completed"
    rep = reports.build(rt, {**st, "outcome": outcome})
    with session_scope() as s:
        m = s.get(Mission, rt.mission_id)
        m.report, m.outcome = rep, outcome
    return {"outcome": outcome}


# ----------------------------------------------------------------------------- routing
def r_after_policy(st: MissionState) -> str:
    return "report" if st.get("blocked") else "containment_approval"


def r_after_recovery(st: MissionState) -> str:
    return "assurance" if (st.get("recovery") or {}).get("blocked") else "restart"


def r_after_assurance(st: MissionState) -> str:
    return "agent_factory" if (st.get("assurance") or {}).get("overall") == "PASS" else "report"


def r_after_factory(st: MissionState) -> str:
    return "agent_approval" if (st.get("factory") or {}).get("status") == "passed" else "improvement"


def build_graph(checkpointer) -> Any:
    g = StateGraph(MissionState)
    retry = RetryPolicy(max_attempts=2, initial_interval=0.5, retry_on=lambda e: not isinstance(e, MissionCancelled))
    nodes = {"orchestrator": n_orchestrator, "asset_discovery": n_discovery, "threat_detection": n_detection,
             "dependency_analysis": n_dependencies, "policy_check": n_policy, "containment_approval": n_containment_approval,
             "containment": n_containment, "patching": n_patching, "recovery": n_recovery, "restart": n_restart,
             "assurance": n_assurance, "agent_factory": n_factory, "agent_approval": n_agent_approval,
             "agent_registration": n_agent_registration, "improvement": n_improvement, "report": n_report}
    for name, fn in nodes.items():
        retry_ok = name in ("asset_discovery", "threat_detection", "dependency_analysis")
        g.add_node(name, _node(name, fn), retry_policy=retry if retry_ok else None)
    g.add_edge(START, "orchestrator")
    g.add_edge("orchestrator", "asset_discovery")
    g.add_edge("asset_discovery", "threat_detection")
    g.add_edge("threat_detection", "dependency_analysis")
    g.add_edge("dependency_analysis", "policy_check")
    g.add_conditional_edges("policy_check", r_after_policy, ["containment_approval", "report"])
    g.add_edge("containment_approval", "containment")
    g.add_edge("containment", "patching")
    g.add_edge("patching", "recovery")
    g.add_conditional_edges("recovery", r_after_recovery, ["restart", "assurance"])
    g.add_edge("restart", "assurance")
    g.add_conditional_edges("assurance", r_after_assurance, ["agent_factory", "report"])
    g.add_conditional_edges("agent_factory", r_after_factory, ["agent_approval", "improvement"])
    g.add_edge("agent_approval", "agent_registration")
    g.add_edge("agent_registration", "improvement")
    g.add_edge("improvement", "report")
    g.add_edge("report", END)
    return g.compile(checkpointer=checkpointer)


# ----------------------------------------------------------------------------- mission manager
class MissionManager:
    def __init__(self) -> None:
        self.conn = sqlite3.connect(str(settings.checkpoint_db), check_same_thread=False)
        self.saver = SqliteSaver(self.conn)
        self.graph = build_graph(self.saver)
        from .host.live_workflow import build_live_graph
        self.live_graph = build_live_graph(self.saver)
        self.lock = threading.RLock()

    def _g(self, scenario: str | None):
        return self.live_graph if (scenario or "").startswith("live") else self.graph

    def _g_mission(self, mission_id: str):
        rt = RUNTIMES.get(mission_id)
        if rt:
            return self._g(rt.scenario)
        with session_scope() as s:
            m = s.get(Mission, mission_id)
            return self._g(m.scenario if m else None)

    def _config(self, mission_id: str) -> dict[str, Any]:
        return {"configurable": {"thread_id": mission_id}, "recursion_limit": 80}

    def active(self) -> Mission | None:
        with session_scope() as s:
            return s.query(Mission).filter(Mission.status.in_(["running", "paused", "awaiting_approval", "pending"])).order_by(
                Mission.started_at.desc()).first()

    def _set(self, mission_id: str, **fields: Any) -> None:
        with session_scope() as s:
            m = s.get(Mission, mission_id)
            for k, v in fields.items():
                setattr(m, k, v)
            data = m.to_dict()
        data.pop("report", None)
        bus.publish("mission", {"mission_id": mission_id, "mission": data})

    def start(self, scenario: str, speed: float | None = None, trigger: dict[str, Any] | None = None) -> dict[str, Any]:
        if scenario.startswith("live"):
            return self._start_live(scenario, speed, trigger)
        from .scenarios import SCENARIOS, inject
        from .seed import seed_all
        if scenario not in SCENARIOS:
            raise ValueError(f"unknown scenario {scenario}")
        with self.lock:
            act = self.active()
            if act:
                self.cancel(act.id, reason="superseded by new mission")
            speed = float(speed or get_setting("simulation_speed") or 1.0)
            seed_all(reset_sandbox=True, full=False)
            policy.set_baseline()
            notes = inject(scenario)
            mission_id = f"MSN-{utcnow().strftime('%H%M%S')}-{uuid.uuid4().hex[:4]}"
            with session_scope() as s:
                s.add(Mission(id=mission_id, scenario=scenario, status="running", stage="queued", speed=speed,
                              llm_mode=llm.resolve_mode(), sandbox_mode=sandbox.mode, started_at=utcnow(),
                              summary={"injection": notes, "scenario": SCENARIOS[scenario]}))
            bus.publish("reset", {"reason": "mission_start", "mission_id": mission_id})
            bus.audit(f"Mission {mission_id} started: {SCENARIOS[scenario]['title']}", kind="system", mission_id=mission_id,
                      data={"injection": notes, "speed": speed})
            rt = MissionRuntime(mission_id, scenario, speed)
            RUNTIMES[mission_id] = rt
            self._launch(rt, {"mission_id": mission_id, "scenario": scenario, "approvals": {}, "timeline": []})
            return {"mission_id": mission_id, "scenario": scenario, "speed": speed, "injection": notes}

    def _start_live(self, scenario: str, speed: float | None, trigger: dict[str, Any] | None) -> dict[str, Any]:
        _require_live_writes(scenario)
        from .host.live_workflow import SCENARIO
        if scenario not in SCENARIO:
            raise ValueError(f"unknown scenario {scenario}")
        with self.lock:
            act = self.active()
            if act:
                if trigger:
                    raise ValueError(f"mission {act.id} already active")
                self.cancel(act.id, reason="superseded by new mission")
            speed = float(speed or get_setting("simulation_speed") or 1.0)
            policy.set_baseline()
            mission_id = f"MSN-{utcnow().strftime('%H%M%S')}-{uuid.uuid4().hex[:4]}"
            notes = [f"{f['rule']}: {f['title']}" for f in (trigger or {}).get("findings", [])] or ["Operator-initiated sweep"]
            with session_scope() as s:
                s.add(Mission(id=mission_id, scenario=scenario, status="running", stage="queued", speed=speed,
                              llm_mode=llm.resolve_mode(), sandbox_mode="live-host", started_at=utcnow(),
                              summary={"injection": notes, "trigger": trigger or {"source": "operator"}, "scenario": SCENARIO[scenario]}))
            bus.publish("reset", {"reason": "mission_start", "mission_id": mission_id})
            bus.audit(f"Mission {mission_id} started: {SCENARIO[scenario]['title']}", kind="system", mission_id=mission_id,
                      data={"trigger": trigger, "speed": speed})
            rt = MissionRuntime(mission_id, scenario, speed)
            RUNTIMES[mission_id] = rt
            self._launch(rt, {"mission_id": mission_id, "scenario": scenario, "approvals": {}, "timeline": []})
            return {"mission_id": mission_id, "scenario": scenario, "speed": speed, "injection": notes}

    def _launch(self, rt: MissionRuntime, inp: Any) -> None:
        _require_live_writes(rt.scenario)
        t = threading.Thread(target=self._drive, args=(rt, inp), name=f"mission-{rt.mission_id}", daemon=True)
        rt.thread = t
        t.start()

    def _drive(self, rt: MissionRuntime, inp: Any) -> None:
        cfg = self._config(rt.mission_id)
        try:
            self._set(rt.mission_id, status="running")
            graph = self._g(rt.scenario)
            for _ in graph.stream(inp, cfg, stream_mode="updates"):
                pass
            snap = graph.get_state(cfg)
            if snap.next:
                pending = [i.value for t in snap.tasks for i in (t.interrupts or [])]
                self._set(rt.mission_id, status="awaiting_approval")
                bus.audit("Workflow paused at human approval gate (LangGraph interrupt, checkpoint persisted)", kind="approval",
                          mission_id=rt.mission_id, data={"pending": pending, "next": list(snap.next)})
                if not rt.scenario.startswith("live"):
                    self._maybe_autopilot(rt.mission_id)
                return
            outcome = snap.values.get("outcome", "completed")
            status = {"completed": "completed", "completed_with_warnings": "completed", "blocked": "blocked"}.get(outcome, "completed")
            self._set(rt.mission_id, status=status, outcome=outcome, ended_at=utcnow(), stage="done",
                      sim_recovery_minutes=rt.sim_minute)
            bus.audit(f"Mission {rt.mission_id} finished: {outcome}", kind="system", mission_id=rt.mission_id,
                      data={"outcome": outcome, "actual_elapsed_s": round(time.time() - rt.started, 1), "sim_recovery_minutes": rt.sim_minute})
        except MissionCancelled:
            self._set(rt.mission_id, status="cancelled", ended_at=utcnow(), outcome="cancelled")
            bus.audit(f"Mission {rt.mission_id} cancelled", kind="system", mission_id=rt.mission_id)
        except Exception as e:  # noqa: BLE001
            tb = traceback.format_exc()
            self._set(rt.mission_id, status="failed", ended_at=utcnow(), outcome="error", error=f"{e.__class__.__name__}: {e}")
            bus.audit(f"Mission error: {e}", kind="error", mission_id=rt.mission_id, data={"traceback": tb[-3000:]})

    def _maybe_autopilot(self, mission_id: str) -> None:
        if not get_setting("demo_autopilot"):
            return
        delay = float(get_setting("autopilot_delay_s") or 4)

        def go() -> None:
            time.sleep(delay)
            with session_scope() as s:
                ids = [a.id for a in s.query(Approval).filter(Approval.mission_id == mission_id, Approval.status == "pending").all()]
            for aid in ids:
                try:
                    self.decide(aid, "approved", "demo-autopilot", "auto-approved (demo autopilot enabled in settings)")
                except Exception:
                    pass
        threading.Thread(target=go, daemon=True).start()

    def decide(self, approval_id: str, status: str, actor: str, comment: str | None = None) -> dict[str, Any]:
        if status not in ("approved", "rejected"):
            raise ValueError("status must be approved or rejected")
        with self.lock:
            with session_scope() as s:
                a = s.get(Approval, approval_id)
                if a is None:
                    raise KeyError(approval_id)
                if a.kind == "asset_fix":
                    raise ValueError("Use the independent fix review workflow")
                if a.status != "pending":
                    raise ValueError(f"approval already {a.status}")
                mission = s.get(Mission, a.mission_id)
                if mission is not None:
                    _require_live_writes(mission.scenario)
                a.status, a.decided_by, a.decided_at, a.comment = status, actor, utcnow(), comment
                out = a.to_dict()
                mission_id = a.mission_id
                still = s.query(Approval).filter(Approval.mission_id == mission_id, Approval.status == "pending").count()
                decisions = {x.payload["key"]: {"status": x.status, "decided_by": x.decided_by, "comment": x.comment, "approval_id": x.id}
                             for x in s.query(Approval).filter(Approval.mission_id == mission_id).all() if x.payload.get("key")}
            bus.publish("approval", out)
            bus.audit(f"Approval {status}: {out['title']} by {actor}", kind="approval", mission_id=mission_id, data=out)
            with session_scope() as s:
                m = s.get(Mission, mission_id)
                waiting = m is not None and m.status == "awaiting_approval"
            if waiting and still == 0:
                rt = RUNTIMES.get(mission_id) or self._rehydrate(mission_id)
                self._launch(rt, Command(resume=decisions))
            return out

    def _rehydrate(self, mission_id: str) -> MissionRuntime:
        with session_scope() as s:
            m = s.get(Mission, mission_id)
            rt = MissionRuntime(mission_id, m.scenario, m.speed)
            rt.sim_minute = m.sim_recovery_minutes or 0.0
        RUNTIMES[mission_id] = rt
        return rt

    def pause(self, mission_id: str) -> None:
        rt = RUNTIMES.get(mission_id)
        if rt is None:
            raise KeyError(mission_id)
        rt.pause()
        self._set(mission_id, status="paused")
        bus.audit("Mission paused by operator", kind="system", mission_id=mission_id)

    def resume(self, mission_id: str) -> None:
        with session_scope() as s:
            m = s.get(Mission, mission_id)
            if m is not None:
                _require_live_writes(m.scenario)
            status = m.status if m else None
        rt = RUNTIMES.get(mission_id)
        if status == "interrupted" or (status == "paused" and rt is None):
            rt = self._rehydrate(mission_id)
            bus.audit("Resuming mission from persisted LangGraph checkpoint", kind="system", mission_id=mission_id)
            self._launch(rt, None)
            return
        if rt is None:
            raise KeyError(mission_id)
        rt.resume()
        self._set(mission_id, status="running")
        bus.audit("Mission resumed by operator", kind="system", mission_id=mission_id)

    def cancel(self, mission_id: str, reason: str = "operator") -> None:
        rt = RUNTIMES.get(mission_id)
        with session_scope() as s:
            m = s.get(Mission, mission_id)
            status = m.status if m else None
            for a in s.query(Approval).filter(Approval.mission_id == mission_id, Approval.status == "pending").all():
                a.status = "expired"
            for v in s.query(AgentVersion).filter(AgentVersion.mission_id == mission_id, AgentVersion.status == "pending_approval").all():
                v.status = "rejected"
                v.validation = {**(v.validation or {}), "note": "activation approval expired (mission cancelled)"}
        if rt:
            rt.cancel()
        if status in ("awaiting_approval", "interrupted", "paused") or rt is None or rt.thread is None or not rt.thread.is_alive():
            self._set(mission_id, status="cancelled", ended_at=utcnow(), outcome="cancelled")
        bus.audit(f"Mission cancel requested ({reason})", kind="system", mission_id=mission_id)
        if rt and rt.thread and rt.thread.is_alive():
            rt.thread.join(timeout=5)

    def set_speed(self, mission_id: str, speed: float) -> None:
        rt = RUNTIMES.get(mission_id)
        if rt:
            rt.speed = max(0.1, float(speed))
        self._set(mission_id, speed=float(speed))

    def checkpoints(self, mission_id: str) -> list[dict[str, Any]]:
        out = []
        for snap in self._g_mission(mission_id).get_state_history(self._config(mission_id)):
            out.append({"checkpoint_id": snap.config["configurable"].get("checkpoint_id"), "next": list(snap.next),
                        "step": (snap.metadata or {}).get("step"), "created_at": snap.created_at})
        return out

    def state(self, mission_id: str) -> dict[str, Any]:
        snap = self._g_mission(mission_id).get_state(self._config(mission_id))
        return snap.values if snap else {}

    def recover_on_startup(self) -> None:
        with session_scope() as s:
            for m in s.query(Mission).filter(Mission.status.in_(["running", "paused", "pending"])).all():
                m.status = "interrupted"


manager: MissionManager | None = None


def get_manager() -> MissionManager:
    global manager
    if manager is None:
        manager = MissionManager()
    return manager
