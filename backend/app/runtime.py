"""Per-mission runtime: pause/resume/cancel, speed scaling, simulated recovery clock and event helpers."""
from __future__ import annotations

import threading
import time
from typing import Any, Callable

from .config import settings
from .db import Asset, BusinessService, Mission, session_scope, utcnow
from .events import bus


class MissionCancelled(Exception):
    pass


STAGE_AGENT = {
    "orchestrator": "defense-orchestrator",
    "asset_discovery": "asset-inventory",
    "threat_detection": "threat-detection",
    "dependency_analysis": "defense-orchestrator",
    "policy_check": "defense-orchestrator",
    "containment_approval": "defense-orchestrator",
    "containment": "threat-containment",
    "patching": "autonomous-patching",
    "recovery": "cyber-recovery",
    "restart": "autonomous-restart",
    "assurance": "independent-assurance",
    "agent_factory": "agent-factory",
    "agent_approval": "defense-orchestrator",
    "agent_registration": "agent-factory",
    "improvement": "defense-orchestrator",
    "report": "defense-orchestrator",
}


class MissionRuntime:
    def __init__(self, mission_id: str, scenario: str, speed: float):
        self.mission_id = mission_id
        self.scenario = scenario
        self.speed = max(0.1, float(speed))
        self.run_gate = threading.Event()
        self.run_gate.set()
        self.cancelled = False
        self.stage = "queued"
        self.sim_minute = 0.0
        self.started = time.time()
        self.thread: threading.Thread | None = None

    # ---------------------------------------------------------------- control
    def checkpoint(self) -> None:
        if self.cancelled:
            raise MissionCancelled()
        while not self.run_gate.wait(0.2):
            if self.cancelled:
                raise MissionCancelled()
        if self.cancelled:
            raise MissionCancelled()

    def sleep(self, units: float) -> None:
        """Presentation pacing (scaled by simulation speed); honours pause/cancel."""
        remaining = units * settings.demo_pacing / self.speed
        while remaining > 0:
            self.checkpoint()
            step = min(0.1, remaining)
            time.sleep(step)
            remaining -= step

    def pause(self) -> None:
        self.run_gate.clear()

    def resume(self) -> None:
        self.run_gate.set()

    def cancel(self) -> None:
        self.cancelled = True
        self.run_gate.set()

    # ---------------------------------------------------------------- events
    def emit(self, kind: str, message: str, *, stage: str | None = None, agent: str | None = None,
             execution: str = "system", data: dict[str, Any] | None = None) -> None:
        stage = stage or self.stage
        bus.audit(message, kind=kind, mission_id=self.mission_id, agent=agent or STAGE_AGENT.get(stage), stage=stage,
                  execution=execution, data=data)

    def decision(self, message: str, data: dict[str, Any] | None = None, **kw: Any) -> None:
        self.emit("decision", message, data=data, **kw)

    def evidence(self, title: str, *, execution: str, result: str = "info", asset_id: str | None = None,
                 data: dict[str, Any] | None = None) -> dict[str, Any]:
        ev = bus.evidence(title, mission_id=self.mission_id, stage=self.stage, execution=execution, result=result,
                          asset_id=asset_id, data=data)
        self.emit("evidence", title, execution=execution, data={"evidence_id": ev["id"], "result": result, "asset_id": asset_id})
        return ev

    def tool(self, name: str, fn: Callable[[], Any], *, execution: str, args: dict[str, Any] | None = None,
             summarize: Callable[[Any], Any] | None = None, pace: float = 0.6) -> Any:
        agent = STAGE_AGENT.get(self.stage)
        call_id = f"{self.stage}:{name}:{time.time_ns()}"
        bus.publish("tool", {"mission_id": self.mission_id, "id": call_id, "stage": self.stage, "agent": agent, "tool": name,
                             "status": "running", "execution": execution, "args": args or {}})
        self.sleep(pace)
        t0 = time.time()
        try:
            out = fn()
        except Exception as e:
            dur = int((time.time() - t0) * 1000)
            bus.publish("tool", {"mission_id": self.mission_id, "id": call_id, "stage": self.stage, "agent": agent, "tool": name,
                                 "status": "error", "execution": execution, "duration_ms": dur, "error": str(e)})
            self.emit("tool", f"{name} failed: {e}", execution=execution, data={"tool": name, "args": args, "error": str(e), "duration_ms": dur})
            raise
        dur = int((time.time() - t0) * 1000)
        summary = summarize(out) if summarize else out
        bus.publish("tool", {"mission_id": self.mission_id, "id": call_id, "stage": self.stage, "agent": agent, "tool": name,
                             "status": "ok", "execution": execution, "duration_ms": dur, "result": summary})
        self.emit("tool", f"{name}", execution=execution, data={"tool": name, "args": args, "result": summary, "duration_ms": dur})
        return out

    # ---------------------------------------------------------------- state mirrors
    def set_stage(self, stage: str, status: str) -> None:
        self.stage = stage
        with session_scope() as s:
            m = s.get(Mission, self.mission_id)
            if m:
                m.stage = stage
                if m.status not in ("paused", "cancelled"):
                    m.status = "running"
        bus.publish("mission", {"mission_id": self.mission_id, "stage": stage, "stage_status": status,
                                "agent": STAGE_AGENT.get(stage), "elapsed_s": round(time.time() - self.started, 1)})

    def set_asset(self, asset_id: str, status: str, **fields: Any) -> None:
        with session_scope() as s:
            a = s.get(Asset, asset_id)
            if a is None:
                return
            a.status = status
            for k, v in fields.items():
                setattr(a, k, v)
            a.last_seen = utcnow()
            data = a.to_dict()
        bus.publish("asset", data)

    def set_service(self, service_id: str, status: str) -> None:
        with session_scope() as s:
            bs = s.get(BusinessService, service_id)
            if bs is None or bs.status == status:
                return
            bs.status = status
            data = bs.to_dict()
        bus.publish("service", data)
        self.emit("system", f"Business service {data['name']} -> {status}", data={"service": service_id, "status": status})

    def sim_advance(self, to_minute: float, phase: str, steps: int = 3, unit: float = 0.9) -> None:
        start = self.sim_minute
        for i in range(1, steps + 1):
            self.sleep(unit)
            self.sim_minute = round(start + (to_minute - start) * i / steps, 2)
            with session_scope() as s:
                m = s.get(Mission, self.mission_id)
                if m:
                    m.sim_recovery_minutes = self.sim_minute
            bus.publish("clock", {"mission_id": self.mission_id, "sim_minute": self.sim_minute, "phase": phase,
                                  "objective_minutes": 15, "actual_elapsed_s": round(time.time() - self.started, 1)})


RUNTIMES: dict[str, MissionRuntime] = {}
