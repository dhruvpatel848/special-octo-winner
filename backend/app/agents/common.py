from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from .. import llm
from ..runtime import MissionRuntime


class AgentInsight(BaseModel):
    """Structured specialist reasoning output (advisory)."""
    summary: str = Field(description="One or two sentence situation summary")
    rationale: list[str] = Field(default_factory=list, description="Key evidence-based reasoning steps")
    recommendations: list[str] = Field(default_factory=list, description="Recommended next actions within policy")
    risk: str = Field(default="medium", description="low|medium|high|critical")


# Structured task templates per agent — the LLM sees these as the user-turn question.
# They follow the SA pattern: state what is known, ask a specific question, specify output format.
_TASK_TEMPLATES: dict[str, str] = {
    "asset-inventory": (
        "TASK: {task}\n\n"
        "ANALYSIS STEPS:\n"
        "1. Count assets by classification tier (known_managed, known_unmanaged, unknown_authorized, unknown_unauthorized).\n"
        "2. Identify the top ownership gaps (assets with no registered owner).\n"
        "3. Flag any unauthorized unknowns — these are the highest risk.\n"
        "4. Assess discovery source coverage: are there blind spots?\n"
        "5. State overall inventory risk level.\n\n"
        "Return a structured AgentInsight with summary, rationale steps, recommendations, and risk."
    ),
    "threat-detection": (
        "TASK: {task}\n\n"
        "ANALYSIS STEPS:\n"
        "1. Map each detection rule to MITRE ATT&CK tactic and technique.\n"
        "2. Reconstruct the most likely attack chain from evidence.\n"
        "3. Assess attacker objective (ransomware, exfiltration, persistence, lateral movement).\n"
        "4. Rate evidence quality: confidence and number of independent sources.\n"
        "5. Recommend immediate containment priority.\n\n"
        "Return a structured AgentInsight."
    ),
    "defense-orchestrator": (
        "TASK: {task}\n\n"
        "ANALYSIS STEPS:\n"
        "1. Assess current threat and business impact.\n"
        "2. Determine mission stage priority (contain → harden → recover → verify).\n"
        "3. Flag any gates or constraints (approval pending, elevation needed).\n"
        "4. State residual risk after current stage.\n"
        "5. Recommend next 2-3 actions for the operator.\n\n"
        "Return a structured AgentInsight."
    ),
    "autonomous-patching": (
        "TASK: {task}\n\n"
        "ANALYSIS STEPS:\n"
        "1. Review each patch result: applied? verified? needs reboot?\n"
        "2. Count findings closed vs persisting vs new.\n"
        "3. For persisting high-severity findings, state the compensating control.\n"
        "4. Assess KEV (Known Exploited Vulnerability) exposure.\n"
        "5. Rate overall patch posture and recommend operator actions.\n\n"
        "Return a structured AgentInsight."
    ),
    "threat-containment": (
        "TASK: {task}\n\n"
        "ANALYSIS STEPS:\n"
        "1. Verify each containment action result.\n"
        "2. Check post-containment verification: processes, C2, persistence.\n"
        "3. Identify any incomplete containment and state the residual threat.\n"
        "4. Assess whether the host is safe to proceed to recovery.\n"
        "5. Recommend compensating controls for incomplete actions.\n\n"
        "Return a structured AgentInsight."
    ),
    "cyber-recovery": (
        "TASK: {task}\n\n"
        "ANALYSIS STEPS:\n"
        "1. Verify golden baseline integrity check result.\n"
        "2. Count files restored and quarantined.\n"
        "3. Confirm post-restore integrity is clean.\n"
        "4. Assess readiness for authorised service restart.\n"
        "5. State any remaining content risk.\n\n"
        "Return a structured AgentInsight."
    ),
}


def _build_task(agent: str, task: str) -> str:
    template = _TASK_TEMPLATES.get(agent)
    if template:
        return template.format(task=task)
    return task


def think(rt: MissionRuntime, agent: str, task: str, context: dict[str, Any], offline: AgentInsight) -> dict[str, Any]:
    structured_task = _build_task(agent, task)
    result, meta = llm.reason(agent, structured_task, context, AgentInsight, lambda: offline)
    out = {**result.model_dump(), "provider": meta.get("provider"), "meta": meta}
    label = "LLM specialist (Deep Agents)" if meta.get("provider") != "offline" else "deterministic reasoner"
    rt.emit("llm", f"{label}: {result.summary}", execution="llm" if meta.get("provider") != "offline" else "system",
            data=out)
    return out
