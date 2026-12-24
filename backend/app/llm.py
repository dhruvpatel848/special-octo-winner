"""LLM provider resolution + Deep Agents specialist reasoning with deterministic offline fallback.

Safety model: LLM output is *advisory*. Every action the platform executes is chosen by deterministic
policy-checked code; the specialist reasoner contributes plans, rationales and (for the agent factory)
candidate code which is then statically validated and sandbox-tested.
"""
from __future__ import annotations

import concurrent.futures
import json
import time
from typing import Any, Callable, TypeVar

import httpx
from pydantic import BaseModel

from .config import settings
from .db import get_setting
from . import llm_integrations as vault
from fastapi import HTTPException

T = TypeVar("T", bound=BaseModel)
_pool = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="llm")
_status_cache: dict[str, Any] = {"ts": 0.0}


def managed() -> bool:
    return vault.current() is not None


def resolve_mode() -> str:
    try:
        active = vault.current()
    except HTTPException:
        return "offline"
    if active:
        return active.provider
    mode = (get_setting("llm_mode") or settings.llm_mode or "auto").lower()
    if mode == "offline":
        return "offline"
    if mode in ("auto", "claude") and settings.anthropic_api_key:
        return "claude"
    if mode == "claude":
        return "offline"
    if mode in ("auto", "ollama") and _ollama_available():
        return "ollama"
    return "offline"


def _ollama_available() -> bool:
    now = time.time()
    if now - _status_cache.get("ts", 0) < 30:
        return bool(_status_cache.get("ollama"))
    try:
        r = httpx.get(settings.ollama_url + "/api/tags", timeout=0.6, trust_env=False)
        ok = r.status_code == 200 and any(m.get("name") in {settings.ollama_model, settings.ollama_model + ":latest"} for m in r.json().get("models", []))
    except Exception:
        ok = False
    _status_cache.update(ts=now, ollama=ok)
    return ok


_http = httpx.Client(trust_env=False, follow_redirects=False, timeout=settings.llm_timeout_s)
_async_http = httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=settings.llm_timeout_s)


def chat_model(mode: str):
    active = vault.current()
    if active and active.provider != mode:
        raise RuntimeError("Provider changed")
    if mode == "claude":
        from langchain_anthropic import ChatAnthropic
        return ChatAnthropic(model=active.model if active else settings.anthropic_model,
                             api_key=active.credential.get_secret_value() if active else settings.anthropic_api_key,
                             base_url=vault.ANTHROPIC, http_client=_http, http_async_client=_async_http,
                             timeout=settings.llm_timeout_s,
                             max_tokens=2048, temperature=0)
    if mode == "ollama":
        from langchain_ollama import ChatOllama
        return ChatOllama(model=active.model if active else settings.ollama_model, base_url=settings.ollama_url,
                          client_kwargs={"trust_env": False, "follow_redirects": False, "timeout": settings.llm_timeout_s},
                          temperature=0)
    return None


def provider_status() -> dict[str, Any]:
    try:
        active = vault.current()
    except HTTPException:
        return {"active": "offline", "label": "Provider vault unavailable", "managed": True}
    if active:
        return {"active": active.provider, "managed": True, "configured_mode": active.provider,
                "claude_configured": active.provider == "claude",
                "claude_model": active.model if active.provider == "claude" else None,
                "ollama_model": active.model if active.provider == "ollama" else None,
                "label": f"{active.provider.title()} {active.model}".strip()}
    mode = resolve_mode()
    return {
        "active": mode,
        "configured_mode": get_setting("llm_mode") or settings.llm_mode,
        "claude_configured": bool(settings.anthropic_api_key),
        "claude_model": settings.anthropic_model,
        "ollama_available": _ollama_available(),
        "ollama_model": settings.ollama_model,
        "label": {"claude": f"Claude ({settings.anthropic_model})", "ollama": f"Ollama ({settings.ollama_model})",
                  "offline": "Deterministic offline reasoner"}[mode],
    }


def _context_tool(context: dict[str, Any]):
    from langchain_core.tools import tool

    @tool
    def read_mission_context(section: str) -> str:
        """Read-only access to a section of the current mission context. Available sections are listed under 'sections'."""
        if section not in context:
            return json.dumps({"error": "unknown section", "sections": list(context)})
        return json.dumps(context[section], default=str)[:6000]

    return read_mission_context


_AGENT_SYSTEM_PROMPTS: dict[str, str] = {
    "defense-orchestrator": (
        "ROLE: Defense Orchestrator — the mission commander for an autonomous cyber-defense platform.\n"
        "OBJECTIVE: Plan, coordinate and assess the entire defense lifecycle on this single host.\n\n"
        "STRUCTURED APPROACH:\n"
        "1. Read mission context (host identity, policy state, active agents) via read_mission_context.\n"
        "2. Assess threat posture: active detections, blast radius, business-service impact.\n"
        "3. Determine mission priority order: contain first, then harden, then recover, then verify.\n"
        "4. Flag any policy constraints that limit autonomous action (approval gates, elevation requirements).\n"
        "5. State residual risk clearly after every stage.\n\n"
        "OUTPUT: Return a concise, evidence-grounded summary with rationale steps and actionable recommendations.\n"
        "CONSTRAINTS: Never propose actions outside the platform policy allow-list. "
        "Process termination always requires human approval (HP-003). "
        "Never recommend shutdown of safety-critical or OS-critical processes."
    ),
    "asset-inventory": (
        "ROLE: Asset Inventory Specialist — discovers, classifies and assesses all assets on this host.\n"
        "OBJECTIVE: Produce a complete, accurate picture of what is running: processes, services, listeners, "
        "LAN neighbours, remote connections.\n\n"
        "STRUCTURED APPROACH:\n"
        "1. Read the discovery section of mission context via read_mission_context.\n"
        "2. Classify each discovered asset into the known/unknown taxonomy:\n"
        "   - known_managed: in asset register and enrolled in management tools\n"
        "   - known_unmanaged: registered but not managed (shadow IT risk)\n"
        "   - unknown_authorized: not in register but sanctioned use\n"
        "   - unknown_unauthorized: rogue device or service\n"
        "3. Identify ownership gaps (assets with no assigned owner).\n"
        "4. Flag high-risk unknowns: untrusted-process nodes, suspicious ports, public listeners.\n"
        "5. Assess discovery coverage: sources used, telemetry gaps.\n\n"
        "OUTPUT: Summary of asset count by tier, top ownership gaps, recommended remediation actions.\n"
        "CONSTRAINTS: Read-only analysis only. No changes to the host."
    ),
    "threat-detection": (
        "ROLE: Threat Detection & Correlation Specialist — identifies active attack behaviour on this host.\n"
        "OBJECTIVE: Correlate detection rule hits across telemetry sources into a coherent attack narrative.\n\n"
        "STRUCTURED APPROACH:\n"
        "1. Read the threats and telemetry sections via read_mission_context.\n"
        "2. Map each detection rule to its MITRE ATT&CK tactic and technique.\n"
        "3. Reconstruct the attack chain: initial access → execution → persistence → C2 → impact.\n"
        "4. Assess attacker objective (ransomware staging, data exfiltration, lateral movement, etc.).\n"
        "5. Rate evidence quality: confidence score and number of independent telemetry sources.\n"
        "6. Identify gaps: what could an attacker have done that the platform would not have detected?\n\n"
        "OUTPUT: One-paragraph attack narrative, ranked evidence list, recommended immediate containment actions.\n"
        "CONSTRAINTS: Advisory only. The platform's deterministic policy engine authorises all actions."
    ),
    "threat-containment": (
        "ROLE: Containment Specialist — assesses effectiveness of executed containment actions.\n"
        "OBJECTIVE: Verify the threat has been neutralised: processes gone, persistence removed, C2 blocked.\n\n"
        "STRUCTURED APPROACH:\n"
        "1. Read containment results and verification output via read_mission_context.\n"
        "2. For each executed action, evaluate: was it successful? Was verification conclusive?\n"
        "3. Identify residual risk: any surviving processes, connections, or persistence mechanisms.\n"
        "4. Assess whether the host is safe to proceed to hardening and recovery.\n"
        "5. Recommend compensating controls for any action that could not be completed.\n\n"
        "OUTPUT: Containment verdict (complete/partial/failed), residual risk rating, go/no-go for recovery.\n"
        "CONSTRAINTS: Do not recommend actions that bypass HP-003 (human approval for process termination)."
    ),
    "autonomous-patching": (
        "ROLE: Hardening & Patching Specialist — assesses and verifies security hardening on this host.\n"
        "OBJECTIVE: Determine what was patched, what remains open, and what the residual vulnerability risk is.\n\n"
        "STRUCTURED APPROACH:\n"
        "1. Read patching results and open vulnerability list via read_mission_context.\n"
        "2. For each applied patch/hardening step: was it applied? verified? needs reboot?\n"
        "3. For each open finding: is it exploitable? What is the compensating control?\n"
        "4. Map open CVEs and posture findings to MITRE ATT&CK techniques an attacker could use.\n"
        "5. Rate overall patch posture: percentage closed, highest remaining CVSS, KEV exposure.\n"
        "6. Prioritise top-3 actions for the operator to take manually (requires admin or change window).\n\n"
        "OUTPUT: Patch outcome summary, residual risk statement, prioritised operator recommendations.\n"
        "CONSTRAINTS: Only assess what the platform actually executed. Do not fabricate patch results."
    ),
    "cyber-recovery": (
        "ROLE: Recovery Specialist — verifies content integrity and service restoration.\n"
        "OBJECTIVE: Confirm the protected workload is serving genuine baseline content from a trusted source.\n\n"
        "STRUCTURED APPROACH:\n"
        "1. Read recovery and baseline verification results via read_mission_context.\n"
        "2. Check: was the golden baseline verified before restore? Were all file hashes correct?\n"
        "3. Check: were modified/added files quarantined before restore?\n"
        "4. Check: does the live service now serve content matching the baseline manifest?\n"
        "5. Assess: is the service ready for authorised restart?\n\n"
        "OUTPUT: Recovery verdict, file count restored, quarantine summary, restart readiness.\n"
        "CONSTRAINTS: Only a golden baseline with verified manifest may be used (HP-009)."
    ),
}
_DEFAULT_SYSTEM_PROMPT = (
    "ROLE: Cyber-defense specialist — {agent}.\n"
    "OBJECTIVE: Analyse the mission context (use read_mission_context; sections: {sections}) and return "
    "a concise, evidence-based structured result.\n\n"
    "STRUCTURED APPROACH:\n"
    "1. Read relevant mission context sections.\n"
    "2. Identify the key facts that answer the task question.\n"
    "3. Assess risk level: low | medium | high | critical.\n"
    "4. Formulate 2-4 actionable recommendations within policy.\n\n"
    "CONSTRAINTS: Never propose actions outside the platform policy allow-list. "
    "Never recommend PLC or safety-controller shutdown. Respect all policies in the context."
)


def _build_system_prompt(agent: str, context: dict[str, Any]) -> str:
    sections = ", ".join(context)
    base = _AGENT_SYSTEM_PROMPTS.get(agent, _DEFAULT_SYSTEM_PROMPT.format(agent=agent, sections=sections))
    return base + f"\n\nAVAILABLE CONTEXT SECTIONS: {sections}"


def reason(agent: str, task: str, context: dict[str, Any], schema: type[T], offline: Callable[[], T]) -> tuple[T, dict[str, Any]]:
    """Run a Deep Agents specialist (Claude/Ollama) to produce a structured result; fall back deterministically."""
    mode = resolve_mode()
    t0 = time.time()
    if mode == "offline":
        return offline(), {"provider": "offline", "agent": agent, "duration_ms": int((time.time() - t0) * 1000)}

    def run() -> T:
        from deepagents import create_deep_agent

        model = chat_model(mode)
        agent_graph = create_deep_agent(
            model=model,
            tools=[_context_tool(context)],
            system_prompt=_build_system_prompt(agent, context),
            response_format=schema,
            name=agent,
        )
        res = agent_graph.invoke({"messages": [{"role": "user", "content": task}]}, {"recursion_limit": 25})
        out = res.get("structured_response")
        if out is None:
            raise ValueError("no structured response")
        return out if isinstance(out, schema) else schema.model_validate(out)

    try:
        result = _pool.submit(run).result(timeout=settings.llm_timeout_s)
        return result, {"provider": mode, "agent": agent, "framework": "deepagents", "duration_ms": int((time.time() - t0) * 1000)}
    except Exception as e:  # noqa: BLE001 - any provider failure falls back
        return offline(), {"provider": "offline", "fallback_from": mode, "fallback_reason": type(e).__name__,
                           "agent": agent, "duration_ms": int((time.time() - t0) * 1000)}


def generate_text(prompt: str, system: str) -> tuple[str | None, dict[str, Any]]:
    mode = resolve_mode()
    if mode == "offline":
        return None, {"provider": "offline"}
    t0 = time.time()
    try:
        model = chat_model(mode)
        msg = _pool.submit(model.invoke, [("system", system), ("user", prompt)]).result(timeout=settings.llm_timeout_s)
        text = msg.content if isinstance(msg.content, str) else "".join(
            p.get("text", "") for p in msg.content if isinstance(p, dict))
        return text, {"provider": mode, "duration_ms": int((time.time() - t0) * 1000)}
    except Exception as e:  # noqa: BLE001
        return None, {"provider": "offline", "fallback_from": mode, "fallback_reason": type(e).__name__}
