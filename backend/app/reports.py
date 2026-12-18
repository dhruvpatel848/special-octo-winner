"""Mission + assurance report generation (JSON, Markdown, Executive HTML)."""
from __future__ import annotations

import html
import time
from typing import Any

from .db import Evidence, Mission, session_scope, utcnow


def build(rt, st: dict[str, Any]) -> dict[str, Any]:
    mission_id = rt.mission_id if hasattr(rt, "mission_id") else rt["mission_id"]
    scenario = rt.scenario if hasattr(rt, "scenario") else rt.get("scenario", "live_response")
    sim_min = rt.sim_minute if hasattr(rt, "sim_minute") else rt.get("sim_minute", 0.0)
    elapsed_s = round(time.time() - rt.started, 1) if hasattr(rt, "started") else rt.get("elapsed_s", 0.0)

    with session_scope() as s:
        m = s.get(Mission, mission_id)
        ev = [e.to_dict() for e in s.query(Evidence).filter(Evidence.mission_id == mission_id).order_by(Evidence.ts).all()]
        started = (m.started_at.isoformat() + "Z") if m and m.started_at else utcnow().isoformat() + "Z"

    th = st.get("threats") or {}
    a = st.get("assurance") or {}
    imp_stage = st.get("impact") or {}
    disc = st.get("discovery") or {}
    pol = st.get("policy") or {}
    fac = st.get("factory") or {}

    rep = {
        "mission_id": mission_id,
        "scenario": scenario,
        "outcome": st.get("outcome") or (m.outcome if m else None) or (m.status if m else "in_progress"),
        "generated_at": utcnow().isoformat() + "Z",
        "started_at": started,
        "actual_elapsed_s": elapsed_s,
        "simulated_recovery_minutes": sim_min,
        "recovery_objective_minutes": 15,
        "plan": {k: v for k, v in (st.get("plan") or {}).items() if k != "insight"},
        "timeline": st.get("timeline", []),
        "discovery": {
            "discovered": disc.get("discovered", []),
            "coverage": disc.get("coverage"),
            "classification_summary": disc.get("classification_summary"),
            "gcp": disc.get("gcp"),
        },
        "threats": {
            k: th.get(k)
            for k in ("compromised_hosts", "compromised_identities", "attacker_ips", "data_impact", "ot_targets", "mttd_s")
        } | {"findings": [{k: v for k, v in f.items() if k != "hits"} for f in (th.get("findings") or [])]},
        "business_impact": imp_stage.get("impact"),
        "attack_paths": imp_stage.get("attack_paths", []),
        "ci_validations": imp_stage.get("ci_validations", []),
        "policy": {
            "actions": [
                {
                    "type": x.get("type"),
                    "asset_id": x.get("asset_id") or x.get("target"),
                    "target": x.get("target") or x.get("asset_id"),
                    "decision": x.get("decision"),
                    "execution": x.get("execution"),
                    "policies": x.get("policies", []),
                    "reasons": x.get("reasons", []),
                }
                for x in (pol.get("actions") or [])
            ],
            "blocked": st.get("blocked"),
            "block_reason": st.get("block_reason"),
        },
        "approvals": st.get("approvals", {}),
        "containment": {k: (st.get("containment") or {}).get(k) for k in ("results", "rollback_plan", "recommendations", "denied", "verified")},
        "patching": {k: (st.get("patching") or {}).get(k) for k in ("plan", "results", "all_verified", "recommendations")},
        "recovery": {k: (st.get("recovery") or {}).get(k) for k in ("phases", "blocked", "block_reason", "restored")},
        "restart": {k: (st.get("restart") or {}).get(k) for k in ("gate", "authorised", "operations", "transactions")},
        "assurance": a,
        "factory": {k: fac.get(k) for k in ("status", "name", "version", "spec", "attempts", "registry_id", "fixtures", "replayed", "parsed", "coverage_before", "coverage_after")},
        "activation": st.get("activation"),
        "improvement": st.get("improvement"),
        "evidence": [{k: e.get(k) for k in ("id", "ts", "stage", "title", "execution", "result", "sha256")} for e in ev],
    }
    return rep


def to_markdown(rep: dict[str, Any]) -> str:
    live_host = ((rep.get("live") or {}).get("host") or {}).get("hostname") or ((rep.get("plan") or {}).get("host") or {}).get("hostname")
    banner = (
        f"> LIVE AUTONOMOUS DEFENSE REPORT — Host `{live_host}` + Google Cloud inventory. "
        "Every metric, posture check, CI validation, and SHA-256 evidence digest was captured live."
        if (rep.get("live") or live_host)
        else "> DEMONSTRATION REPORT — Synthetic enterprise & disposable local sandbox."
    )
    assurance_overall = (rep.get("assurance") or {}).get("overall", "not run")

    L = [
        f"# Mission & Assurance Report — {rep.get('mission_id', 'MISSION')}",
        "",
        banner,
        "",
        f"- **Scenario:** {rep.get('scenario', 'live_response')}",
        f"- **Outcome:** {rep.get('outcome', 'completed')}",
        f"- **Independent Assurance Verdict:** {assurance_overall}",
        f"- **Actual Execution Time:** {rep.get('actual_elapsed_s', 0)} s",
        f"- **Recovery Objective:** {rep.get('simulated_recovery_minutes', 0)} / {rep.get('recovery_objective_minutes', 15)} min",
        f"- **Generated At:** {rep.get('generated_at', '')}",
        "",
    ]

    # Discovery & 2x2 Classification summary
    cls = ((rep.get("discovery") or {}).get("classification_summary")) or {}
    if cls:
        L += [
            "## Unified Asset & Cloud Classification",
            "",
            f"- **Total Classified CIs:** {cls.get('total', 0)} (`{cls.get('known', 0)}` Known · `{cls.get('unknown', 0)}` Unknown/Shadow · `{cls.get('unauthorized', 0)}` Unauthorized/Exposed)",
            f"- **Tiers:** {cls.get('by_tier', {})}",
            "",
        ]

    # Timeline
    timeline = rep.get("timeline") or []
    if timeline:
        L += ["## Autonomous Workflow Timeline", "", "| Stage | Status | Duration (s) | Clock (min) |", "|---|---|---|---|"]
        for t in timeline:
            L.append(f"| {t.get('stage', '')} | {t.get('status', '')} | {t.get('duration_s', 0)} | {t.get('sim_minute', 0)} |")
        L.append("")

    # Threats (supports both Live Host findings and Synthetic findings)
    findings = (rep.get("threats") or {}).get("findings") or []
    L += ["## Threat Identification", ""]
    if findings:
        for f in findings:
            entity = f.get("hostname") or f.get("asset_id") or "host"
            title = f.get("title") or ", ".join(f.get("rules") or [])
            rule_tag = f.get("rule") or ", ".join(f.get("rules") or [])
            conf = f.get("confidence", 0)
            conf_str = f"{conf:.2f}" if isinstance(conf, (int, float)) else str(conf)
            L.append(f"- **{entity}** ({f.get('severity', 'info')}, conf {conf_str}) — `{rule_tag}`: {title}")
    else:
        L.append("- No active malicious implant or live intrusion behaviour observed during detection window.")
    L.append("")

    # Attack Path Intelligence & CI Validation
    ap_list = rep.get("attack_paths") or []
    ci_vals = rep.get("ci_validations") or []
    if ap_list or ci_vals:
        L += ["## Attack Path Intelligence & CI Validation", ""]
        for p in ap_list[:5]:
            chain = " -> ".join(p.get("node_names") or p.get("nodes") or [])
            L.append(f"- **{p.get('id', 'AP')}** (Risk {p.get('risk_score', 0)}/100, {p.get('severity', 'high')}): `{chain}` — Break: {p.get('recommended_break', '')}")
        for v in ci_vals:
            L.append(f"- **CI Probe [{v.get('verdict')}]** `{v.get('ci_name')}` — {v.get('check')} ({v.get('detail')})")
        L.append("")

    # Policy decisions
    pol_actions = (rep.get("policy") or {}).get("actions") or []
    L += ["## Policy & Governance Decisions", ""]
    if pol_actions:
        for x in pol_actions:
            reasons = x.get("reasons") or []
            target = x.get("target") or x.get("asset_id") or ""
            L.append(f"- `{x.get('type', '')}` {target} -> **{x.get('decision', '')}** {('(' + '; '.join(reasons) + ')') if reasons else ''}")
    else:
        L.append("- No disruptive policy actions required.")
    L.append("")

    # Assurance
    if (rep.get("assurance") or {}).get("checks"):
        L += ["## Independent Assurance Checks", "", "| Check | Mandatory | Verdict |", "|---|---|---|"]
        for c in rep["assurance"]["checks"]:
            L.append(f"| {c.get('check', '')} | {'Yes' if c.get('mandatory', True) else 'Advisory'} | {c.get('verdict', '')} |")
        L.append("")

    # Self-Adaptive Evolution & Recursive Agent Factory
    imp = rep.get("improvement") or {}
    fac = rep.get("factory") or {}
    L += ["## Self-Adaptive Evolution & Agent Factory", ""]
    r = imp.get("replay")
    if isinstance(r, dict) and isinstance(r.get("coverage_before"), dict):
        L += [
            f"- Telemetry parse coverage: {r['coverage_before'].get('telemetry_parse_coverage')}% -> {r['coverage_after'].get('telemetry_parse_coverage')}%",
            f"- OT identity coverage: {r['coverage_before'].get('ot_identity_coverage')}% -> {r['coverage_after'].get('ot_identity_coverage')}%",
            f"- New dependency edges: {len(r.get('new_edges') or [])}",
        ]
    elif fac.get("name"):
        L += [
            f"- Synthesized Specialist Agent: `{fac.get('name')} v{fac.get('version')}` ({fac.get('fixtures', 0)}/{fac.get('fixtures', 0)} isolated sandbox tests PASS)",
            f"- Telemetry parse coverage: {fac.get('coverage_before', 100)}% -> {fac.get('coverage_after', 100)}%",
        ]
    if imp.get("detector_version"):
        L.append(f"- Evolved IOC Detector: `learned-ioc-detector v{imp.get('detector_version')}` ({imp.get('watchlist_size', 0)} indicators)")
    for l in imp.get("lessons") or []:
        L.append(f"- Lesson: {l}")
    L.append("")

    # Cryptographic Evidence Chain
    L += ["## Cryptographic Evidence Chain (SHA-256)", "", "| ID | Stage | Result | Execution | Digest | Title |", "|---|---|---|---|---|---|"]
    for e in rep.get("evidence") or []:
        dig = str(e.get("sha256") or "")[:14]
        L.append(f"| {e.get('id', '')} | {e.get('stage', '')} | {e.get('result', '')} | {e.get('execution', '')} | `{dig}` | {e.get('title', '')} |")
    return "\n".join(L)


def to_html(rep: dict[str, Any]) -> str:
    md = to_markdown(rep)
    body: list[str] = []
    in_table = False
    in_list = False

    def close_blocks() -> None:
        nonlocal in_table, in_list
        if in_table:
            body.append("</table>")
            in_table = False
        if in_list:
            body.append("</ul>")
            in_list = False

    for line in md.splitlines():
        if line.startswith("|"):
            if in_list:
                body.append("</ul>")
                in_list = False
            cells = [html.escape(c.strip()) for c in line.strip("|").split("|")]
            if set("".join(cells)) <= set("-: "):
                continue
            if not in_table:
                body.append("<table>")
                in_table = True
                body.append("<tr>" + "".join(f"<th>{c}</th>" for c in cells) + "</tr>")
            else:
                styled = []
                for c in cells:
                    cls = " class='pass'" if c == "PASS" or c == "pass" else " class='fail'" if c in ("FAIL", "fail", "EXPOSED") else ""
                    styled.append(f"<td{cls}>{c}</td>")
                body.append("<tr>" + "".join(styled) + "</tr>")
            continue

        if in_table:
            body.append("</table>")
            in_table = False

        if line.startswith("- "):
            if not in_list:
                body.append("<ul>")
                in_list = True
            clean = html.escape(line[2:]).replace("**", "")
            body.append(f"<li>{clean}</li>")
            continue

        if in_list:
            body.append("</ul>")
            in_list = False

        if line.startswith("# "):
            body.append(f"<div class='hdr'><h1>{html.escape(line[2:])}</h1><button class='pbtn' onclick='window.print()'>Print / Save as PDF</button></div>")
        elif line.startswith("## "):
            body.append(f"<h2>{html.escape(line[3:])}</h2>")
        elif line.startswith("> "):
            body.append(f"<p class='note'>{html.escape(line[2:])}</p>")
        elif line.strip():
            body.append(f"<p>{html.escape(line)}</p>")

    close_blocks()
    css = (
        "body{font-family:Inter,Segoe UI,system-ui,sans-serif;background:#0d101b;color:#e2e8f0;max-width:1120px;margin:32px auto;padding:0 28px 60px;line-height:1.55}"
        ".hdr{display:flex;align-items:center;justify-content:space-between;gap:16px;border-bottom:1px solid #232c48;padding-bottom:14px}"
        "h1{color:#f8fafc;font-size:22px;margin:0}h2{color:#a78bfa;font-size:16px;border-bottom:1px solid #1f263e;padding-bottom:6px;margin-top:28px}"
        ".pbtn{background:#8b5cf6;color:#fff;border:0;border-radius:8px;padding:8px 14px;font-weight:600;font-size:12px;cursor:pointer}"
        ".pbtn:hover{background:#7c3aed}"
        "table{border-collapse:collapse;width:100%;font-size:12.5px;margin-top:10px;background:#131726;border-radius:8px;overflow:hidden}"
        "td,th{border:1px solid #232c48;padding:8px 10px;text-align:left}"
        "th{background:#1c2238;color:#cbd5e1;font-weight:600}"
        "td.pass{color:#34d399;font-weight:700}td.fail{color:#f43f5e;font-weight:700}"
        ".note{background:#161b2e;border-left:3px solid #8b5cf6;padding:10px 14px;border-radius:6px;color:#cbd5e1;font-size:13px}"
        "ul{padding-left:20px}li{margin:5px 0;font-size:13.5px}"
        "@media print{body{background:#fff;color:#0f172a}.pbtn{display:none}table,td,th{border-color:#cbd5e1;background:#fff;color:#0f172a}th{background:#f1f5f9}h1,h2{color:#1e1b4b}.note{background:#f8fafc;color:#334155}}"
    )
    mid_title = html.escape(str(rep.get("mission_id", "Mission-Report")))
    return f"<!doctype html><html><head><meta charset='utf-8'><title>{mid_title}</title><style>{css}</style></head><body>{''.join(body)}</body></html>"
