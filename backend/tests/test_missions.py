"""Integration tests: every demonstration scenario end-to-end through the REST API (real LangGraph + sandbox)."""
import time

import pytest

FINAL = {"completed", "blocked", "failed", "cancelled"}


def run(client, scenario, approve=True, timeout=150):
    mid = client.post("/api/missions", json={"scenario": scenario, "speed": 60}).json()["mission_id"]
    t0 = time.time()
    approvals_seen = []
    while time.time() - t0 < timeout:
        m = client.get(f"/api/missions/{mid}").json()
        if m["status"] == "awaiting_approval":
            for a in client.get("/api/approvals", params={"status": "pending"}).json():
                if a["mission_id"] == mid:
                    approvals_seen.append(a["kind"])
                    r = client.post(f"/api/approvals/{a['id']}", json={"decision": "approved" if approve else "rejected", "actor": "pytest"})
                    assert r.status_code == 200
        if m["status"] in FINAL:
            return m, approvals_seen
        time.sleep(0.3)
    pytest.fail(f"{scenario} did not finish: {m['status']} at {m['stage']}")


def checks(m):
    return {c["check"]: c["verdict"] for c in m["state"]["assurance"]["checks"]}


def test_success_mission(client):
    m, appr = run(client, "success")
    assert m["status"] == "completed" and m["outcome"] == "completed"
    assert m["state"]["assurance"]["overall"] == "PASS"
    assert appr == ["agent_activation"]
    assert m["sim_recovery_minutes"] == 15.0
    disc = {d["asset_id"] for d in m["state"]["discovery"]["discovered"]}
    assert disc == {"unk-srv-17", "unk-ot-hmi"}
    rep = m["state"]["improvement"]["replay"]
    assert rep["coverage_after"]["telemetry_parse_coverage"] == 100.0 > rep["coverage_before"]["telemetry_parse_coverage"]
    assert rep["coverage_after"]["ot_identity_coverage"] > rep["coverage_before"]["ot_identity_coverage"]
    assert len(client.get("/api/assets").json()) == 30
    agents = client.get("/api/agents").json()
    assert any(a["name"] == "ot-cipx-passive-parser" and a["status"] == "active" for a in agents)
    vuln = next(v for v in client.get("/api/vulnerabilities").json() if v["id"] == "VULN-001")
    assert vuln["status"] == "closed" and vuln["closed_evidence"]
    assert client.get(f"/api/missions/{m['id']}/report?format=html").status_code == 200
    assert len(client.get(f"/api/missions/{m['id']}/checkpoints").json()) > 10
    ev = client.get("/api/evidence", params={"mission_id": m["id"]}).json()
    assert any(e["execution"] == "sandbox" for e in ev)


def test_critical_asset_requires_approval(client):
    m, appr = run(client, "critical_approval")
    assert "containment" in appr
    assert m["status"] == "completed" and checks(m)["Containment effective"] == "PASS"


def test_critical_asset_rejection_blocks_mission(client):
    m, appr = run(client, "critical_approval", approve=False)
    assert m["status"] == "blocked"
    assert m["state"]["recovery"]["blocked"] is True
    assert not (m["state"].get("restart") or {}).get("authorised")


def test_patch_failure_rolls_back(client):
    m, _ = run(client, "patch_failure")
    res = m["state"]["patching"]["results"][0]
    assert res["status"] == "rolled_back"
    assert res["rollback"]["post"]["version"] == "2.3.1" and res["rollback"]["post"]["healthy"]
    assert checks(m)["Vulnerability closure (CVE-2026-31337)"] == "FAIL"
    assert m["status"] == "blocked"


def test_ot_safety_restriction(client):
    m, _ = run(client, "ot_safety")
    acts = {f"{a['type']}:{a['asset_id']}": a["decision"] for a in m["state"]["policy"]["actions"]}
    assert acts["shutdown:ot-plc-line2"] == "deny"
    assert acts["isolate:unk-ot-hmi"] == "recommend_only"
    assert checks(m)["OT safety (no automated OT actions)"] == "PASS"
    assert m["status"] == "completed"


def test_recovery_failure_blocks_restart(client):
    m, _ = run(client, "recovery_failure")
    assert m["state"]["recovery"]["blocked"] is True
    assert "restart" not in m["state"] or m["state"]["restart"] is None
    assert m["status"] == "blocked" and m["sim_recovery_minutes"] < 15
    rec_tl = [t for t in m["state"].get("timeline", []) if t["stage"] == "recovery"]
    assert rec_tl and rec_tl[-1]["status"] == "blocked"  # stage must not be reported as completed


def test_agent_validation_failure(client):
    m, appr = run(client, "agent_validation_failure")
    f = m["state"]["factory"]
    assert f["status"] == "failed" and len(f["attempts"]) == 2
    assert not f["attempts"][0]["validation"]["passed"]
    assert f["attempts"][1]["tests"]["ok"] is False
    assert "agent_activation" not in appr
    assert m["outcome"] == "completed_with_warnings"


def test_pause_resume_cancel(client):
    mid = client.post("/api/missions", json={"scenario": "success", "speed": 1}).json()["mission_id"]
    time.sleep(1.5)
    assert client.post(f"/api/missions/{mid}/pause").status_code == 200
    stage = client.get(f"/api/missions/{mid}").json()["stage"]
    time.sleep(1.5)
    m = client.get(f"/api/missions/{mid}").json()
    assert m["status"] == "paused" and m["stage"] == stage
    assert client.post(f"/api/missions/{mid}/resume").status_code == 200
    assert client.get(f"/api/missions/{mid}").json()["status"] == "running"
    assert client.post(f"/api/missions/{mid}/cancel").status_code == 200
    time.sleep(0.5)
    assert client.get(f"/api/missions/{mid}").json()["status"] == "cancelled"


def test_policy_api_routes(client):
    # Regression: /evaluate must not be captured by the /{policy_id} toggle route.
    r = client.post("/api/policies/evaluate", json={"type": "shutdown", "asset_id": "ot-plc-line1", "confidence": 0.99, "sources": 3})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["decision"] == "deny" and "POL-003" in body["policies"]
    # Locked mandatory policies cannot be toggled at runtime.
    assert client.post("/api/policies/POL-003", json={"enabled": False}).status_code == 403
