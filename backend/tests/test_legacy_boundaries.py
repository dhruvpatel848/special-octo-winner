from datetime import timedelta

import pytest
from starlette.websockets import WebSocketDisconnect


def test_unapproved_browser_origin_is_rejected(client):
    origin = {"Origin": "https://other.example"}
    assert client.get("/api/health", headers=origin).status_code == 403
    with pytest.raises(WebSocketDisconnect) as error:
        with client.websocket_connect("/ws", headers=origin):
            pytest.fail("unexpected WebSocket connection")
    assert error.value.code == 1008


def test_legacy_live_operations_default_to_read_only(client, monkeypatch):
    from app import main

    monkeypatch.setattr(main, "LIVE", True)
    monkeypatch.setattr(main.settings, "legacy_host_writes", False)
    assert client.post("/api/missions", json={"scenario": "live_response"}).status_code == 403
    assert client.post("/api/vulnerabilities/remediate-auto").status_code == 403
    assert client.post("/api/agents/synthesize", json={"target_gap": "gcp-vpc-flow"}).status_code == 403
    assert client.post("/api/settings", json={"auto_response": True}).status_code == 403
    assert client.get("/api/settings").json()["settings"]["auto_response"] is False


def test_proposed_control_keeps_finding_open(client):
    from app.db import Evidence, Vulnerability, session_scope

    with session_scope() as s:
        finding = s.query(Vulnerability).filter(Vulnerability.status == "open").first()
        assert finding is not None
        finding_id = finding.id
    response = client.post(f"/api/vulnerabilities/{finding_id}/action",
                           json={"action": "mitigate", "note": "Review approved service access"})
    assert response.status_code == 200
    assert response.json()["control_status"] == "proposed"
    with session_scope() as s:
        finding = s.get(Vulnerability, finding_id)
        evidence = s.query(Evidence).filter(Evidence.title.startswith(f"Compensating control proposed for {finding_id}")).first()
        assert finding.status == "open" and finding.closed_evidence is None
        assert evidence is not None and evidence.result == "info"
        s.delete(evidence)


def test_executive_metrics_use_observed_inputs(client):
    from app.db import Alert, session_scope, utcnow

    with session_scope() as s:
        s.add(Alert(id="ALR-observed-trend", ts=utcnow() - timedelta(seconds=10),
                    rule="observed", title="Observed event", severity="high", confidence=0.9,
                    tactic="configuration", technique="scope-review", status="new", source="test"))
    try:
        response = client.get("/api/soc/executive")
        assert response.status_code == 200
        executive = response.json()
        assert executive["kpis"]["mttd_s"] is None
        assert executive["kpis"]["mttd_sample_count"] == 0
        assert executive["kpis"]["mttr_s"] is None
        assert executive["trends"][-1]["higher"] >= 1
    finally:
        with session_scope() as s:
            seen = s.get(Alert, "ALR-observed-trend")
            if seen is not None:
                s.delete(seen)
