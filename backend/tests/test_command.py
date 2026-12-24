import time
from datetime import datetime, timedelta, timezone

from app import command
from app.db import Asset, AuditEvent, Evidence, Mission, session_scope, utcnow


def test_reference_command_exposes_only_scoped_evidence(client, monkeypatch):
    monkeypatch.setattr(command, "MAX_ASSETS", 2)
    with session_scope() as db:
        db.add(Asset(id="gcp-command-fixture", hostname="Unverified cloud resource", category="cloud",
                     environment="cloud", asset_type="test"))
        db.add(Mission(id="command-reference-mission", scenario="success", status="running", stage="discovery"))
        db.add(AuditEvent(mission_id="command-reference-mission", kind="stage", agent="inventory-specialist",
                          stage="asset_discovery", message="Stage started"))
        db.add(Mission(id="command-live-mission", scenario="live_response", status="running", stage="detect",
                       started_at=utcnow() + timedelta(seconds=30)))
        db.add(Evidence(id="command-reference-evidence", stage="verify", title="Reference readback",
                        execution="synthetic", result="pass", sha256="test"))
        db.add(Evidence(id="command-host-evidence", stage="verify", title="Host readback",
                        execution="host", result="pass", sha256="test"))
    try:
        response = client.get("/api/command")
        assert response.status_code == 200
        assert response.headers["Cache-Control"] == "no-store"
        data = response.json()
        assert data["scope"] == {
            "mode": "synthetic", "label": "Synthetic reference", "observed_at": None, "status": "reference",
        }
        assert data["risk"]["active_detections"] is None
        assert data["activity"]["active"]["id"] == "command-reference-mission"
        assert any(agent["id"] == "agent:inventory-specialist" and agent["status"] == "recorded" for agent in data["agents"])
        recent = {event["id"]: event for event in data["activity"]["recent"]}
        assert recent["command-reference-evidence"]["href"] == "/evidence?id=command-reference-evidence"
        assert "command-host-evidence" not in recent
        selected = client.get("/api/evidence?evidence_id=command-reference-evidence").json()
        assert [item["id"] for item in selected] == ["command-reference-evidence"]
        assert data["topology"]["truncated"]
        node_ids = {node["id"] for node in data["topology"]["nodes"]}
        assert "gcp-command-fixture" not in node_ids
        assert all(edge["source"] in node_ids and edge["target"] in node_ids for edge in data["topology"]["edges"])
        assert client.post("/api/command").status_code == 405
    finally:
        with session_scope() as db:
            db.query(AuditEvent).filter_by(mission_id="command-reference-mission").delete()
            db.query(Evidence).filter(Evidence.id.in_(["command-reference-evidence", "command-host-evidence"])).delete()
            db.query(Mission).filter(Mission.id.in_(["command-reference-mission", "command-live-mission"])).delete()
            db.query(Asset).filter_by(id="gcp-command-fixture").delete()


def test_monitor_freshness_distinguishes_absent_observation_and_zero(monkeypatch):
    from app.host import monitor

    monkeypatch.setattr(command.settings, "data_source", "live")
    monkeypatch.setattr(command.settings, "legacy_host_writes", False)
    observed = {"running": True, "last_tick": None, "findings": []}
    monkeypatch.setattr(monitor, "status", lambda: observed)
    assert command.local_scope() == ("scanning", None, None, "observation")
    observed["last_tick"] = time.time() - 1
    status, stamp, detections, mode = command.local_scope()
    assert (status, detections, mode) == ("observing", 0, "observation")
    assert datetime.fromisoformat(stamp).tzinfo == timezone.utc
    observed["last_tick"] -= 10 * monitor.TICK_S
    status, _, detections, _ = command.local_scope()
    assert (status, detections) == ("stale", None)
