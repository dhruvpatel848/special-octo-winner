"""Isolated payload contract tests. No credentials or vendor services required."""
import secrets

import pytest

from app.access import User, access, digest
from app.db import Alert, session_scope
from app.feeds import Feed

BASE = "/api/integrations/feeds"
ENDPOINT = "/api/ingest/alerts"


@pytest.mark.parametrize("kind,payload,score", [
    ("Splunk", {"sid": "a", "search_name": "Check", "result": {"severity": "high", "confidence": "0.8"}}, 0.8),
    ("Elastic Security", {"kibana.alert.uuid": "a", "kibana.alert.rule.name": "Check", "kibana.alert.severity": "high"}, None),
    ("Wazuh", {"id": "a", "rule": {"id": 1, "level": 12, "description": "Check", "mitre": {"id": ["T1000"]}}}, None),
    ("Microsoft Defender", {"id": "a", "title": "Check", "severity": "high", "detectorId": "b"}, None),
    ("Microsoft Sentinel", {"object": {"name": "a", "properties": {"title": "Check", "severity": "High"}}}, None),
    ("Cortex XSOAR", {"id": 1, "name": "Check", "type": "incident", "severity": 3}, None),
    ("AWS Security Hub", {"ProductArn": "arn", "Id": "a", "Title": "Check", "GeneratorId": "b",
                         "Severity": {"Label": "HIGH"}, "Confidence": 76}, 0.76),
    ("SOAR", {"event_id": "a", "title": "Check", "severity": "high", "rule": "b", "confidence": 0.5}, 0.5),
])
def test_alert_formats(client, monkeypatch, kind, payload, score):
    admin = secrets.token_urlsafe(32)
    monkeypatch.setattr(access, "users", {"admin": User("admin", "admin", digest(admin))})
    monkeypatch.setattr(access, "production", True)
    monkeypatch.setattr(access, "passwords", False)
    monkeypatch.setattr(access, "origin", "http://testserver")
    client.cookies.clear()
    auth = {"Authorization": "Bearer " + admin}
    name = "Feed " + secrets.token_hex(5)
    assert kind in client.get(BASE + "/formats", headers=auth).json()
    preview = client.post(BASE + "/preview", params={"kind": kind}, headers=auth, json=payload)
    assert preview.status_code == 200, preview.text
    assert preview.json()["confidence"] == score
    source = client.post(BASE, headers=auth, json={"kind": kind, "name": name}).json()
    headers = {"Authorization": "Bearer " + source["token"]}
    try:
        assert client.post(ENDPOINT, headers=headers, json={}).status_code == 422
        assert client.post(ENDPOINT, headers=headers, json={"ping": True}).json() == {"ok": True}
        result = client.post(ENDPOINT, headers=headers, json=payload).json()
        assert result["duplicate"] is False
        assert client.post(ENDPOINT, headers=headers, json=payload).json()["duplicate"]
        with session_scope() as db:
            alert = db.get(Alert, result["id"])
            assert (alert.title, alert.severity, alert.status) == ("Check", "high", "new")
            if score is None:
                assert alert.evidence["confidence_reported"] is False
            assert db.get(Feed, source["id"]).count == 1
        client.post(BASE + "/" + source["id"] + "/disable?revision=1", headers=auth)
        assert client.post(ENDPOINT, headers=headers, json=payload).status_code == 401
    finally:
        with session_scope() as db:
            db.query(Alert).filter_by(source=f"{kind} · {name}").delete()
            db.query(Feed).filter_by(id=source["id"]).delete()
