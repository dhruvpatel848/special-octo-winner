"""Case reporting through real workspace routes, with intercepted Google APIs."""
from types import SimpleNamespace

import pytest

from app import enforcement
from test_enforcement import (
    BASE, exercise, google_api, provider, rehearsal, resources, setup, signing_key,
)


@pytest.fixture
def report(client, setup, monkeypatch):
    actors, _, cloud = setup
    monkeypatch.setattr(enforcement, "time", SimpleNamespace(time=lambda: cloud.rehearsal.now[0]))

    def read(user="admin", expected=200):
        response = client.get(BASE + "/outcomes", headers=actors[user])
        assert response.status_code == expected, response.text
        assert "PRIVATE KEY" not in response.text
        assert "actor" not in response.text
        return response.json()
    return read


def test_report_recovery(client, setup, report):
    cloud = setup[2]
    advance = cloud.rehearsal.advance
    assert report()["median_handoffs"] is None
    for principal in ("ops", "owner", "security", "other"):
        report(principal, 403)
    step, observe, _ = exercise(client, setup)
    advance(2)
    step("security", "approve")
    assert report()["decisions"] == 0
    assert report()["median_decision_seconds"] is None
    advance(8)
    step("owner", "approve")
    advance(2)
    step("owner", "approve")
    case = step("ops", "execute")
    advance(31)
    observe(case, False, False)
    advance(4)
    case = step("ops", "recover")
    assert report()["median_recovery_seconds"] is None
    advance(31)
    observe(case, False, True, "fallback")
    result = report()
    assert result["total"] == result["decisions"] == result["rolled_back"] == 1
    assert result["verified"] == result["held"] == result["rejected"] == 0
    assert result["median_decision_seconds"] == 10
    assert result["median_recovery_seconds"] == 35
    assert result["median_handoffs"] == 3
    assert result["cases"] == [dict(id=case["id"], scope=case["scope"],
                                     opened_at=case["created_at"], status="rolled_back",
                                     decision_seconds=10, recovery_seconds=35, handoffs=3)]


def test_report_denial_and_global_stop(client, setup, report):
    step, _, call = exercise(client, setup)
    step("owner", "reject", reason="Withdraw this change")
    step("ops", "request")
    call("admin", "/stop", dict(confirm="STOP", reason="Test halt"))
    result = report()
    assert result["total"] == 2 and result["rejected"] == 1
    assert result["median_handoffs"] == 1
    assert result["decisions"] == 0 and result["median_decision_seconds"] is None
    assert not setup[2].compute.requests


def test_verified_change_is_not_rollback(client, setup, report):
    step, observe, _ = exercise(client, setup, dual=False)
    step("security", "approve")
    case = step("ops", "execute")
    setup[2].rehearsal.advance(31)
    observe(case, False, True)
    result = report()
    assert result["verified"] == 1 and result["rolled_back"] == 0
    assert result["median_recovery_seconds"] is None
    assert result["median_decision_seconds"] == 0
    with enforcement.storage().transaction() as db:
        db.execute("UPDATE gcp_pilot_case SET status='held'")
    report(expected=409)


def test_report_checks_signed_history(client, setup, report):
    exercise(client, setup)
    with enforcement.storage().transaction() as db:
        db.execute("DROP TRIGGER prevent_journal_UPDATE")
        db.execute("UPDATE journal SET actor='unexpected' WHERE event='opened'")
    report(expected=409)


def test_summary_includes_older_cases_and_ignores_clock_regression(report, setup):
    advance = setup[2].rehearsal.advance
    with enforcement.storage().transaction() as db:
        db.execute("INSERT INTO gcp_pilot_scope(id,target,binding) VALUES('a','b','{}')")
        for i in range(51):
            cid = str(i)
            status = "held" if i == 0 else "authorized"
            db.execute("INSERT INTO gcp_pilot_case VALUES(?, 'a', ?, ?, '{}')",
                       (cid, status, setup[2].rehearsal.now[0]))
            enforcement.record(db, "a", "ops", "opened", {"case": cid})
            advance(-1 if i == 50 else i)
            enforcement.record(db, "a", "owner", "approve", {"case": cid, "status": "authorized"})
            if status == "held":
                enforcement.record(db, "a", "ops", "uncertain", {"case": cid, "status": status})
    result = report()
    assert result["held"] == 1
    assert result["total"] == result["decisions"] == 51
    assert len(result["cases"]) == 50
    assert result["cases"][0]["id"] == "50"
    assert result["cases"][0]["decision_seconds"] is None
    assert result["median_decision_seconds"] == 24.5

def test_matched_reviews_require_admin_and_unique_final_decision(client, setup):
    from datetime import timedelta
    from app.db import Approval, PilotBaseline, session_scope, utcnow
    actors = setup[0]
    url = BASE + "/pilot"
    rid = "FIX-" + "a"*20
    prior = dict(review_id=rid, seconds=120, source="manual", complete_before=True, complete_after=False)
    admin = actors["admin"]
    for role in ("ops","security"):
        assert client.get(url, headers=actors[role]).status_code == 403
        assert client.post(url, headers=actors[role], json=prior).status_code == 403
    assert client.post(url, headers=admin, json=prior).status_code == 404
    now = utcnow()
    try:
        with session_scope() as db:
            db.add(Approval(id=rid,kind="asset_fix",title="Timed review",description="",
                            created_at=now, status="pending"))
        assert client.post(url, headers=admin, json=prior).status_code == 404
        with session_scope() as db:
            row=db.get(Approval,rid)
            row.status="rejected"
            row.decided_at=now+timedelta(seconds=90)
        assert client.post(url,headers=admin,json={**prior,"seconds":0}).status_code == 422
        assert client.post(url,headers=admin,json=prior).status_code == 200
        assert client.post(url,headers=admin,json=prior).status_code == 409
        result=client.get(url,headers=admin).json()
        assert result["groups"] == [dict(source="manual",count=1,baseline=120,measured=90,
                                        change_pct=25,complete_before=1,complete_after=0)]
    finally:
        with session_scope() as db:
            db.query(PilotBaseline).filter_by(review_id=rid).delete()
            db.query(Approval).filter_by(id=rid).delete()
