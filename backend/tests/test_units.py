"""Unit tests: synthetic data, policy engine, detection, graph, factory validation + sandbox."""
import json


def test_seed_counts(client):
    r = client.post("/api/demo/reset").json()
    c = r["counts"]
    assert c["assets"] == 30 and c["known_assets"] == 28
    assert 40 <= c["dependencies"] <= 50
    assert c["telemetry"] == 500 and c["vulnerabilities"] == 25 and c["alerts"] == 15
    assert c["patches"] == 20 and c["backups"] == 10


def test_asset_mix(client):
    from app.db import Asset, session_scope
    with session_scope() as s:
        cats = {}
        for a in s.query(Asset).all():
            key = "unknown" if a.id.startswith("unk-") else a.category
            cats[key] = cats.get(key, 0) + 1
    assert cats == {"server": 10, "cloud": 5, "network": 5, "ot": 5, "identity": 3, "unknown": 2}
    assert len(client.get("/api/assets").json()) == 28


def test_policy_engine():
    from app import policy
    assert policy.evaluate({"type": "isolate", "asset_id": "srv-web-01", "service": "portal", "confidence": 0.9, "sources": 3})["decision"] == "allow"
    assert policy.evaluate({"type": "isolate", "asset_id": "srv-db-01", "service": "db", "confidence": 0.9, "sources": 3})["decision"] == "require_approval"
    d = policy.evaluate({"type": "shutdown", "asset_id": "ot-plc-line2", "confidence": 0.99, "sources": 3})
    assert d["decision"] == "deny" and "POL-003" in d["policies"]
    assert policy.evaluate({"type": "isolate", "asset_id": "unk-ot-hmi", "confidence": 0.9, "sources": 2})["decision"] == "recommend_only"
    assert policy.evaluate({"type": "isolate", "asset_id": "srv-web-01", "confidence": 0.4, "sources": 1})["decision"] == "deny"
    assert policy.evaluate({"type": "activate_agent", "permissions": ["network:egress"]})["decision"] == "deny"
    assert policy.evaluate({"type": "modify_policy"})["decision"] == "deny"


def test_locked_policy_cannot_be_disabled(client):
    r = client.post("/api/policies/POL-003", json={"enabled": False})
    assert r.status_code == 403


def test_detection_correlates_attack_chain(client):
    client.post("/api/demo/reset")
    from app.detection import run_detection
    res = run_detection()
    assert "srv-web-01" in res["compromised_hosts"]
    assert "srv-db-01" in res["data_impact"]
    assert res["attacker_ips"] == ["203.0.113.66"]
    assert res["accounts"] == ["svc-payments"]
    web = next(f for f in res["findings"] if f["asset_id"] == "srv-web-01")
    assert web["confidence"] >= 0.7 and len(web["sources"]) >= 2


def test_graph_impact_and_recovery_order():
    from app.graphsvc import business_impact, recovery_sequence
    imp = business_impact(["srv-db-01"])
    assert any(s["id"] == "bs-payments" for s in imp["services"])
    order = [x["asset_id"] for x in recovery_sequence("bs-payments")]
    assert order.index("srv-ad-01") < order.index("srv-db-01") < order.index("srv-app-01") < order.index("srv-web-01")


def test_factory_static_validation_rejects_unsafe():
    from app.agents import factory as f
    code = f.TEMPLATE.format(spec_id="S", generator="t", version="1.0.0", fields=json.dumps(f.OUTPUT_FIELDS),
                             keymap=json.dumps(f.KEYMAP), ops=json.dumps(f.OPS))
    assert f.static_validate(code)["passed"]
    bad = f.static_validate(f.UNSAFE_PREFIX + code)
    assert not bad["passed"]
    assert any("socket" in i for i in bad["issues"]) and any("escalation" in i for i in bad["issues"])
    assert not f.static_validate("import os\nAGENT_NAME='x'\nPERMISSIONS=[]\nOUTPUT_FIELDS=[]\ndef parse(r):\n    return os.system('x')")["passed"]


def test_factory_sandbox_runs_tests_and_blocks_egress():
    from app.agents import factory as f
    from app.db import TelemetryEvent, session_scope
    with session_scope() as s:
        samples = [e.raw for e in s.query(TelemetryEvent).filter(TelemetryEvent.parsed.is_(False)).limit(9)]
    fx = f.build_fixtures(samples)
    code = f.TEMPLATE.format(spec_id="S", generator="t", version="1.0.0", fields=json.dumps(f.OUTPUT_FIELDS),
                             keymap=json.dumps(f.KEYMAP), ops=json.dumps(f.OPS))
    res = f.run_in_sandbox(code, {"fixtures": fx}, "test")
    assert res["canary"]["network_egress_blocked"] and res["canary"]["filesystem_blocked"]
    assert all(t["passed"] for t in res["tests"]) and len(res["tests"]) == len(fx)
    # runtime guard catches code that slipped past static checks
    sneaky = code + "\nimport socket\n"
    res2 = f.run_in_sandbox(sneaky, {"fixtures": fx[:1]}, "test")
    assert res2.get("load_error") and res2["violations"]


def test_sandbox_isolation_is_enforced(client):
    client.post("/api/demo/reset")
    from app.sandbox import sandbox
    assert sandbox.transaction("portal")[0] == 200
    sandbox.isolate("portal", True)
    assert sandbox.verify_isolation("portal")["verified"]
    assert sandbox.transaction("portal")[0] == 403
    sandbox.isolate("portal", False)
    assert sandbox.transaction("portal")[0] == 200
