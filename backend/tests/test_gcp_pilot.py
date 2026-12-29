"""Exercise the real pilot API with signed fixture identities and a CAS rehearsal writer."""
import json
import os
import time
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event, Lock, Thread
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from google.auth import crypt, jwt

from app import gcp_pilot as pilot
from app.gcp_pilot_io import timestamp


@pytest.fixture(scope="module")
def signing_key():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return crypt.RSASigner.from_string(private, key_id="fixture"), public.decode()


@pytest.fixture
def rehearsal(tmp_path, monkeypatch, signing_key):
    signer, public = signing_key
    audience = "https://pilot-rehearsal.example"
    initial = round(time.time(), 3)
    current = [initial]
    monkeypatch.setattr(pilot, "clock", lambda: current[0])

    def certs(url, **_):
        assert url == "https://www.googleapis.com/oauth2/v1/certs"
        return SimpleNamespace(status=200, data=json.dumps({"fixture": public}).encode())

    monkeypatch.setattr(pilot, "GoogleRequest", lambda: certs)
    scopes = [
        {
            "id": f"scope-{n}", "project": f"owned-project-{n}", "asset_id": f"100{n}", "rule_id": f"200{n}",
            "service": "private-admin", "primary_route": "primary", "fallback_route": "fallback",
            "writer_ref": "iac/canary", "policy_revision": "policy-1",
            "authority_ref": f"rehearsal/{n}", "principals": {role: f"{n}{i:02d}" for i, role in enumerate(sorted(pilot.ROLES))},
        }
        for n in range(1, 3)
    ]
    monkeypatch.setenv("GCP_PILOT_REHEARSAL_SCOPES", json.dumps(scopes))
    monkeypatch.setenv("GCP_PILOT_AUDIENCE", audience)
    monkeypatch.setenv("GCP_PILOT_STATE", str(tmp_path / "pilot.sqlite3"))
    monkeypatch.delenv("GCP_PILOT_DSN", raising=False)

    def headers(role, tenant=0, aud=audience, **claims):
        payload = {
            "iss": "https://accounts.google.com", "aud": aud, "iat": int(initial), "exp": int(initial) + 3600,
            "sub": scopes[tenant]["principals"][role], "email": f"{role.replace('_', '-')}@example-test.iam.gserviceaccount.com",
            "email_verified": True,
            **claims,
        }
        return {"Authorization": "Bearer " + jwt.encode(signer, payload).decode()}

    def advance(seconds=1):
        current[0] += seconds

    return SimpleNamespace(headers=headers, advance=advance, now=current, scopes=scopes)


class Canary:
    """Test-owned writer and two readback sources. No cloud calls."""
    def __init__(self):
        self.revision = "rev-1"
        self.public_admin = True
        self.private_route = "primary"
        self.operation = None
        self.primary_healthy = True
        self.fallback_ready = True

    def compare_and_set(self, grant, now):
        assert grant["mode"] == "rehearsal" and grant["expires_at"] >= now
        assert grant["rule_id"] == "2001"
        if self.revision != grant["expected_revision"]:
            return {"kind": "uncertain", "grant_id": grant["id"], "rule_id": grant["rule_id"],
                    "previous_revision": grant["expected_revision"]}
        self.revision = f"rev-{int(self.revision.split('-')[1]) + 1}"
        self.operation = f"op-{self.revision}"
        self.public_admin = grant["result"]["public_admin"]
        self.private_route = grant["result"]["private_route"]
        return {
            "kind": "receipt", "grant_id": grant["id"], "rule_id": grant["rule_id"],
            "previous_revision": grant["expected_revision"], "revision": self.revision, "operation": self.operation,
        }

    def evidence(self, case, now, kind):
        data = {"public_admin": self.public_admin, "private_route": self.private_route} if kind == "policy_read" else {
            "private_healthy": self.fallback_ready if self.private_route == "fallback" else self.primary_healthy,
            "fallback_route": "fallback",
            "fallback_ready": self.fallback_ready,
        }
        return {
            "kind": kind, "proof_id": str(uuid4()), "challenge": case["challenge"], "observed_at": now,
            "revision": self.revision, "operation": self.operation, **data,
            **{key: case[key] for key in ("asset_id", "rule_id", "project", "service")},
        }


def action(client, rehearsal, case, role, data, status=200):
    response = client.post(f"/v1/cases/{case['id']}/events", headers=rehearsal.headers(role), json=data)
    assert response.status_code == status, response.json()
    return response.json()


def open_case(client, rehearsal):
    response = client.post("/v1/cases", headers=rehearsal.headers("requester"))
    assert response.status_code == 201, response.json()
    return response.json()


def attest(client, rehearsal, case, canary):
    for kind in ("policy_read", "health_read"):
        role = "policy_verifier" if kind == "policy_read" else "health_verifier"
        case = action(client, rehearsal, case, role, canary.evidence(case, rehearsal.now[0], kind))
    return case


def authorize(client, rehearsal, case, canary):
    case = attest(client, rehearsal, case, canary)
    event = {"kind": "approve", "revision": canary.revision}
    first = action(client, rehearsal, case, "security", event)
    assert first["status"] == "observing"
    action(client, rehearsal, case, "writer", {"kind": "claim", "revision": canary.revision}, 409)
    return action(client, rehearsal, case, "owner", event)


@pytest.mark.parametrize("continuity_fails", [False, True])
def test_scoped_change_and_independent_verification(rehearsal, continuity_fails):
    canary = Canary()
    with TestClient(pilot.app) as local:
        case = authorize(local, rehearsal, open_case(local, rehearsal), canary)
        change = action(local, rehearsal, case, "writer", {"kind": "claim", "revision": canary.revision})
        assert change["status"] == "applying"
        receipt = canary.compare_and_set(change["grant"], rehearsal.now[0])
        case = action(local, rehearsal, case, "writer", receipt)
        assert case["status"] == "verifying" and not canary.public_admin
        early = canary.evidence(case, rehearsal.now[0], "policy_read")
        action(local, rehearsal, case, "policy_verifier", early, 409)
        canary.primary_healthy = not continuity_fails
        rehearsal.advance(pilot.STABILITY_INTERVAL)
        case = attest(local, rehearsal, case, canary)
        if continuity_fails:
            assert case["status"] == "rollback_available"
            claimed = action(local, rehearsal, case, "writer", {"kind": "claim", "revision": canary.revision})
            assert claimed["grant"]["result"] == {"public_admin": False, "private_route": "fallback"}
            receipt = canary.compare_and_set(claimed["grant"], rehearsal.now[0])
            case = action(local, rehearsal, case, "writer", receipt)
            assert case["status"] == "rollback_verifying"
            rehearsal.advance(pilot.STABILITY_INTERVAL)
            case = attest(local, rehearsal, case, canary)
            assert case["status"] == "rolled_back"
            assert canary.private_route == "fallback" and not canary.public_admin
        else:
            assert case["status"] == "verified"
        data = local.get(f"/v1/cases/{case['id']}", headers=rehearsal.headers("owner")).json()
        assert {row["subject"] for row in data["audit"]} >= set(rehearsal.scopes[0]["principals"].values()) - {
            rehearsal.scopes[0]["principals"]["operator"],
        }


def test_identity_target_and_evidence_boundaries(rehearsal):
    with TestClient(pilot.app) as local:
        assert local.get("/v1/cases").status_code == 401
        assert local.get("/v1/cases", headers=rehearsal.headers("requester", aud="other")).status_code == 401
        assert local.get("/v1/cases", headers=rehearsal.headers("writer", email_verified=False)).status_code == 403
        case = open_case(local, rehearsal)
        assert local.get(f"/v1/cases/{case['id']}", headers=rehearsal.headers("owner", tenant=1)).status_code == 404
        assert local.get("/v1/cases", headers=rehearsal.headers("owner", tenant=1)).json()["cases"] == []
        canary = Canary()
        proof = canary.evidence(case, rehearsal.now[0], "policy_read")
        action(local, rehearsal, case, "writer", proof, 403)
        action(local, rehearsal, case, "policy_verifier", {**proof, "asset_id": "1002"}, 409)
        action(local, rehearsal, case, "policy_verifier", {**proof, "observed_at": rehearsal.now[0] + 1}, 409)
        action(local, rehearsal, case, "policy_verifier", proof)
        action(local, rehearsal, case, "policy_verifier", proof, 409)
        health = canary.evidence(case, rehearsal.now[0], "health_read")
        action(local, rehearsal, case, "health_verifier", {**health, "fallback_route": "unapproved"}, 409)
        action(local, rehearsal, case, "health_verifier", health)
        rehearsal.advance(pilot.PROOF_MAX_AGE + 1)
        action(local, rehearsal, case, "owner", {"kind": "approve", "revision": canary.revision}, 409)


def test_revision_conflict_survives_restart_and_stops_retries(rehearsal):
    canary = Canary()
    with TestClient(pilot.app) as local:
        case = authorize(local, rehearsal, open_case(local, rehearsal), canary)
        claimed = action(local, rehearsal, case, "writer", {"kind": "claim", "revision": canary.revision})
    with TestClient(pilot.app) as restarted:
        action(restarted, rehearsal, case, "writer", {"kind": "claim", "revision": canary.revision}, 409)
        canary.revision = "rev-2"
        uncertain = canary.compare_and_set(claimed["grant"], rehearsal.now[0])
        assert uncertain["kind"] == "uncertain"
        assert action(restarted, rehearsal, case, "writer", uncertain)["status"] == "held"
        assert restarted.post("/v1/cases", headers=rehearsal.headers("requester")).status_code == 409
        assert canary.public_admin


def test_stop_preserves_readback_but_blocks_new_rehearsal_change(rehearsal):
    canary = Canary()
    with TestClient(pilot.app) as local:
        case = authorize(local, rehearsal, open_case(local, rehearsal), canary)
        flow = action(local, rehearsal, case, "writer", {"kind": "claim", "revision": canary.revision})
        receipt = canary.compare_and_set(flow["grant"], rehearsal.now[0])
        assert local.post("/v1/stop", headers=rehearsal.headers("writer")).status_code == 403
        assert local.post("/v1/stop", headers=rehearsal.headers("operator")).json()["stopped"]
        case = action(local, rehearsal, case, "writer", receipt)
        canary.primary_healthy = False
        rehearsal.advance(pilot.STABILITY_INTERVAL)
        case = attest(local, rehearsal, case, canary)
        assert case["status"] == "rollback_available"
        action(local, rehearsal, case, "writer", {"kind": "claim", "revision": canary.revision}, 409)
        assert not canary.public_admin
        detail = local.get(f"/v1/cases/{case['id']}", headers=rehearsal.headers("owner")).json()
        assert detail["stopped"] and any(event["kind"] == "stopped" for event in detail["audit"])


def test_accepted_receipt_reconciles_after_restart(rehearsal):
    canary = Canary()
    with TestClient(pilot.app) as local:
        case = authorize(local, rehearsal, open_case(local, rehearsal), canary)
        operation = action(local, rehearsal, case, "writer", {"kind": "claim", "revision": canary.revision})
        receipt = canary.compare_and_set(operation["grant"], rehearsal.now[0])
    with TestClient(pilot.app) as restarted:
        verified = action(restarted, rehearsal, case, "writer", receipt)
        action(restarted, rehearsal, case, "writer", receipt, 409)
        rehearsal.advance(pilot.STABILITY_INTERVAL)
        proof = canary.evidence(verified, rehearsal.now[0], "policy_read")
        action(restarted, rehearsal, case, "policy_verifier", {**proof, "operation": "unrelated"}, 409)
        assert attest(restarted, rehearsal, verified, canary)["status"] == "verified"


def test_rollback_race_holds_without_overwriting_new_revision(rehearsal):
    canary = Canary()
    with TestClient(pilot.app) as local:
        case = authorize(local, rehearsal, open_case(local, rehearsal), canary)
        claimed = action(local, rehearsal, case, "writer", {"kind": "claim", "revision": canary.revision})
        receipt = canary.compare_and_set(claimed["grant"], rehearsal.now[0])
        case = action(local, rehearsal, case, "writer", receipt)
        canary.primary_healthy = False
        rehearsal.advance(pilot.STABILITY_INTERVAL)
        case = attest(local, rehearsal, case, canary)
        rollback = action(local, rehearsal, case, "writer", {"kind": "claim", "revision": canary.revision})
        canary.revision = "rev-3"
        uncertain = canary.compare_and_set(rollback["grant"], rehearsal.now[0])
        assert uncertain["kind"] == "uncertain"
        assert action(local, rehearsal, case, "writer", uncertain)["status"] == "held"
        assert canary.revision == "rev-3" and canary.private_route == "primary" and not canary.public_admin


def test_disabled_rehearsal(monkeypatch):
    monkeypatch.delenv("GCP_PILOT_REHEARSAL_SCOPES", raising=False)
    with TestClient(pilot.app) as local:
        assert local.get("/v1/cases").status_code == 404


def test_unavailable_fallback_blocks_approval_and_unclaimed_case_can_be_cancelled(rehearsal):
    canary = Canary()
    canary.fallback_ready = False
    with TestClient(pilot.app) as local:
        case = attest(local, rehearsal, open_case(local, rehearsal), canary)
        action(local, rehearsal, case, "security", {"kind": "approve", "revision": canary.revision}, 409)
        cancel = {"kind": "cancel", "reason": "Fallback not ready"}
        action(local, rehearsal, case, "requester", cancel, 403)
        assert action(local, rehearsal, case, "operator", cancel)["status"] == "cancelled"
        assert open_case(local, rehearsal)["id"] != case["id"]


def test_postgres_authorization_is_durable(rehearsal, monkeypatch):
    dsn = os.getenv("DEFENCE_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("Requires an isolated PostgreSQL test database")
    monkeypatch.setenv("GCP_PILOT_DSN", dsn)
    canary = Canary()
    with TestClient(pilot.app) as local:
        case = authorize(local, rehearsal, open_case(local, rehearsal), canary)
    with TestClient(pilot.app) as restarted:
        assert action(restarted, rehearsal, case, "writer", {"kind": "claim", "revision": canary.revision})["status"] == "applying"


@contextmanager
def loopback(handler):
    class Api(BaseHTTPRequestHandler):
        def do_GET(self):
            self.respond()

        def do_POST(self):
            self.respond()

        def do_PATCH(self):
            self.respond()

        def respond(self):
            url = urlsplit(self.path)
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            status, payload = handler(self.command, url.path, parse_qs(url.query), json.loads(raw) if raw else None)
            if status is None:
                self.close_connection = True
                return
            response = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Api) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            worker.join(timeout=5)


class StorageEmulator:
    """Emulates provider CAS, including a loss of the accepted write response."""
    def __init__(self, scope):
        self.body = {"mode": "rehearsal", "stopped": False, "binding": {
            key: scope[key] for key in (
                "id", "project", "asset_id", "rule_id", "service", "writer_ref", "policy_revision",
                "authority_ref", "primary_route", "fallback_route",
            )
        }}
        self.generation = 1
        self.lock = Lock()
        self.pause_write = False
        self.drop_response = False
        self.dispatched = Event()
        self.proceed = Event()
        self.accepted = []

    def handle(self, method, path, params, body):
        if method == "GET":
            assert path == "/storage/v1/b/pilot-fixture/o/canary%2Fintent.json"
            with self.lock:
                if "alt" not in params:
                    return 200, {"generation": str(self.generation)}
                if params.get("ifGenerationMatch") != [str(self.generation)]:
                    return 412, {}
                return 200, self.body
        assert path == "/upload/storage/v1/b/pilot-fixture/o" and params["name"] == ["canary/intent.json"]
        assert params["uploadType"] == ["media"]
        if self.pause_write and not body["stopped"]:
            self.dispatched.set()
            assert self.proceed.wait(5)
        with self.lock:
            if params.get("ifGenerationMatch") != [str(self.generation)]:
                return 412, {}
            self.generation += 1
            self.body = body
            self.accepted.append(body)
            return (None, {}) if self.drop_response else (200, {"generation": str(self.generation)})


class MonitoringEmitter:
    def __init__(self, kind):
        self.kind = kind
        self.series = []

    def publish(self, case, observed, revision, **settings):
        self.series = [{
            "metric": {
                "type": f"custom.googleapis.com/aegis/pilot/{self.kind}",
                "labels": {
                    **{key: case[key] for key in ("scope", "project", "asset_id", "rule_id", "service", "challenge")},
                    "operation": case.get("effect_operation") or "baseline", "revision": revision,
                    **settings.get("labels", {}),
                },
            },
            "resource": {"type": "global", "labels": {"project_id": case["project"]}},
            "points": [{"interval": {"endTime": timestamp(observed)}, "value": {"boolValue": settings["value"]}}],
        }]

    def handle(self, method, path, params, body):
        assert method == "GET" and path.startswith("/v3/projects/") and path.endswith("/timeSeries")
        assert f'aegis/pilot/{self.kind}"' in params["filter"][0]
        for series in self.series:
            series["resource"]["labels"]["project_id"] = path.split("/")[3]
        return 200, {"timeSeries": self.series}


@pytest.fixture
def integrated(rehearsal, monkeypatch):
    storage = StorageEmulator(rehearsal.scopes[0])
    policy = MonitoringEmitter("policy_read")
    health = MonitoringEmitter("health_read")
    with ExitStack() as stack:
        endpoints = {
            "writer_origin": stack.enter_context(loopback(storage.handle)), "bucket": "pilot-fixture",
            "object": "canary/intent.json", "policy_origin": stack.enter_context(loopback(policy.handle)),
            "health_origin": stack.enter_context(loopback(health.handle)),
        }
        monkeypatch.setenv("GCP_PILOT_REHEARSAL_IO", json.dumps({rehearsal.scopes[0]["id"]: endpoints}))
        yield SimpleNamespace(storage=storage, policy=policy, health=health, rehearsal=rehearsal)


def observe_integrated(local, integrated, case, *, public, route, healthy):
    studio = integrated.rehearsal
    revision = str(integrated.storage.generation)
    integrated.policy.publish(case, studio.now[0], revision, value=public, labels={"private_route": route})
    integrated.health.publish(case, studio.now[0], revision, value=healthy, labels={
        "fallback_route": "fallback", "fallback_ready": "true",
    })
    for role in ("policy_verifier", "health_verifier"):
        response = local.post(f"/v1/cases/{case['id']}/observe", headers=studio.headers(role))
        assert response.status_code == 200, response.json()
        case = response.json()
    return case


def claim_integrated(local, integrated):
    studio = integrated.rehearsal
    case = observe_integrated(local, integrated, open_case(local, studio), public=True, route="primary", healthy=True)
    for role in ("security", "owner"):
        action(local, studio, case, role, {"kind": "approve", "revision": "1"})
    return action(local, studio, case, "writer", {"kind": "claim", "revision": "1"})


def dispatch(local, integrated, case):
    return local.post(f"/v1/cases/{case['id']}/execute", headers=integrated.rehearsal.headers("writer"))


@pytest.mark.parametrize("fails_health", [False, True])
def test_integrated_writer_and_readbacks(integrated, fails_health):
    with TestClient(pilot.app) as local:
        case = claim_integrated(local, integrated)
        raw = Canary().evidence(case, integrated.rehearsal.now[0], "policy_read")
        action(local, integrated.rehearsal, case, "policy_verifier", raw, 409)
        response = dispatch(local, integrated, case)
        assert response.status_code == 200, response.text
        case = response.json()
        assert case["status"] == "verifying" and integrated.storage.body["result"]["public_admin"] is False
        integrated.rehearsal.advance(pilot.STABILITY_INTERVAL)
        case = observe_integrated(local, integrated, case, public=False, route="primary", healthy=not fails_health)
        if fails_health:
            assert case["status"] == "rollback_available"
            case = action(local, integrated.rehearsal, case, "writer", {"kind": "claim", "revision": "2"})
            response = dispatch(local, integrated, case)
            assert response.status_code == 200, response.text
            case = response.json()
            assert integrated.storage.body["result"] == {"private_route": "fallback", "public_admin": False}
            integrated.rehearsal.advance(pilot.STABILITY_INTERVAL)
            case = observe_integrated(local, integrated, case, public=False, route="fallback", healthy=True)
        assert case["status"] == ("rolled_back" if fails_health else "verified")


def test_stop_fences_a_dispatch_between_read_and_conditional_write(integrated):
    with TestClient(pilot.app) as local, ThreadPoolExecutor(max_workers=1) as executor:
        case = claim_integrated(local, integrated)
        integrated.storage.pause_write = True
        response = executor.submit(dispatch, local, integrated, case)
        try:
            assert integrated.storage.dispatched.wait(4)
            stop = local.post("/v1/stop", headers=integrated.rehearsal.headers("operator"))
            assert stop.json()["writer_fenced"] is True
        finally:
            integrated.storage.proceed.set()
        assert response.result(timeout=6).json()["status"] == "held"
        assert len(integrated.storage.accepted) == 1 and integrated.storage.body["stopped"]
        assert "result" not in integrated.storage.body


def test_writer_recovers_a_lost_receipt_without_a_second_write(integrated):
    with TestClient(pilot.app) as local:
        case = claim_integrated(local, integrated)
        integrated.storage.drop_response = True
        assert dispatch(local, integrated, case).status_code == 503
    integrated.rehearsal.advance(11)
    with TestClient(pilot.app) as restarted:
        result = dispatch(restarted, integrated, case)
        assert result.status_code == 200, result.text
        assert result.json()["effect_revision"] == "2"
        assert len(integrated.storage.accepted) == 1


def test_unreachable_and_conflicting_readback_remain_unknown(integrated):
    with TestClient(pilot.app) as local:
        case = open_case(local, integrated.rehearsal)
        endpoint = f"/v1/cases/{case['id']}/observe"
        headers = integrated.rehearsal.headers("policy_verifier")
        assert local.post(endpoint, headers=headers).status_code == 503
        integrated.policy.publish(case, integrated.rehearsal.now[0], "1", value=True, labels={"private_route": "primary"})
        integrated.policy.series *= 2
        assert local.post(endpoint, headers=headers).status_code == 503
        assert local.get(f"/v1/cases/{case['id']}", headers=headers).json()["proofs"] == {}


def test_integrated_evidence_sources_cannot_be_bypassed_after_restart(integrated, monkeypatch):
    with TestClient(pilot.app) as local:
        assert open_case(local, integrated.rehearsal)["verification_source"] == "monitoring"
    monkeypatch.delenv("GCP_PILOT_REHEARSAL_IO")
    with pytest.raises(ValueError, match="cannot be removed or rebound"), TestClient(pilot.app):
        pass


def test_integrated_writer_rejects_an_unobserved_generation(integrated):
    with TestClient(pilot.app) as local:
        case = claim_integrated(local, integrated)
        with integrated.storage.lock:
            integrated.storage.generation += 1
        response = dispatch(local, integrated, case)
        assert response.json()["status"] == "held"
        assert integrated.storage.accepted == []


def test_live_origins_are_unavailable_even_if_configured(integrated, monkeypatch):
    config = json.loads(os.environ["GCP_PILOT_REHEARSAL_IO"])
    config[integrated.rehearsal.scopes[0]["id"]]["writer_origin"] = "https://storage.googleapis.com"
    monkeypatch.setenv("GCP_PILOT_REHEARSAL_IO", json.dumps(config))
    with pytest.raises(ValueError, match="loopback"), TestClient(pilot.app):
        pass


def test_stop_preserves_generation_of_an_already_accepted_intent(integrated):
    with TestClient(pilot.app) as local:
        case = claim_integrated(local, integrated)
        integrated.storage.drop_response = True
        assert dispatch(local, integrated, case).status_code == 503
        integrated.storage.drop_response = False
        assert local.post("/v1/stop", headers=integrated.rehearsal.headers("operator")).json()["writer_fenced"]
    assert integrated.storage.generation == 3
    integrated.rehearsal.advance(11)
    with TestClient(pilot.app) as restarted:
        result = dispatch(restarted, integrated, case)
        assert result.status_code == 200, result.text
        assert result.json()["effect_revision"] == "2"
        assert [item["stopped"] for item in integrated.storage.accepted] == [False, True]


def test_integrated_dispatch_with_postgres_ledger(integrated, monkeypatch):
    dsn = os.getenv("GCP_PILOT_IO_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("Requires a separate isolated PostgreSQL database for integrated pilot IO")
    monkeypatch.setenv("GCP_PILOT_DSN", dsn)
    with TestClient(pilot.app) as local:
        case = claim_integrated(local, integrated)
        response = dispatch(local, integrated, case)
        assert response.status_code == 200, response.text
        result = response.json()
    integrated.rehearsal.advance(pilot.STABILITY_INTERVAL)
    with TestClient(pilot.app) as restarted:
        verified = observe_integrated(restarted, integrated, result, public=False, route="primary", healthy=True)
        assert verified["status"] == "verified"


class ComputeEmulator:
    """Dedicated policy fixture with provider-atomic PATCH and effective NIC readback."""
    def __init__(self, scope):
        self.scope = scope
        self.spec = {
            "policy": "dedicated-pilot", "network": "pilot-vpc", "zone": "us-central1-a",
            "instance": "pilot-vm", "nic": "nic0", "target_service_account": "canary@owned-project-1.iam.gserviceaccount.com",
            "priority": 100, "port": 443, "primary_cidr": "10.20.10.0/24", "fallback_cidr": "10.20.11.0/24",
            "rules": [
                {"priority": 100, "direction": "INGRESS", "action": "allow",
                 "targetServiceAccounts": ["canary@owned-project-1.iam.gserviceaccount.com"],
                 "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["443"]}]}},
                {"priority": 2147483647, "direction": "INGRESS", "action": "goto_next",
                 "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "all"}]}},
            ],
        }
        self.network = f"https://www.googleapis.com/compute/v1/projects/{scope['project']}/global/networks/pilot-vpc"
        self.path = f"/compute/v1/projects/{scope['project']}/global/firewallPolicies/dedicated-pilot"
        self.operations = {}
        self.policy = {"name": "dedicated-pilot", "id": scope["rule_id"], "description": f"aegis-rehearsal:{scope['id']}:ready",
                       "rules": deepcopy(self.spec["rules"]), "associations": [{"attachmentTarget": self.network}]}
        self.version = 1
        self.lock = Lock()
        self.drop_response = False
        self.pause_write = False
        self.dispatched = Event()
        self.proceed = Event()
        self.requests = []
        self.effective = True
        self.instance_id = scope["asset_id"]

    @property
    def revision(self):
        return b64encode(f"rev-{self.version}".encode()).decode()

    def writer(self, method, path, params, payload):
        if method == "GET":
            with self.lock:
                if "/operations/" in path:
                    return 200, self.operations[path.rsplit("/", 1)[-1]]
                if path.endswith("/zones/us-central1-a/instances/pilot-vm"):
                    return self.instance()
                assert path == self.path
                return 200, {**deepcopy(self.policy), "fingerprint": self.revision}
        if method != "PATCH" or path != self.path:
            return 405, {}
        if self.pause_write and "rules" in payload:
            self.dispatched.set()
            assert self.proceed.wait(5)
        with self.lock:
            if payload["fingerprint"] != self.revision:
                return 412, {}
            assert payload.keys() in ({"fingerprint", "description"}, {"fingerprint", "description", "rules"})
            self.requests.append(payload)
            self.version += 1
            self.policy.update({key: value for key, value in payload.items() if key != "fingerprint"})
            name = f"operation-{self.version}"
            result = {"name": name, "targetId": self.scope["rule_id"], "clientOperationId": params["requestId"][0], "status": "DONE"}
            self.operations[name] = result
            return (None, {}) if self.drop_response else (200, {**result, "status": "PENDING"})

    def verifier(self, method, path, params, payload):
        assert method == "GET"
        if path == self.path:
            return self.writer(method, path, params, payload)
        if path.endswith("/getEffectiveFirewalls"):
            assert params == {"networkInterface": ["nic0"]}
            return 200, {"firewallPolicys": [{"shortName": "dedicated-pilot", "name": self.scope["rule_id"],
                                             "type": "NETWORK", "rules": self.policy["rules"]}] if self.effective else []}
        assert path.endswith("/zones/us-central1-a/instances/pilot-vm")
        return self.instance()

    def instance(self):
        return 200, {"id": self.instance_id, "networkInterfaces": [{"name": "nic0", "network": self.network}],
                     "serviceAccounts": [{"email": self.spec["target_service_account"]}]}


@pytest.fixture
def compute(rehearsal, monkeypatch):
    compute = ComputeEmulator(rehearsal.scopes[0])
    policy = MonitoringEmitter("policy_read")
    health = MonitoringEmitter("health_read")

    def policy_source(method, path, params, body):
        return policy.handle(method, path, params, body) if path.startswith("/v3/") else compute.verifier(method, path, params, body)

    with ExitStack() as stack:
        config = {"writer_origin": stack.enter_context(loopback(compute.writer)), "firewall": compute.spec,
                  "policy_origin": stack.enter_context(loopback(policy_source)), "health_origin": stack.enter_context(loopback(health.handle))}
        monkeypatch.setenv("GCP_PILOT_REHEARSAL_IO", json.dumps({rehearsal.scopes[0]["id"]: config}))
        yield SimpleNamespace(compute=compute, policy=policy, health=health, rehearsal=rehearsal)


def compute_observe(client, fixture, case, *, route, public, healthy):
    rehearsal = fixture.rehearsal
    fixture.policy.publish(case, rehearsal.now[0], fixture.compute.revision, value=public, labels={"private_route": route})
    fixture.health.publish(case, rehearsal.now[0], fixture.compute.revision, value=healthy,
                           labels={"fallback_route": "fallback", "fallback_ready": "true"})
    for role in ("policy_verifier", "health_verifier"):
        response = client.post(f"/v1/cases/{case['id']}/observe", headers=rehearsal.headers(role))
        assert response.status_code == 200, response.text
        case = response.json()
    return case


def compute_claim(client, fixture):
    rehearsal = fixture.rehearsal
    case = compute_observe(client, fixture, open_case(client, rehearsal), route="primary", public=True, healthy=True)
    for role in ("owner", "security"):
        action(client, rehearsal, case, role, {"kind": "approve", "revision": fixture.compute.revision})
    return action(client, rehearsal, case, "writer", {"kind": "claim", "revision": fixture.compute.revision})


@pytest.mark.parametrize("break_primary", [False, True])
def test_compute_firewall_pipeline_verifies_effective_policy_and_health(compute, break_primary):
    with TestClient(pilot.app) as client:
        case = compute_claim(client, compute)
        outcome = dispatch(client, compute, case)
        assert outcome.status_code == 200, outcome.text
        case = outcome.json()
        assert case["status"] == "verifying"
        compute.rehearsal.advance(pilot.STABILITY_INTERVAL)
        case = compute_observe(client, compute, case, route="primary", public=False, healthy=not break_primary)
        if break_primary:
            case = action(client, compute.rehearsal, case, "writer", {"kind": "claim", "revision": compute.compute.revision})
            response = dispatch(client, compute, case)
            assert response.status_code == 200, response.text
            compute.rehearsal.advance(pilot.STABILITY_INTERVAL)
            case = compute_observe(client, compute, response.json(), route="fallback", public=False, healthy=True)
            assert compute.compute.policy["rules"][0]["match"]["srcIpRanges"] == ["10.20.11.0/24"]
        assert case["status"] == ("rolled_back" if break_primary else "verified")
        assert compute.compute.policy["rules"][1] == compute.compute.spec["rules"][1]
        assert ["0.0.0.0/0"] not in [change["rules"][0]["match"]["srcIpRanges"] for change in compute.compute.requests]


def test_compute_stop_rejects_a_stale_patch_at_the_provider(compute):
    with TestClient(pilot.app) as client, ThreadPoolExecutor(max_workers=1) as pool:
        case = compute_claim(client, compute)
        compute.compute.pause_write = True
        pending = pool.submit(dispatch, client, compute, case)
        try:
            assert compute.compute.dispatched.wait(4)
            stop = client.post("/v1/stop", headers=compute.rehearsal.headers("operator"))
            assert stop.status_code == 200 and stop.json()["writer_fenced"]
        finally:
            compute.compute.proceed.set()
        assert pending.result(timeout=6).json()["status"] == "held"
        assert len(compute.compute.requests) == 1 and "rules" not in compute.compute.requests[0]


def test_compute_lost_reply_reconciles_once_and_monitoring_needs_effective_policy(compute):
    with TestClient(pilot.app) as client:
        case = compute_claim(client, compute)
        compute.compute.drop_response = True
        assert dispatch(client, compute, case).status_code == 503
    compute.rehearsal.advance(11)
    with TestClient(pilot.app) as restarted:
        response = dispatch(restarted, compute, case)
        assert response.status_code == 200, response.text
        assert len(compute.compute.requests) == 1
        case = response.json()
        compute.rehearsal.advance(pilot.STABILITY_INTERVAL)
        compute.policy.publish(case, compute.rehearsal.now[0], compute.compute.revision, value=False, labels={"private_route": "primary"})
        compute.compute.effective = False
        assert restarted.post(f"/v1/cases/{case['id']}/observe", headers=compute.rehearsal.headers("policy_verifier")).status_code == 503
        assert restarted.get(f"/v1/cases/{case['id']}", headers=compute.rehearsal.headers("owner")).json()["status"] == "verifying"


def test_compute_writer_rejects_recreated_vm_even_at_same_policy_revision(compute):
    with TestClient(pilot.app) as client:
        case = compute_claim(client, compute)
        compute.compute.instance_id = "1003"
        assert dispatch(client, compute, case).status_code == 503
        assert compute.compute.requests == []


@pytest.fixture
def google_api(rehearsal, monkeypatch, tmp_path):
    """Exercise live routing and the real HTTP serialization without credentials or external IO."""
    return intercept_google(rehearsal, monkeypatch, tmp_path)


def intercept_google(rehearsal, monkeypatch, tmp_path):
    import httpx
    from app import gcp_live

    scope = rehearsal.scopes[0]
    model = ComputeEmulator(scope)
    model.policy["description"] = "aegis-live:scope-1:ready"
    model.duplicate = False
    model.unlabeled = False
    model.redirect = False
    policy, health = MonitoringEmitter("policy_read"), MonitoringEmitter("health_read")
    accounts = {role: f"pilot-{role}@{scope['project']}.iam.gserviceaccount.com"
                for role in ("writer", "policy", "health")}
    start = int(rehearsal.now[0])
    enrollment = {"scope": scope, "audience": "https://pilot-rehearsal.example", "project_number": "123456",
                  "firewall": model.spec, "accounts": accounts, "window": [start, start + 180]}
    path = tmp_path / "enroll.json"
    path.write_text(json.dumps(enrollment))
    monkeypatch.delenv("GCP_PILOT_REHEARSAL_SCOPES")
    monkeypatch.setenv("GCP_PILOT_LIVE_FILE", str(path))
    monkeypatch.setenv("GCP_PILOT_LIVE_PROJECT", scope["project"])

    def credential(account, role, source=None):
        assert account == accounts[role]
        return SimpleNamespace(valid=True, token=role)

    def handle(request):
        url = request.url
        assert url.scheme == "https"
        role = request.headers["authorization"].split()[1]
        params = parse_qs(url.query.decode())
        args = (request.method, url.path, params, json.loads(request.content) if request.content else None)
        if url.host == "cloudresourcemanager.googleapis.com":
            assert role == "writer" and request.method == "GET" and url.path == "/v3/projects/123456"
            return httpx.Response(200, json={"name": "projects/123456", "projectId": scope["project"],
                "state": "ACTIVE", "labels": {} if model.unlabeled else {"emberwatch-sandbox": "true"}})
        if url.host == "monitoring.googleapis.com":
            assert role in ("policy", "health")
            status, data = (policy if role == "policy" else health).handle(*args)
        else:
            assert url.host == "compute.googleapis.com"
            if role == "policy":
                status, data = model.verifier(*args)
            else:
                assert role == "writer"
                if model.redirect:
                    return httpx.Response(307, headers={"Location": "https://untrusted.invalid/"})
                if url.path.endswith("/aggregated/instances"):
                    instances = [model.instance()[1]]
                    if model.duplicate:
                        instances.append({**instances[0], "id": "12345"})
                    return httpx.Response(200, json={"items": {"zones/us-central1-a": {"instances": instances}}})
                status, data = model.writer(*args)
        if not status:
            raise httpx.ReadTimeout("lost response")
        return httpx.Response(status, json=data)

    client_type = httpx.Client
    monkeypatch.setattr(gcp_live, "credentials", credential)
    monkeypatch.setattr(gcp_live, "httpx", SimpleNamespace(
        HTTPError=httpx.HTTPError, Client=lambda **kw: client_type(transport=httpx.MockTransport(handle), **kw)))
    return SimpleNamespace(compute=model, rehearsal=rehearsal, policy=policy, health=health,
                           enrollment=enrollment, path=path)


def live_claim(client, f):
    r = f.rehearsal
    case = compute_observe(client, f, open_case(client, r), route="primary", public=True, healthy=True)
    assert case["mode"] == "live" and case["review"]["firewall"] == f.compute.spec
    approval = {"kind": "approve", "revision": f.compute.revision}
    action(client, r, case, "owner", approval, 409)
    approval["confirm_project"] = case["project"]
    action(client, r, case, "requester", approval, 403)
    action(client, r, case, "owner", approval)
    claim = {**approval, "kind": "claim"}
    action(client, r, case, "writer", claim, 409)
    action(client, r, case, "security", approval)
    return action(client, r, case, "writer", claim)


@pytest.mark.parametrize("unhealthy", [False, True])
def test_live_google_transport_and_private_compensation(google_api, unhealthy):
    f = google_api
    r = f.rehearsal
    with TestClient(pilot.app) as client:
        case = live_claim(client, f)
        case = dispatch(client, f, case).json()
        assert case["status"] == "verifying"
        r.advance(31)
        case = compute_observe(client, f, case, route="primary", public=False, healthy=not unhealthy)
        if unhealthy:
            assert case["status"] == "rollback_available"
            case = action(client, r, case, "writer", {"kind": "claim", "revision": f.compute.revision,
                                                      "confirm_project": case["project"]})
            case = dispatch(client, f, case).json()
            assert case["status"] == "rollback_verifying"
            r.advance(31)
            case = compute_observe(client, f, case, route="fallback", public=False, healthy=True)
        assert case["status"] == ("rolled_back" if unhealthy else "verified")
        assert len(f.compute.requests) == 1 + unhealthy
        assert f.compute.policy["rules"][0]["match"]["srcIpRanges"] == [
            f.compute.spec["fallback_cidr" if unhealthy else "primary_cidr"]]
        assert f.compute.policy["rules"][1:] == f.compute.spec["rules"][1:]
        record = client.get("/v1/cases/" + case["id"], headers=r.headers("owner")).json()
        assert sum(a["kind"] == "approve" for a in record["audit"]) == 2


@pytest.mark.parametrize("failure", ["duplicate", "redirect", "stale", "expired", "stop", "unlabeled"])
def test_live_dispatch_fails_closed(google_api, failure):
    f = google_api
    with TestClient(pilot.app) as client:
        case = live_claim(client, f)
        if failure == "stale":
            f.compute.version += 1
        elif failure == "expired":
            f.rehearsal.advance(121)
        elif failure == "stop":
            response = client.post("/v1/stop", headers=f.rehearsal.headers("operator"))
            assert response.json()["writer_fenced"]
            assert f.compute.policy["description"].endswith(":stopped")
        else:
            setattr(f.compute, failure, True)
        response = dispatch(client, f, case)
        if failure == "stale":
            assert response.json()["status"] == "held"
        else:
            assert response.status_code == (409 if failure in ("expired", "stop") else 503)
        assert not any("rules" in change for change in f.compute.requests)


def test_live_enrollment_cannot_be_rebound(google_api, monkeypatch):
    f = google_api
    with TestClient(pilot.app) as client:
        open_case(client, f.rehearsal)
    f.enrollment["firewall"]["port"] = 80
    f.enrollment["firewall"]["rules"][0]["match"]["layer4Configs"][0]["ports"] = ["80"]
    f.path.write_text(json.dumps(f.enrollment))
    with pytest.raises(ValueError, match="rebound"), TestClient(pilot.app):
        pass
    monkeypatch.setenv("GCP_PILOT_LIVE_PROJECT", "wrong-project")
    with pytest.raises(ValueError, match="project confirmation"), TestClient(pilot.app):
        pass


def test_live_preflight_read_only_and_window(google_api):
    f = google_api
    with TestClient(pilot.app) as client:
        assert client.get("/v1/preflight", headers=f.rehearsal.headers("owner")).status_code == 403
        headers = f.rehearsal.headers("operator")
        assert client.get("/v1/preflight", headers=headers).json()["revision"] == f.compute.revision
        f.compute.unlabeled = True
        assert client.get("/v1/preflight", headers=headers).status_code == 503
        f.compute.unlabeled = False
        f.rehearsal.advance(181)

        assert not client.get("/v1/preflight", headers=f.rehearsal.headers("operator")).json()["window_open"]
        assert client.post("/v1/cases", headers=f.rehearsal.headers("requester")).status_code == 409
        assert not f.compute.requests


def test_live_concurrent_stop_and_restart(google_api):
    f = google_api
    with TestClient(pilot.app) as client, ThreadPoolExecutor(max_workers=1) as pool:
        case = live_claim(client, f)
        f.compute.pause_write = True
        pending = pool.submit(dispatch, client, f, case)
        try:
            assert f.compute.dispatched.wait(4)
            assert client.post("/v1/stop", headers=f.rehearsal.headers("operator")).json()["writer_fenced"]
        finally:
            f.compute.proceed.set()
        assert pending.result(timeout=6).json()["status"] == "held"
        assert len(f.compute.requests) == 1 and "rules" not in f.compute.requests[0]
    with TestClient(pilot.app) as restarted:
        assert restarted.get("/v1/preflight", headers=f.rehearsal.headers("operator")).status_code == 409


def test_live_lost_response_read_only_reconciliation(google_api):
    f = google_api
    with TestClient(pilot.app) as client:
        case = live_claim(client, f)
        f.compute.drop_response = True
        assert dispatch(client, f, case).status_code == 503
    with TestClient(pilot.app) as restarted:
        f.rehearsal.advance(11)
        assert dispatch(restarted, f, case).json()["status"] == "verifying"
        assert len(f.compute.requests) == 1
