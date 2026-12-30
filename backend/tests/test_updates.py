import json
import secrets
import socket
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from app import updates
from app.access import User, access, digest


URL = "/api/integrations/updates"
CHECK = dict(action="check", revision=1, preview=True)
STATE = dict(online=True, checked_preview=False, current="v1", available="v2", rollback=None, checked=10,
             revision=2, schedule=dict(enabled=False, hour=2, minute=15, preview=False),
             job=dict(action="scheduled", status="succeeded", message="Done", at=10),
             history=[dict(actor="admin", action="check", status="succeeded", message="Checked", at=10)])


@pytest.fixture
def api(client, monkeypatch):
    client.cookies.clear()
    roles = {"admin": "admin", "oidc:admin": "admin", "ops": "operator", "review": "approver"}
    keys = {name: secrets.token_urlsafe(32) for name in roles}
    monkeypatch.setattr(access, "users", {n: User(n, role, digest(keys[n])) for n, role in roles.items()})
    monkeypatch.setattr(access, "production", True)
    monkeypatch.setattr(access, "passwords", False)
    monkeypatch.setattr(access, "origin", "http://testserver")
    monkeypatch.setenv("EMBER_GCP_DISPATCH", "off")

    def call(body=None, actor="admin"):
        headers = {"Authorization": "Bearer " + keys[actor]} if actor else {}
        return client.request("GET" if body is None else "POST", URL, headers=headers, json=body)
    return call


def test_access_boundaries(api, monkeypatch):
    monkeypatch.setattr(updates, "_exchange", lambda *_: pytest.fail("Unexpected host connection"))
    for body in (None, CHECK):
        assert api(body, None).status_code == 401
        for actor in ("ops", "review", "oidc:admin"):
            assert api(body, actor).status_code == 403
    monkeypatch.setenv("EMBER_GCP_DISPATCH", "authorized-sandbox")
    assert api(CHECK).status_code == 409
    monkeypatch.setenv("EMBER_GCP_DISPATCH", "off")
    with monkeypatch.context() as scoped:
        scoped.setattr(updates.enforcement.resource_access, "resolve", lambda *_: ("admin", dict(remediation=[], approvals=[])))
        assert api(CHECK).status_code == 403
    monkeypatch.setattr(access, "production", False)
    assert api(CHECK).status_code == 403


def test_command_schema_and_redaction(api, monkeypatch):
    calls = []
    def exchange(command):
        calls.append(command)
        return {**STATE, "password": "sensitive"}
    monkeypatch.setattr(updates, "_exchange", exchange)
    timer = dict(action="schedule", revision=1, enabled=True, hour=23, minute=59, preview=True)
    change = dict(action="upgrade", target="v2", revision=1)
    for invalid in (dict(CHECK, actor="sensitive"), dict(CHECK, revision=-1), dict(CHECK, revision=True),
                    dict(CHECK, action="execute"), dict(timer, minute=60), dict(timer, hour=24),
                    dict(timer, enabled="1"), dict(change, target="../unsafe"), dict(change, url="sensitive")):
        result = api(invalid)
        assert result.status_code == 422 and "sensitive" not in result.text
    assert not calls
    for command in (None, CHECK, timer, change, dict(change, action="rollback")):
        result = api(command)
        assert result.status_code == 200 and result.json() == STATE
        assert calls.pop() == dict(command or {"action": "status"}, actor="admin")
        assert result.headers["cache-control"] == "no-store"
    monkeypatch.setattr(updates, "_exchange", lambda _: {"error": "Stale revision"})
    assert api(change).status_code == 409


def test_unavailable_and_malformed(api, monkeypatch):
    monkeypatch.setattr(updates, "SOCKET_PATH", "/nonexistent/emberwatch-test.sock")
    assert api().json() == {"online": False}
    assert api(CHECK).status_code == 503
    monkeypatch.setattr(updates, "_exchange", lambda _: {"secret": "invalid"})
    assert api().json() == {"online": False}
    assert api(CHECK).status_code == 503


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="Linux host manager")
def test_local_transport(api, monkeypatch):
    with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as listener:
        path = str(Path(directory) / "control")
        listener.bind(path)
        listener.listen()
        listener.settimeout(5)
        monkeypatch.setattr(updates, "SOCKET_PATH", path)

        def serve(payload):
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(5)
                with peer.makefile("rb") as stream:
                    assert json.loads(stream.readline(1024)) == dict(CHECK, actor="admin")
                    peer.sendall(payload)

        with ThreadPoolExecutor(1) as pool:
            for payload, expected in ((json.dumps(STATE).encode()+b"\n", 200),
                                      (b"{}" ,503), (b" " * updates.MAX_FRAME, 503)):
                server = pool.submit(serve, payload)
                response = api(CHECK)
                server.result(timeout=5)
                assert response.status_code == expected
