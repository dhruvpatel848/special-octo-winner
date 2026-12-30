"""HTTP route, encrypted config and ledger through an intercepted ServiceNow Table API."""
import json
import secrets
from urllib.parse import parse_qs, urlsplit

from app import case_tickets as tickets
from test_enforcement import (BASE, exercise, google_api, provider, rehearsal, resources, setup,
                              signing_key)


def test_ticket_exchange(client, setup, monkeypatch):
    tickets.migrate()
    tickets.migrate()
    actors, body, _ = setup
    step, _, call = exercise(client, setup)
    monkeypatch.setattr(tickets.console, "dispatch_enabled", lambda: False)
    field = "u_emberwatch_status"
    config = dict(url="https://test.service-now.com", token=secrets.token_urlsafe(32), field=field)
    row = {"number": body["ticket"], "sys_id": "f" * 32, "state": "-5", field: ""}
    writes = []
    mode = "deny"

    def exchange(url, method, headers, data, timeout):
        assert headers["Authorization"] == "Bearer " + config["token"]
        assert url.startswith(config["url"] + "/api/now/table/change_request")
        params = parse_qs(urlsplit(url).query)
        if mode == "deny":
            raise tickets.ConnectionFailure(config["token"])
        if method == "PATCH":
            assert urlsplit(url).path.endswith("/" + row["sys_id"])
            patch = json.loads(data)
            assert set(patch) == {field}
            writes.append(patch[field])
            if mode != "ignore":
                row.update(patch)
            if mode == "lost":
                raise TimeoutError()
            return {"result": {"sys_id": row["sys_id"]}}
        assert method == "GET"
        if params["sysparm_limit"] == ["1"]:
            return {"result": []}
        assert params["sysparm_query"] == ["number=" + body["ticket"]]
        return {"result": [row.copy()] * (2 if mode == "ambiguous" else 1)}

    monkeypatch.setattr(tickets, "exchange", exchange)

    def read(name="admin"):
        res = client.get(BASE + "/tickets", headers=actors[name])
        assert res.status_code == 200 and config["token"] not in res.text
        return res.json()

    call("ops", "/tickets/config", config, 403)
    call("admin", "/tickets/config", dict(config, field="state"), 422)
    call("admin", "/tickets/config", dict(config, url=config["url"] + ".invalid"), 422)
    assert config["token"] not in str(call("admin", "/tickets/config", config, 502))
    assert not read()["configured"]
    mode = "ok"
    call("admin", "/tickets/config", config)
    assert config["token"].encode() not in tickets.console.storage().path.read_bytes()
    assert read()["url"] == config["url"] and not read("ops")["url"]
    case = client.get(BASE, headers=actors["admin"]).json()["scopes"][0]["case"]
    sync = dict(url=config["url"], field=field, scope=body["scope"], case_id=case["id"])
    call("ops", "/tickets/sync", sync, 403)
    call("admin", "/tickets/sync", dict(sync, case_id="a"*36), 409)
    call("admin", "/tickets/sync", dict(sync, url="https://other.service-now.com"), 409)
    mode = "ambiguous"
    call("admin", "/tickets/sync", sync, 409)
    assert not writes
    mode = "lost"
    call("admin", "/tickets/sync", sync, 502)
    assert not read()["items"]
    mode = "ok"
    call("admin", "/tickets/sync", sync)
    assert writes == [case["id"] + " " + case["status"]]
    assert read("ops")["items"][0]["external_state"] == "-5"
    assert not read("other")["items"]
    row["state"] = "3"
    call("admin", "/tickets/sync", sync)
    assert len(writes) == 1 and read()["items"][0]["external_state"] == "3"
    assert client.get(BASE, headers=actors["admin"]).json()["scopes"][0]["case"] == case
    step("owner", "reject", reason="Review withdrawn")
    mode = "ignore"
    call("admin", "/tickets/sync", sync, 502)
    assert read()["items"][0]["status"] == case["status"]
    mode = "ok"
    call("admin", "/tickets/sync", sync)
    assert read()["items"][0]["status"] == "cancelled"
    call("ops", "/tickets/disconnect", {}, 403)
    call("admin", "/tickets/disconnect", {})
    assert not read()["configured"] and not read()["items"]
    call("admin", "/tickets/sync", sync, 409)
    events = client.get(BASE + "/audit", headers=actors["admin"]).json()["events"]
    assert {"ticket_synced", "ticket_unconfirmed", "ticket_disconnected"} <= {e["event"] for e in events}
    assert config["token"] not in str(events)
