"""GCP JSON API protocol for a fenced IaC handoff and independent readback.

The reachable transport is loopback only. It cannot send a cloud write.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit
from uuid import NAMESPACE_URL, uuid5

import httpx


class Unavailable(Exception):
    """The current provider state is unavailable or a write outcome is unknown."""


class Conflict(Exception):
    """A provider generation precondition did not hold."""


def epoch(value):
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is not None:
            return stamp.timestamp()
    except (AttributeError, ValueError, OverflowError):
        pass
    raise Unavailable("Invalid monitoring sample timestamp")


def timestamp(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat().replace("+00:00", "Z")


def generation(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,31}", value):
        raise Unavailable("Invalid object generation")
    return value


class RehearsalTransport:
    def __init__(self, origin: str):
        parsed = urlsplit(origin)
        if (parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or not parsed.port
                or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment):
            raise ValueError("GCP pilot IO accepts only explicit loopback origins")
        self.origin = f"http://127.0.0.1:{parsed.port}"

    def request(self, method, path, **kwargs):
        try:
            with httpx.Client(timeout=3, follow_redirects=False, trust_env=False) as client:
                response = client.request(method, self.origin + path, **kwargs)
                if response.status_code == 412:
                    raise Conflict("Provider generation changed")
                response.raise_for_status()
                document = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise Unavailable("GCP rehearsal transport did not return a usable result") from exc
        if not isinstance(document, dict):
            raise Unavailable("Invalid rehearsal response")
        return document


class IntentWriter:
    """A preprovisioned Cloud Storage object is the IaC intent and stop fence."""
    def __init__(self, transport, bucket, name):
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", bucket):
            raise ValueError("Invalid dedicated pilot bucket name")
        if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_/-]{0,179}\.json", name):
            raise ValueError("Invalid dedicated pilot object name")
        self.transport = transport
        self.bucket = bucket
        self.name = name
        self.object_path = f"/storage/v1/b/{bucket}/o/{quote(name, safe='')}"

    def identity(self):
        return [self.transport.origin, self.bucket, self.name]

    @staticmethod
    def binding(scope):
        return {name: getattr(scope, name) for name in (
            "id", "project", "asset_id", "rule_id", "service", "writer_ref", "policy_revision",
            "authority_ref", "primary_route", "fallback_route",
        )}

    def read(self, scope):
        metadata = self.transport.request("GET", self.object_path)
        revision = generation(metadata.get("generation"))
        body = self.transport.request("GET", self.object_path, params={"alt": "media", "ifGenerationMatch": revision})
        if (body.get("binding") != self.binding(scope) or body.get("mode") != "rehearsal"
                or type(body.get("stopped")) is not bool):
            raise Unavailable("Object does not match the configured rehearsal scope")
        return revision, body

    def replace(self, revision, body):
        result = self.transport.request(
            "POST", f"/upload/storage/v1/b/{self.bucket}/o",
            params={"uploadType": "media", "name": self.name, "ifGenerationMatch": generation(revision)},
            json=body,
        )
        current = generation(result.get("generation"))
        if current == revision:
            raise Unavailable("Object update did not return a new generation")
        return current

    def execute(self, scope, grant, *, may_write, allow_dispatch, now):
        routes = {"correct": scope.primary_route, "rollback": scope.fallback_route}
        route = routes.get(grant["operation"])
        if (grant["mode"] != "rehearsal" or grant["rule_id"] != scope.rule_id or not route
                or grant["result"] != {"public_admin": False, "private_route": route}
                or grant["result"]["public_admin"] is not False):
            raise Unavailable("Grant is outside the enrolled writer policy")
        revision, body = self.read(scope)
        if body.get("operation") == grant["id"]:
            if body.get("result") != grant["result"] or body.get("previous_revision") != grant["expected_revision"]:
                raise Unavailable("Existing intent does not match the issued grant")
            return generation(body.get("effect_generation")) if body["stopped"] else revision
        if not may_write:
            raise Unavailable("Previously dispatched intent has no matching readback")
        if (body["stopped"] or revision != grant["expected_revision"]
                or not allow_dispatch() or now() >= grant["expires_at"]):
            raise Conflict("Intent is fenced, expired or at a different generation")
        return self.replace(revision, {
            "mode": "rehearsal", "binding": self.binding(scope), "stopped": False,
            "operation": grant["id"], "result": grant["result"], "previous_revision": revision,
        })

    def fence(self, scope):
        # Racing writes and stop compete on the same storage generation.
        for _ in range(3):
            try:
                revision, body = self.read(scope)
                if body["stopped"]:
                    return revision
                return self.replace(revision, {**body, "stopped": True, "effect_generation": revision})
            except Conflict:
                continue
        raise Unavailable("Stop could not confirm the writer fence")


class MonitoringReadback:
    """Read a single scope- and challenge-bound sample from Cloud Monitoring."""
    def __init__(self, transport, kind):
        self.transport = transport
        self.kind = kind
        self.metric = f"custom.googleapis.com/aegis/pilot/{kind}"

    def proof(self, case, now):
        labels = {
            "scope": case["scope"], "project": case["project"], "rule_id": case["rule_id"],
            "asset_id": case["asset_id"], "service": case["service"], "challenge": case["challenge"],
            "operation": case.get("effect_operation") or "baseline",
        }
        project = getattr(self.transport, "monitor_project", case["project"])
        filters = [f'metric.type = "{self.metric}"', 'resource.type = "global"']
        # Values come from enrollment, UUIDs, or the bounded pilot receipt schema.
        filters.extend(f'metric.labels.{key} = "{value}"' for key, value in labels.items())
        result = self.transport.request(
            "GET", f"/v3/projects/{project}/timeSeries",
            params={"filter": " AND ".join(filters), "view": "FULL", "pageSize": 20,
                    "interval.startTime": timestamp(now - 120), "interval.endTime": timestamp(now)},
        )
        series = result.get("timeSeries")
        if result.get("nextPageToken") or not isinstance(series, list) or len(series) != 1:
            raise Unavailable("Missing or ambiguous monitoring series")
        if not isinstance(series[0], dict):
            raise Unavailable("Invalid monitoring series")
        metric = series[0].get("metric", {})
        resource = series[0].get("resource", {})
        if not isinstance(metric, dict) or not isinstance(resource, dict):
            raise Unavailable("Invalid monitoring descriptors")
        actual = metric.get("labels", {})
        resource_labels = resource.get("labels", {})
        if (metric.get("type") != self.metric or resource.get("type") != "global"
                or not isinstance(resource_labels, dict) or resource_labels.get("project_id") != project
                or not isinstance(actual, dict)
                or any(actual.get(key) != value for key, value in labels.items())):
            raise Unavailable("Monitoring series does not match the bound scope")
        points = series[0].get("points")
        if not isinstance(points, list) or not points or not isinstance(points[0], dict):
            raise Unavailable("Monitoring series has no points")
        point = points[0]
        value = point.get("value", {})
        interval = point.get("interval", {})
        if not isinstance(interval, dict) or not isinstance(value, dict) or type(value.get("boolValue")) is not bool:
            raise Unavailable("Monitoring series requires a boolean sample")
        observed = epoch(interval.get("endTime"))
        proof_id = uuid5(NAMESPACE_URL, f"{self.metric}/{case['challenge']}/{actual.get('revision')}/{observed}")
        evidence = {
            "kind": self.kind, "proof_id": str(proof_id), "challenge": case["challenge"],
            "project": case["project"], "asset_id": case["asset_id"], "rule_id": case["rule_id"],
            "service": case["service"], "operation": case.get("effect_operation"), "revision": actual.get("revision"),
            "observed_at": observed,
        }
        if self.kind == "policy_read":
            return {**evidence, "public_admin": value["boolValue"], "private_route": actual.get("private_route")}
        if actual.get("fallback_ready") not in ("true", "false"):
            raise Unavailable("Missing fallback readiness observation")
        return {
            **evidence, "private_healthy": value["boolValue"], "fallback_route": actual.get("fallback_route"),
            "fallback_ready": actual["fallback_ready"] == "true",
        }


def configure(raw, scope_ids):
    from .gcp_firewall_pipeline import EffectiveFirewallReadback, Firewall, FirewallWriter

    if not isinstance(raw, dict) or raw.keys() - scope_ids:
        raise ValueError("Unknown GCP pilot IO scope")
    configured = {}
    objects = set()
    for scope, item in raw.items():
        origins_keys = {"writer_origin", "policy_origin", "health_origin"}
        if not isinstance(item, dict) or item.keys() not in (origins_keys | {"bucket", "object"}, origins_keys | {"firewall"}):
            raise ValueError("Invalid rehearsal IO configuration")
        origins = [RehearsalTransport(item[key]) for key in ("writer_origin", "policy_origin", "health_origin")]
        if len({transport.origin for transport in origins}) != 3:
            raise ValueError("Writer, policy and health require separate endpoints")
        if "firewall" in item:
            firewall = Firewall(**item["firewall"])
            writer = FirewallWriter(origins[0], firewall)
            policy = EffectiveFirewallReadback(origins[1], firewall)
            binding = ("compute", writer.transport.origin, firewall.policy)
        else:
            writer = IntentWriter(origins[0], item["bucket"], item["object"])
            policy = MonitoringReadback(origins[1], "policy_read")
            binding = (writer.transport.origin, writer.bucket, writer.name)
        if binding in objects:
            raise ValueError("An intent object must belong to one pilot scope")
        objects.add(binding)
        configured[scope] = (writer, policy, MonitoringReadback(origins[2], "health_read"))
    return configured
