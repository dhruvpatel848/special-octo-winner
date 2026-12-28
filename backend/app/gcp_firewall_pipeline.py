"""Dedicated Compute Network Firewall Policy deployment with revision fencing."""
from __future__ import annotations

import ipaddress
import re
import time
from copy import deepcopy
from dataclasses import asdict, dataclass
from types import SimpleNamespace
from uuid import uuid4

from .gcp_pilot_io import Conflict, MonitoringReadback, Unavailable

NAME = re.compile(r"[a-z][a-z0-9-]{0,61}[a-z0-9]|[a-z]")
FINGERPRINT = re.compile(r"[A-Za-z0-9+/]{2,124}={0,2}")
PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def reviewed_rules(rules):
    if not isinstance(rules, list) or any(not isinstance(rule, dict) or type(rule.get("priority")) is not int for rule in rules):
        raise Unavailable("Policy rule list is missing or invalid")
    return sorted(
        ({key: value for key, value in rule.items() if key not in ("kind", "ruleTupleCount")} for rule in rules),
        key=lambda rule: rule["priority"],
    )


@dataclass(frozen=True)
class Firewall:
    policy: str
    network: str
    zone: str
    instance: str
    nic: str
    target_service_account: str
    priority: int
    port: int
    primary_cidr: str
    fallback_cidr: str
    rules: list[dict]

    def __post_init__(self):
        if not all(NAME.fullmatch(value) for value in (self.policy, self.network, self.zone, self.instance, self.nic)):
            raise ValueError("Invalid pinned GCP firewall resource name")
        if not re.fullmatch(r"[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com", self.target_service_account):
            raise ValueError("A dedicated target service account is required")
        if type(self.priority) is not int or not 0 <= self.priority < 2147483647 or type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("Invalid administrative rule priority or port")
        for source in (self.primary_cidr, self.fallback_cidr):
            network = ipaddress.IPv4Network(source)
            if not any(network.subnet_of(private) for private in PRIVATE):
                raise ValueError("Primary and fallback sources must use private IPv4 ranges")
        if ipaddress.IPv4Network(self.primary_cidr).overlaps(ipaddress.IPv4Network(self.fallback_cidr)):
            raise ValueError("Primary and fallback sources must be distinct")
        rules = reviewed_rules(self.rules)
        priorities = {rule["priority"] for rule in rules}
        if len(rules) != len(priorities) or 2147483647 not in priorities:
            raise ValueError("Pin the complete rule list, including the default rule")
        self.check_managed(rules, "0.0.0.0/0")

    def check_managed(self, rules, source):
        matches = [rule for rule in rules if rule["priority"] == self.priority]
        if len(matches) != 1:
            raise Unavailable("Dedicated administrative rule is missing")
        rule = matches[0]
        if (rule.get("action") != "allow" or rule.get("direction") != "INGRESS" or rule.get("disabled", False) is not False
                or rule.get("targetServiceAccounts") != [self.target_service_account] or rule.get("targetSecureTags")
                or rule.get("match") != {"srcIpRanges": [source],
                                         "layer4Configs": [{"ipProtocol": "tcp", "ports": [str(self.port)]}]}):
            raise Unavailable("Administrative rule differs from the approved constraint")
        return rule

    def expected(self, source):
        rules = deepcopy(reviewed_rules(self.rules))
        self.check_managed(rules, "0.0.0.0/0")["match"]["srcIpRanges"] = [source]
        return rules


def network_url(scope, firewall):
    return f"https://www.googleapis.com/compute/v1/projects/{scope.project}/global/networks/{firewall.network}"


def verify_instance(transport, scope, firewall):
    resource = f"/compute/v1/projects/{scope.project}/zones/{firewall.zone}/instances/{firewall.instance}"
    instance = transport.request("GET", resource)
    if (instance.get("id") != scope.asset_id
            or [account.get("email") for account in instance.get("serviceAccounts", [])] != [firewall.target_service_account]
            or [nic.get("network") for nic in instance.get("networkInterfaces", []) if nic.get("name") == firewall.nic]
               != [network_url(scope, firewall)]):
        raise Unavailable("The VM identity, account or interface does not match enrollment")
    return resource


class FirewallWriter:
    """Use the full policy PATCH fingerprint for both the correction and the stop."""
    def __init__(self, transport, firewall):
        self.transport = transport
        self.firewall = firewall

    def identity(self):
        return [self.transport.origin, asdict(self.firewall)]

    def path(self, scope):
        return f"/compute/v1/projects/{scope.project}/global/firewallPolicies/{self.firewall.policy}"

    @property
    def mode(self):
        return getattr(self.transport, "mode", "rehearsal")

    def prefix(self, scope):
        return f"aegis-{self.mode}:{scope.id}:"

    def read(self, scope):
        policy = self.transport.request("GET", self.path(scope))
        fingerprint = policy.get("fingerprint")
        prefix = self.prefix(scope)
        description = policy.get("description")
        marker = description.removeprefix(prefix) if isinstance(description, str) and description.startswith(prefix) else ""
        if (policy.get("id") != scope.rule_id or policy.get("name") != self.firewall.policy
                or not isinstance(fingerprint, str) or not FINGERPRINT.fullmatch(fingerprint)
                or not re.fullmatch(r"ready|stopped|applied:[0-9a-f-]{36}", marker)):
            raise Unavailable("Provider policy identity or fence does not match enrollment")
        associations = policy.get("associations")
        if (not isinstance(associations, list) or len(associations) != 1 or not isinstance(associations[0], dict)
                or associations[0].get("attachmentTarget") != network_url(scope, self.firewall)
                or policy.get("packetMirroringRules")):
            raise Unavailable("Expected one dedicated network association and no mirroring")
        rules = reviewed_rules(policy.get("rules"))
        for cidr in ("0.0.0.0/0", self.firewall.primary_cidr, self.firewall.fallback_cidr):
            if rules == self.firewall.expected(cidr):
                return fingerprint, marker, cidr
        raise Unavailable("Policy rules differ from reviewed configuration")

    def patch(self, scope, fingerprint, request_id, changes, guard):
        operation = self.transport.request(
            "PATCH", self.path(scope), params={"requestId": request_id},
            json={"fingerprint": fingerprint, **changes},
            **({"guard": guard} if self.mode == "live" else {}),
        )
        name = operation.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", name):
            raise Unavailable("Invalid Compute operation name")
        for attempt in range(8):
            if operation.get("status") == "DONE":
                break
            if operation.get("name") != name or operation.get("status") not in ("PENDING", "RUNNING"):
                raise Unavailable("Unexpected Compute operation")
            if attempt:
                time.sleep(min(attempt, 3))
            operation = self.transport.request("GET", f"/compute/v1/projects/{scope.project}/global/operations/{name}")
        if (operation.get("name") != name or operation.get("clientOperationId") != request_id
                or operation.get("targetId") != scope.rule_id or operation.get("status") != "DONE"
                or operation.get("error") or operation.get("httpErrorStatusCode")):
            raise Unavailable("Compute operation outcome was not confirmed")

    def execute(self, scope, grant, *, may_write, allow_dispatch, now):
        operation = grant["operation"]
        permitted = {
            "correct": (scope.primary_route, self.firewall.primary_cidr, "0.0.0.0/0"),
            "rollback": (scope.fallback_route, self.firewall.fallback_cidr, self.firewall.primary_cidr),
        }
        if (operation not in permitted or grant["mode"] != self.mode or grant["rule_id"] != scope.rule_id):
            raise Unavailable("Grant is outside the dedicated firewall policy")
        route, after, before = permitted[operation]
        if grant["result"] != {"public_admin": False, "private_route": route} or grant["result"]["public_admin"] is not False:
            raise Unavailable("Requested policy does not match the approved restricted profile")
        revision, marker, source = self.read(scope)
        expected = f"applied:{grant['id']}"
        if marker == expected and source == after and revision != grant["expected_revision"]:
            return revision
        if not may_write:
            raise Unavailable("The previously dispatched Compute change has not been confirmed")
        if (marker == "stopped" or revision != grant["expected_revision"] or source != before
                or not allow_dispatch() or now() >= grant["expires_at"]):
            raise Conflict("Policy is stopped, stale, expired or outside the approved before-state")
        verify_instance(self.transport, scope, self.firewall)
        if self.mode == "live":
            self.check_target(scope)
            if marker != grant["before_marker"]:
                raise Conflict("Provider marker differs from approved state")
        if not allow_dispatch() or now() >= grant["expires_at"]:
            raise Conflict("Authorization closed while rechecking the target")
        self.patch(scope, revision, grant["id"], {
            "description": self.prefix(scope) + expected, "rules": self.firewall.expected(after),
        }, lambda: allow_dispatch() and now() < grant["expires_at"])
        updated, marker, source = self.read(scope)
        if updated == revision or marker != expected or source != after:
            raise Unavailable("Provider readback does not confirm the approved policy")
        return updated

    def fence(self, scope):
        for _ in range(3):
            try:
                revision, marker, source = self.read(scope)
                if marker == "stopped":
                    return revision
                self.patch(scope, revision, str(uuid4()), {"description": self.prefix(scope) + "stopped"}, lambda: True)
                current, marker, verified_source = self.read(scope)
                if current != revision and marker == "stopped" and source == verified_source:
                    return current
                raise Unavailable("Provider stop marker was not confirmed")
            except Conflict:
                continue
        raise Unavailable("Concurrent policy changes prevented confirmation of the stop")


class EffectiveFirewallReadback(MonitoringReadback):
    """Cross-check the independently collected policy sample against Compute readback."""
    def __init__(self, transport, firewall):
        super().__init__(transport, "policy_read")
        self.firewall = firewall

    def proof(self, case, now):
        sample = super().proof(case, now)
        scope = SimpleNamespace(id=case["scope"], project=case["project"], rule_id=case["rule_id"], asset_id=case["asset_id"])
        approved = self.firewall
        resource = verify_instance(self.transport, scope, approved)
        snapshot = self.transport.request("GET", resource + "/getEffectiveFirewalls", params={"networkInterface": approved.nic})
        policy_path = f"projects/{scope.project}/global/firewallPolicies/{approved.policy}"
        policy_names = {approved.policy, scope.rule_id, policy_path,
                        f"https://www.googleapis.com/compute/v1/{policy_path}",
                        f"https://compute.googleapis.com/compute/v1/{policy_path}"}
        matches = [policy for policy in snapshot.get("firewallPolicys", [])
                   if policy.get("type") == "NETWORK" and policy.get("shortName") in (None, "", approved.policy)
                   and policy.get("name") in policy_names]
        if len(matches) != 1:
            raise Unavailable("Dedicated firewall policy is not effective on the enrolled interface")
        revision, marker, cidr = FirewallWriter(self.transport, approved).read(scope)
        if case["mode"] == "live" and not sample["operation"] and marker != "ready":
            raise Unavailable("Enrolled policy is not ready")
        possible = {
            (True, case["desired"]["private_route"]): "0.0.0.0/0",
            (False, case["desired"]["private_route"]): approved.primary_cidr,
            (False, case["rollback"]["private_route"]): approved.fallback_cidr,
        }
        if (sample["revision"] != revision or possible.get((sample["public_admin"], sample["private_route"])) != cidr
                or (sample["operation"] is not None and marker != f"applied:{sample['operation']}")):
            raise Unavailable("Monitoring policy sample conflicts with Compute readback")
        approved.check_managed(reviewed_rules(matches[0].get("rules")), cidr)
        return sample
