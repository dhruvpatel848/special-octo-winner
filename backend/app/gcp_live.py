"""Dedicated, opt-in GCP firewall pilot. No caller-selected endpoints or credentials."""
from __future__ import annotations

import re
import threading
from dataclasses import asdict

import google.auth
import httpx
from google.auth import impersonated_credentials
from google.auth.exceptions import GoogleAuthError
from google.auth.transport.requests import Request

from .gcp_firewall_pipeline import EffectiveFirewallReadback, Firewall, FirewallWriter, verify_instance
from .gcp_pilot_io import Conflict, MonitoringReadback, Unavailable

CLOUD = "https://www.googleapis.com/auth/cloud-platform"
COMPUTE_READ = "https://www.googleapis.com/auth/compute.readonly"
MONITOR_READ = "https://www.googleapis.com/auth/monitoring.read"


def credentials(account, role, source=None):
    if source is None:
        source, _ = google.auth.default(scopes=[CLOUD])
    return impersonated_credentials.Credentials(
        source_credentials=source, target_principal=account,
        target_scopes={"writer": ["https://www.googleapis.com/auth/compute",
                                  "https://www.googleapis.com/auth/cloudplatformprojects.readonly"],
                       "policy": [COMPUTE_READ, MONITOR_READ], "health": [MONITOR_READ]}[role],
        lifetime=600,
    )


class GoogleTransport:
    mode = "live"

    def __init__(self, role, account, scope, firewall, window, clock, project_number):
        self.role = role
        self.origin = f"google:{role}:{account}"
        self.account = account
        self.window = window
        self.clock = clock
        self.project = scope.project
        self.project_number = project_number
        self.base = f"/compute/v1/projects/{scope.project}"
        self.policy = f"{self.base}/global/firewallPolicies/{firewall.policy}"
        self.instance = f"{self.base}/zones/{firewall.zone}/instances/{firewall.instance}"
        self.lock = threading.Lock()
        self.credential = None
        self.source = None

    def token(self):
        with self.lock:
            if self.credential is None:
                self.credential = (credentials(self.account, self.role, self.source)
                                   if self.source else credentials(self.account, self.role))
            if not self.credential.valid:
                request = Request()

                def bounded(*args, **kwargs):
                    kwargs["timeout"] = 6
                    return request(*args, **kwargs)

                self.credential.refresh(bounded)
            return self.credential.token

    def endpoint(self, method, path):
        if method == "GET":
            if self.role == "writer" and path == f"/v3/projects/{self.project_number}":
                return "https://cloudresourcemanager.googleapis.com"
            if self.role in ("policy", "health") and path == f"/v3/projects/{getattr(self,'monitor_project',self.project)}/timeSeries":
                return "https://monitoring.googleapis.com"
            if self.role in ("policy", "writer") and path in (self.policy, self.instance):
                return "https://compute.googleapis.com"
            if self.role == "policy" and path == self.instance + "/getEffectiveFirewalls":
                return "https://compute.googleapis.com"
            if self.role == "writer" and (
                path == self.base + "/aggregated/instances"
                or re.fullmatch(self.base + r"/global/operations/[a-zA-Z0-9_-]{1,128}", path)
            ):
                return "https://compute.googleapis.com"
        if method == "PATCH" and self.role == "writer" and path == self.policy:
            return "https://compute.googleapis.com"
        raise Unavailable("Outside enrolled Google API scope")

    def request(self, method, path, *, guard=None, **kwargs):
        url = self.endpoint(method, path) + path
        try:
            token = self.token()
            with httpx.Client(timeout=8, follow_redirects=False, trust_env=False) as client:
                if method == "PATCH":
                    if not self.window[0] <= self.clock() < self.window[1] or not guard or not guard():
                        raise Conflict("Dispatch window closed")
                response = client.request(method, url, headers={"Authorization": "Bearer " + token}, **kwargs)
                if response.status_code in (409, 412):
                    raise Conflict("Provider revision conflict")
                response.raise_for_status()
                data = response.json()
        except (GoogleAuthError, httpx.HTTPError, ValueError, OSError):
            raise Unavailable("Google identity or API unavailable") from None
        if not isinstance(data, dict) or "error" in data:
            raise Unavailable("Google API returned an invalid response")
        return data


class LiveWriter(FirewallWriter):
    def preflight(self, scope):
        self.check_target(scope)
        verify_instance(self.transport, scope, self.firewall)
        revision, marker, source = self.read(scope)
        if marker != "ready" or source != "0.0.0.0/0":
            raise Unavailable("Unexpected starting policy")
        return revision

    def identity(self):
        return [*super().identity(), self.transport.window, self.audience, self.transport.project_number]

    def review(self):
        return {"firewall": asdict(self.firewall), "window": self.transport.window,
                "writer": self.transport.account, "project_number": self.transport.project_number}

    def check_project(self, scope):
        resource = f"projects/{self.transport.project_number}"
        project = self.transport.request("GET", "/v3/" + resource)
        if (project.get("name") != resource or project.get("projectId") != scope.project
                or project.get("state") != "ACTIVE" or project.get("labels", {}).get("emberwatch-sandbox") != "true"):
            raise Unavailable("Expected a dedicated, active, labeled sandbox project")

    def fence(self, scope):
        self.check_project(scope)
        return super().fence(scope)

    def check_target(self, scope):
        self.check_project(scope)
        # A target service account can apply to more than one VM. Refuse
        # ambiguous, partial or paginated inventory in this single-VM pilot.
        response = self.transport.request("GET", self.transport.base + "/aggregated/instances",
            params={"returnPartialSuccess": "false"})
        if response.get("nextPageToken") or response.get("unreachables") or not isinstance(response.get("items"), dict):
            raise Unavailable("Incomplete project inventory")
        matches = []
        for group in response["items"].values():
            if not isinstance(group, dict) or not isinstance(group.get("instances", []), list):
                raise Unavailable("Invalid project inventory")
            for vm in group.get("instances", []):
                if any(a.get("email") == self.firewall.target_service_account for a in vm.get("serviceAccounts", [])):
                    matches.append(vm.get("id"))
        if matches != [scope.asset_id]:
            raise Unavailable("Firewall target account is not exclusive to enrolled VM")


def configure(item, scope, project, clock, audience):
    if (not isinstance(item, dict) or set(item) != {"firewall", "accounts", "window", "project_number"}
            or scope.project != project or not isinstance(item["project_number"], str)
            or not re.fullmatch(r"[1-9][0-9]{0,19}", item["project_number"])):
        raise ValueError("Explicit project confirmation and dedicated enrollment required")
    window = item["window"]
    if (not isinstance(window, list) or len(window) != 2 or any(type(x) is not int for x in window)
            or not 0 < window[1] - window[0] <= 3600):
        raise ValueError("Expected a UTC epoch window of at most one hour")
    firewall = Firewall(**item["firewall"])
    accounts = item["accounts"]
    if not isinstance(accounts, dict) or set(accounts) != {"writer", "policy", "health"}:
        raise ValueError("Three dedicated Google identities are required")
    names = [*accounts.values(), firewall.target_service_account]
    if (not all(isinstance(name, str) and re.fullmatch(
            rf"[a-z][a-z0-9-]{{4,28}}[a-z0-9]@{project}\.iam\.gserviceaccount\.com", name) for name in names)
            or len(set(names)) != 4):
        raise ValueError("Distinct in-project service accounts required")
    transports = {role: GoogleTransport(role, account, scope, firewall, window, clock, item["project_number"])
                  for role, account in accounts.items()}
    writer = LiveWriter(transports["writer"], firewall)
    writer.audience = audience
    return (writer,
            EffectiveFirewallReadback(transports["policy"], firewall),
            MonitoringReadback(transports["health"], "health_read"))
