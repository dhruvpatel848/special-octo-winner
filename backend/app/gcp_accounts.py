"""Restricted Google service-account discovery and scheduled read-only connections."""
from __future__ import annotations

import json
import re
import secrets
import time
from contextlib import contextmanager
from datetime import datetime
from types import SimpleNamespace
from urllib.parse import urlencode

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import text
from sqlalchemy.orm import Mapped, mapped_column

from . import cloud_sources, connection_http, connections
from .access import digest
from .connection_http import ConnectionFailure
from .db import Asset, AuditEvent, Base, session_scope, utcnow
from .events import bus

router = APIRouter(prefix="/api/integrations/gcp")
CRM = "https://cloudresourcemanager.googleapis.com/v3/projects"
ENDPOINTS = {
    "gcp": "https://compute.googleapis.com/compute/v1/projects/",
    "gcp_assets": "https://cloudasset.googleapis.com/v1/projects/",
    "gcp_logs": "https://logging.googleapis.com/v2/projects/",
    "scc": "https://securitycenter.googleapis.com/v2/projects/",
}
REQUIRED = {
    "gcp": ["compute.instances.list"],
    "gcp_assets": ["cloudasset.assets.searchAllResources", "cloudasset.assets.searchAllIamPolicies"],
    "gcp_logs": ["logging.logEntries.list"],
    "scc": ["securitycenter.findings.list"],
    "console": ["compute.instances.list", "compute.networks.list", "compute.firewallPolicies.list"],
}
FORBIDDEN = {
    "compute.firewallPolicies.update", "compute.firewallPolicies.create", "compute.firewallPolicies.delete",
    "compute.firewalls.update", "compute.firewalls.create", "compute.firewalls.delete",
    "compute.instances.delete", "compute.instances.setServiceAccount", "resourcemanager.projects.setIamPolicy",
    "iam.serviceAccounts.actAs", "iam.serviceAccounts.getAccessToken", "monitoring.timeSeries.create",
}
PROJECT = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
EMAIL = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com")
REF = "gcp-account:"


class GoogleAccount(Base):
    __tablename__ = "google_accounts"
    id: Mapped[str] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(unique=True)
    credential: Mapped[str]
    revision: Mapped[int]
    verified_at: Mapped[datetime]
    project_count: Mapped[int]

    def public(self):
        return dict(id=self.id, email=self.email, revision=self.revision,
                    verified_at=self.verified_at.isoformat()+"Z", project_count=self.project_count)


class Credential(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    email: str = Field(max_length=160)
    private_key: SecretStr = Field(max_length=16384)
    id: str | None = None
    revision: int | None = None


class Schedule(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    services: list[str] = Field(min_length=1, max_length=4)
    interval: int = Field(ge=1, le=1440)


def parse_key(email: str, private_key: str) -> tuple[str, str]:
    email = email.strip().lower()
    pem = private_key.strip().replace("\\n", "\n")
    if not EMAIL.fullmatch(email):
        raise ConnectionFailure("Enter the email of a dedicated Google service account.")
    try:
        if not pem.startswith("-----BEGIN PRIVATE KEY-----") or len(pem) > 16384:
            raise ValueError
        key = serialization.load_pem_private_key(pem.encode(), password=None)
        if not isinstance(key, RSAPrivateKey) or key.key_size < 2048:
            raise ValueError
        return email, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()).decode()
    except Exception:
        raise ConnectionFailure("Enter a valid service account RSA private key in PKCS8 PEM format.") from None


@contextmanager
def safe():
    try:
        yield
    except HTTPException:
        raise
    except ConnectionFailure as exc:
        raise HTTPException(400, str(exc)) from None
    except Exception:
        raise HTTPException(502, "Google verification failed. Check account access, API availability and encryption settings.") from None


def require(db, account_id, revision):
    row = db.get(GoogleAccount, account_id)
    if row is None or row.revision != revision:
        raise HTTPException(409, "Google account changed. Refresh Settings and try again.")
    return row


def account_email(account_id, revision):
    with session_scope() as db:
        return require(db, account_id, revision).email


def unseal(row):
    try:
        payload = json.loads(connections.cipher().decrypt(row.credential.encode()))
        if payload["email"] == row.email and payload["id"] == row.id:
            return payload["pem"]
    except Exception:
        pass
    raise ConnectionFailure("Cannot unlock the Google account. Check the integration encryption key.")


class Reader:
    def __init__(self, email, pem):
        self.email, self.pem = email, pem
        self.deadline = time.monotonic() + 120
        self.token = cloud_sources.gcp_token(SimpleNamespace(username=email, provider="gcp_accounts"),
                                             pem, connection_http.exchange)

    def call(self, endpoint, params=None, body=None):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ConnectionFailure("Google discovery timed out. Narrow the account's project access.")
        url = endpoint + ("?" + urlencode(params) if params else "")
        headers = {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"}
        return connection_http.exchange(url, "POST" if body else "GET", headers,
                                        json.dumps(body).encode() if body else None, min(12, remaining))

    def pages(self, endpoint, **params):
        for _ in range(60):
            page = self.call(endpoint, params)
            if page.get("unreachables") or page.get("warning", {}).get("code") not in (None, "NO_RESULTS_ON_PAGE"):
                raise ConnectionFailure("Google returned an incomplete inventory. Check regional access.")
            yield page
            if not page.get("nextPageToken"):
                return
            params["pageToken"] = page["nextPageToken"]
        raise ConnectionFailure("Inventory exceeds 60 pages. Narrow the account's scope.")

    def projects(self):
        projects = {}
        for page in self.pages(CRM + ":search", pageSize=200):
            for item in page.get("projects", []):
                if item.get("state") != "ACTIVE":
                    continue
                key = item["projectId"]
                number = item["name"].removeprefix("projects/")
                if PROJECT.fullmatch(key) and number.isdigit():
                    projects[key] = dict(id=key, number=number, name=item.get("displayName") or key)
        if not projects:
            raise ConnectionFailure("No active projects found. Grant resourcemanager.projects.get and enable Resource Manager.")
        return sorted(projects.values(), key=lambda item: item["id"])

    def permissions(self, project):
        if not PROJECT.fullmatch(project):
            raise ConnectionFailure("Select a valid Google project.")
        fields = sorted(FORBIDDEN.union(*REQUIRED.values()))
        result = self.call(f"{CRM}/{project}:testIamPermissions", body={"permissions": fields})
        grants = set(result.get("permissions", []))
        extra = FORBIDDEN.intersection(grants)
        if extra:
            raise ConnectionFailure("Use a read-only discovery account. Remove " + ", ".join(sorted(extra)) + ".")
        return {name: sorted(set(permissions) - grants) for name, permissions in REQUIRED.items()}

    def check(self, project, services):
        if not set(services) <= REQUIRED.keys():
            raise ConnectionFailure("Choose a supported service.")
        missing = self.permissions(project)
        denied = sorted({p for name in services for p in missing[name]})
        if denied:
            raise ConnectionFailure("Missing read access. Grant " + ", ".join(denied) + ".")

    def project_number(self, project):
        if not PROJECT.fullmatch(project):
            raise ConnectionFailure("Select a valid Google project.")
        record = self.call(f"{CRM}/{project}")
        number = record["name"].removeprefix("projects/")
        if record["projectId"] != project or not number.isdigit() or record["state"] != "ACTIVE":
            raise ConnectionFailure("Selected project is unavailable.")
        return number


def reader(account_id, revision):
    with session_scope() as db:
        row = require(db, account_id, revision)
        email, pem = row.email, unseal(row)
    return Reader(email, pem)


def sync_secret(source):
    # Re-evaluate project permissions before each scheduled or manual service sync.
    with session_scope() as db:
        row = db.get(GoogleAccount, source.credential.removeprefix(REF))
        project = source.url.rsplit("/", 1)[-1]
        if (not row or source.username != row.email or source.provider not in ENDPOINTS or
                source.url != ENDPOINTS[source.provider] + project or source.auth != "Service account"):
            raise ConnectionFailure("Google connection binding is invalid.")
        pem = unseal(row)
    Reader(source.username, pem).check(project, [source.provider])
    return pem


def audit(db, request, row, message):
    db.add(AuditEvent(kind="integration", agent=request.state.principal, message=message,
                      data={"account": row.id, "revision": row.revision}))


@router.get("")
def catalog():
    with session_scope() as db:
        accounts = [row.public() for row in db.query(GoogleAccount).order_by(GoogleAccount.email)]
    return {"accounts": accounts}


@router.post("/test")
@router.post("/save")
def save(config: Credential, request: Request):
    with safe():
        email, pem = parse_key(config.email, config.private_key.get_secret_value())
        projects = Reader(email, pem).projects()
        if request.url.path.endswith("/test"):
            return {"projects": projects}
        with session_scope() as db:
            db.execute(text("BEGIN IMMEDIATE"))
            if config.id:
                row = require(db, config.id, config.revision)
                if row.email != email:
                    raise HTTPException(409, "Add a new account to change email.")
                for source in db.query(connections.Source).filter_by(credential=REF+row.id):
                    source.revision += 1
                    source.lease = source.expires = None
                    if source.enabled:
                        source.next_run = utcnow()
            else:
                if db.query(GoogleAccount).filter_by(email=email).first():
                    raise HTTPException(409, "Account already exists. Rotate its key instead.")
                row = GoogleAccount(id=secrets.token_hex(12), email=email, revision=0)
                db.add(row)
            payload = json.dumps(dict(id=row.id, email=email, pem=pem)).encode()
            row.credential = connections.cipher().encrypt(payload).decode()
            row.revision += 1
            row.verified_at = utcnow()
            row.project_count = len(projects)
            audit(db, request, row, "Google discovery credential verified and saved")
        bus.publish("settings", {"reason": "connections"})
        return {"account": row.public(), "projects": projects}


@router.post("/{account_id}/projects")
def projects(account_id: str, revision: int):
    with safe():
        result = reader(account_id, revision).projects()
        with session_scope() as db:
            current = require(db, account_id, revision)
            current.project_count = len(result)
            current.verified_at = utcnow()
        return {"projects": result}


@router.post("/{account_id}/permissions")
def permissions(account_id: str, revision: int, project: str):
    with safe():
        client = reader(account_id, revision)
        number = client.project_number(project)
        missing = client.permissions(project)
        account_email(account_id, revision)
        return {"project_number": number, "missing": missing}


@router.post("/{account_id}/schedule")
def schedule(account_id: str, revision: int, project: str, body: Schedule, request: Request):
    with safe():
        providers = sorted(set(body.services))
        if not set(providers) <= ENDPOINTS.keys():
            raise ConnectionFailure("Choose a supported sync service.")
        client = reader(account_id, revision)
        client.project_number(project)
        client.check(project, providers)
        configs = []
        for provider in providers:
            config = connections.Config(name=f"{project} {provider} {account_id[:6]}", provider=provider,
                                        auth="Service account", username=client.email, url=ENDPOINTS[provider]+project,
                                        enabled=True, interval=body.interval)
            try:
                connections.download(config, client.pem, test=True)
            except ConnectionFailure as exc:
                raise ConnectionFailure(f"{connections.providers[provider]['label']} · {exc}") from None
            configs.append(config)
        with session_scope() as db:
            db.execute(text("BEGIN IMMEDIATE"))
            account = require(db, account_id, revision)
            for config in configs:
                row = db.query(connections.Source).filter_by(provider=config.provider, url=config.url,
                                                             credential=REF + account.id).one_or_none()
                if not row:
                    if db.query(connections.Source).filter_by(name=config.name).first():
                        raise HTTPException(409, "A connection already uses this name. Rename it first.")
                    row = connections.Source(id=secrets.token_hex(12), revision=0, credential=REF+account.id)
                    db.add(row)
                for field, value in config.model_dump(exclude={"id", "secret", "revision"}).items():
                    setattr(row, field, value)
                row.revision += 1
                row.lease = row.expires = row.error = None
                row.next_run = utcnow()
                connections.audit(db, row, request.state.principal, "Google service validated and scheduled")
        bus.publish("settings", {"reason": "connections"})
        return {"services": providers}


@router.post("/{account_id}/delete")
def delete(account_id: str, revision: int, request: Request):
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        row = require(db, account_id, revision)
        if db.query(connections.Source).filter_by(credential=REF+account_id).first():
            raise HTTPException(409, "Delete this account's API connections first, including paused connections.")
        audit(db, request, row, "Google discovery credential removed")
        db.delete(row)
    bus.publish("settings", {"reason": "connections"})
    return {"ok": True}


def discover(account_id: str, revision: int, project: str):
    with safe():
        client = reader(account_id, revision)
        number = client.project_number(project)
        client.check(project, ["console"])
        base = ENDPOINTS["gcp"] + project
        networks, policies, instances = [], [], []
        for page in client.pages(base + "/global/networks", maxResults=100, fields="items(id,name),nextPageToken"):
            for network in page.get("items", []):
                networks.append(dict(id=network["id"], name=network["name"]))
        for page in client.pages(base + "/global/firewallPolicies", maxResults=20):
            for policy in page.get("items", []):
                names = [a["attachmentTarget"].split("/")[-1] for a in policy.get("associations", [])]
                policies.append(dict(id=policy["id"], name=policy["name"], description=policy.get("description", ""),
                                     fingerprint=policy["fingerprint"], networks=names, rules=policy["rules"]))
        with session_scope() as db:
            source = db.query(connections.Source).filter_by(provider="gcp", url=base, credential=REF+account_id).one_or_none()
            known = {aid: (data or {}).get("cloud_keys", []) for aid, data in
                     db.query(Asset.id, Asset.software).filter(Asset.software["inventory_source"].as_string()==source.id)} if source else {}
        for page in client.pages(base + "/aggregated/instances", maxResults=50, returnPartialSuccess="false"):
            for zone, group in page.get("items", {}).items():
                if group.get("warning", {}).get("code") not in (None, "NO_RESULTS_ON_PAGE"):
                    raise ConnectionFailure("Google returned an incomplete VM inventory.")
                for vm in group.get("instances", []):
                    key = "inv-" + digest(source.id + ":" + vm["id"]) if source else None
                    name = zone.rsplit("/", 1)[-1]
                    asset_id = key if f"gcp:{project}:{name}:{vm['id']}" in known.get(key, []) else None
                    interfaces = [dict(name=nic["name"], network=nic["network"].split("/")[-1])
                                  for nic in vm.get("networkInterfaces", [])]
                    instances.append(dict(id=vm["id"], name=vm["name"], zone=name, asset_id=asset_id,
                                          interfaces=interfaces, service_accounts=[a["email"] for a in vm.get("serviceAccounts", [])]))
        account_email(account_id, revision)
        return dict(project_number=number, networks=networks, policies=policies, instances=instances)


@router.post("/{account_id}/resources")
def resources(account_id: str, revision: int, project: str):
    return discover(account_id, revision, project)
