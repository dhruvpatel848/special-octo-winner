"""Read-only Google Cloud asset discovery.

Credentials, in order (GCP_AUTH=auto): the operator's own `gcloud auth login` session (short-lived
token from `gcloud auth print-access-token`), else the service-account key referenced by
GOOGLE_APPLICATION_CREDENTIALS with the `compute.readonly` scope. Tokens never reach the UI. Every request goes through `_get`, which only issues
HTTP GET to compute.googleapis.com - the connector cannot create, modify or delete anything.

Discovered resources are normalised into the same Asset / Dependency model as the synthetic
enterprise so they appear in the dependency graph, business-impact analysis and UI.
"""
from __future__ import annotations

import hashlib
from urllib.parse import quote
import random
import ipaddress
import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from ..config import settings

READ_ONLY_SCOPES = ["https://www.googleapis.com/auth/compute.readonly"]
ALLOWED_HOST = "https://compute.googleapis.com/compute/v1/"
MAX_REACH_EDGES = 300

_lock = threading.Lock()
_state: dict[str, Any] = {"last_sync": None, "last_error": None, "last_summary": None}
_cred_cache: dict[str, Any] = {}


# ----------------------------------------------------------------------------- configuration
def key_path() -> Path | None:
    p = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
    return Path(p) if p and Path(p).is_file() else None


def _key_meta() -> dict[str, Any]:
    kp = key_path()
    if not kp:
        return {}
    try:
        d = json.loads(kp.read_text(encoding="utf-8"))
        return {"project_id": d.get("project_id"), "client_email": d.get("client_email"), "type": d.get("type")}
    except Exception:
        return {}


# --- gcloud user login (the operator's own account) ------------------------------------------
def _gcloud_bin() -> str | None:
    return shutil.which("gcloud") or shutil.which("gcloud.cmd")


def _gcloud(*args: str, timeout: float = 30) -> str:
    """Run a fixed, read-only gcloud subcommand (no user-controlled arguments)."""
    exe = _gcloud_bin()
    if not exe:
        raise RuntimeError("gcloud CLI not found")
    r = subprocess.run([exe, *args], capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip()[:300] or f"gcloud {args[0]} failed")
    return r.stdout.strip()


def gcloud_account() -> str | None:
    cached = _cred_cache.get("account")
    if cached and cached[1] > time.time():
        return cached[0]
    acct = None
    if _gcloud_bin():
        try:
            acct = _gcloud("config", "get-value", "account", timeout=20).splitlines()[-1].strip() or None
        except Exception:
            acct = None
    if acct == "(unset)":
        acct = None
    if acct != (cached or (None,))[0]:
        _cred_cache.pop("gcloud", None)  # account changed: drop old token
    _cred_cache["account"] = (acct, time.time() + 300)
    return acct


def auth_mode() -> str | None:
    pref = settings.gcp_auth
    if pref in ("auto", "gcloud") and gcloud_account():
        return "gcloud"
    if pref in ("auto", "service_account") and key_path():
        return "service_account"
    return None


def enabled() -> bool:
    if settings.gcp_discovery == "0":
        return False
    return auth_mode() is not None


def project_ids() -> list[str]:
    if settings.gcp_project_ids:
        return [p.strip() for p in settings.gcp_project_ids.split(",") if p.strip()]
    if auth_mode() == "gcloud":
        cached = _cred_cache.get("projects")
        if cached and cached[1] > time.time() and cached[2] == gcloud_account():
            return cached[0]
        try:  # every project your login can see (read-only listing)
            ids = _gcloud("projects", "list", "--format=value(projectId)", f"--limit={settings.gcp_max_projects}", timeout=60).split()
            if ids:
                _cred_cache["projects"] = (ids, time.time() + 120, gcloud_account())
                return ids
        except Exception as e:
            _state["last_error"] = f"gcloud projects list failed: {e}"
        try:
            pid = _gcloud("config", "get-value", "project", timeout=20).splitlines()[-1].strip()
            return [pid] if pid and pid != "(unset)" else []
        except Exception:
            return []
    pid = _key_meta().get("project_id")
    return [pid] if pid else []


def status() -> dict[str, Any]:
    mode = auth_mode()
    principal = gcloud_account() if mode == "gcloud" else _key_meta().get("client_email")
    cached_projs = (_state.get("last_summary") or {}).get("projects")
    projs = cached_projs if cached_projs is not None else (project_ids() if mode else [])
    return {"enabled": enabled(), "configured": mode is not None, "auth_mode": mode, "service_account": principal,
            "principal": principal, "projects": projs,
            "scopes": READ_ONLY_SCOPES if mode == "service_account" else ["gcloud user token (GET-only allow-list enforced)"],
            "read_only": True, **_state}


# ----------------------------------------------------------------------------- transport (GET only)
def _token() -> str:
    if settings.gcp_auth == "adc":
        import google.auth
        from google.auth.transport.requests import Request
        cred = _cred_cache.get("adc")
        if cred is None:
            cred, _ = google.auth.default(scopes=READ_ONLY_SCOPES)
            _cred_cache["adc"] = cred
        if not cred.valid:
            cred.refresh(Request())
        return cred.token
    if auth_mode() == "gcloud":
        tok = _cred_cache.get("gcloud")
        if not tok or tok[1] < time.time():
            tok = (_gcloud("auth", "print-access-token", timeout=30), time.time() + 1800)
            _cred_cache["gcloud"] = tok
        return tok[0]
    from google.auth.transport.requests import Request
    from google.oauth2 import service_account

    cred = _cred_cache.get("cred")
    if cred is None:
        cred = service_account.Credentials.from_service_account_file(str(key_path()), scopes=READ_ONLY_SCOPES)
        _cred_cache["cred"] = cred
    if not cred.valid:
        cred.refresh(Request())
    return cred.token


class GcpError(Exception):
    def __init__(self, status: int, message: str, resource: str):
        super().__init__(message)
        self.status, self.message, self.resource = status, message, resource


def _get(url: str, resource: str) -> dict[str, Any]:
    import requests

    if not url.startswith(ALLOWED_HOST):  # hard guard: read-only Compute API only
        raise GcpError(0, f"blocked non-allow-listed URL {url}", resource)
    for attempt in range(4):
        try:
            r = requests.get(url, headers={"Authorization": f"Bearer {_token()}"},
                             timeout=settings.gcp_timeout_s, allow_redirects=False)
            if r.status_code not in (429, 500, 502, 503, 504) or attempt == 3:
                break
        except (requests.Timeout, requests.ConnectionError):
            if attempt == 3:
                raise
        time.sleep(random.uniform(0.5, 1) * 2**attempt)
    try:
        body = r.json()
    except ValueError:
        raise GcpError(r.status_code, 'Invalid JSON response', resource)
    if r.status_code != 200:
        raise GcpError(r.status_code, (body.get("error") or {}).get("message", r.text[:200]), resource)
    return body


def _paged(url: str, resource: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    token = None
    seen = set()
    while True:
        sep = "&" if "?" in url else "?"
        body = _get(url + (f"{sep}pageToken={quote(token, safe='')}" if token else ""), resource)
        if not isinstance(body, dict) or not any(k in body for k in ("kind", "items", "nextPageToken", "warning")):
            raise GcpError(0, "Unexpected Compute response", resource)
        if body.get("unreachables") or body.get("warning", {}).get("code") not in (None, "NO_RESULTS_ON_PAGE"):
            raise GcpError(0, "Incomplete Compute response", resource)
        items = body.get("items") or []
        if isinstance(items, dict):  # aggregatedList: {"zones/x": {"instances": [...]}}
            for scoped in items.values():
                if scoped.get("warning", {}).get("code") not in (None, "NO_RESULTS_ON_PAGE"):
                    raise GcpError(0, "Incomplete regional response", resource)
                for k, v in scoped.items():
                    if k != "warning" and isinstance(v, list):
                        out.extend(v)
        else:
            out.extend(items)
        token = body.get("nextPageToken")
        if not token:
            break
        if token in seen:
            raise GcpError(0, 'Repeated page token', resource)
        seen.add(token)
    return out


RESOURCES = {
    "instances": "projects/{p}/aggregated/instances?maxResults=500",
    "networks": "projects/{p}/global/networks",
    "subnetworks": "projects/{p}/aggregated/subnetworks?maxResults=500",
    "firewalls": "projects/{p}/global/firewalls",
}


def collect(projects: list[str]) -> dict[str, Any]:
    """Fetch raw inventory per project. Per-resource failures are recorded, not raised."""
    raw: dict[str, Any] = {}
    errors: list[dict[str, Any]] = []
    for p in projects:
        raw[p] = {}
        for res, path in RESOURCES.items():
            try:
                raw[p][res] = _paged(ALLOWED_HOST + path.format(p=p), res)
            except GcpError as e:
                raw[p][res] = []
                errors.append({"project": p, "resource": res, "status": e.status, "message": e.message,
                               "hint": _hint(e)})
            except Exception as e:  # network / auth
                raw[p][res] = []
                errors.append({"project": p, "resource": res, "status": 0, "message": f"{e.__class__.__name__}: {e}", "hint": None})
    return {"raw": raw, "errors": errors}


def _hint(e: GcpError) -> str | None:
    m = e.message
    if "permission" in m.lower() and "compute." in m:
        return "Grant the principal roles/compute.viewer on this project (read-only)."
    if "has not been used" in m or "disabled" in m:
        return "Enable the Compute Engine API on this project."
    return None


# ----------------------------------------------------------------------------- normalisation (pure)
def _last(url: str | None) -> str | None:
    return url.rsplit("/", 1)[-1] if url else None


def _net_id(project: str, name: str) -> str:
    return f"gcp-net-{project}-{name}"


def _sub_id(project: str, region: str, name: str) -> str:
    return f"gcp-sub-{project}-{region}-{name}"


def _vm_id(project: str, name: str) -> str:
    return f"gcp-vm-{project}-{name}"


def _os_of(inst: dict[str, Any]) -> str | None:
    for d in inst.get("disks") or []:
        if d.get("boot"):
            lic = [_last(x) for x in d.get("licenses") or []]
            if lic:
                return lic[0]
    return None


def _crit(labels: dict[str, str], exposed: bool) -> str:
    c = (labels.get("criticality") or labels.get("tier") or "").lower()
    if c in ("critical", "high", "medium", "low"):
        return c
    if c in ("tier0", "tier-0", "prod-critical"):
        return "critical"
    env = (labels.get("env") or labels.get("environment") or "").lower()
    if exposed or env in ("prod", "production"):
        return "high"
    return "medium"


def _ranges_open(ranges: list[str]) -> bool:
    for r in ranges or []:
        try:
            if ipaddress.ip_network(r, strict=False).prefixlen == 0:
                return True
        except ValueError:
            continue
    return False


def _allowed_ports(rule: dict[str, Any]) -> list[str]:
    out = []
    for a in rule.get("allowed") or []:
        proto = a.get("IPProtocol", "?")
        ports = a.get("ports") or ["all"]
        out += [f"{proto}/{p}" for p in ports]
    return out


def normalize(raw: dict[str, Any], *, instance_ids: bool = False) -> dict[str, Any]:
    """Map Compute API payloads to assets + edges. Pure function (unit tested)."""
    assets: dict[str, dict[str, Any]] = {}
    edges: set[tuple[str, str, str, str]] = set()
    exposures: list[dict[str, Any]] = []

    for project, res in raw.items():
        for n in res.get("networks") or []:
            assets[_net_id(project, n["name"])] = {
                "id": _net_id(project, n["name"]), "hostname": n["name"], "category": "network", "asset_type": "GCP VPC network",
                "environment": "cloud", "ip": n.get("IPv4Range"), "vendor": "Google Cloud", "model": n.get("routingConfig", {}).get("routingMode"),
                "criticality": "high", "software": {"project": project, "auto_subnets": n.get("autoCreateSubnetworks")},
                "tags": ["gcp", "vpc"]}
        for s in res.get("subnetworks") or []:
            region = _last(s.get("region")) or "global"
            sid = _sub_id(project, region, s["name"])
            assets[sid] = {"id": sid, "hostname": f"{s['name']} ({region})", "category": "network", "asset_type": "GCP subnet",
                           "environment": "cloud", "ip": s.get("ipCidrRange"), "vendor": "Google Cloud", "model": region,
                           "criticality": "medium", "software": {"project": project, "region": region,
                                                                 "private_google_access": s.get("privateIpGoogleAccess")},
                           "tags": ["gcp", "subnet"]}
            net = _last(s.get("network"))
            if net:
                assets.setdefault(_net_id(project, net), {"id": _net_id(project, net), "hostname": net, "category": "network",
                                                          "asset_type": "GCP VPC network", "environment": "cloud", "vendor": "Google Cloud",
                                                          "criticality": "high", "software": {"project": project}, "tags": ["gcp", "vpc"]})
                edges.add((sid, _net_id(project, net), "routes_through", "medium"))

        vm_by_net: dict[str, list[tuple[str, set[str]]]] = {}
        for inst in res.get("instances") or []:
            vid = _vm_id(project, str(inst["id"]) if instance_ids else inst["name"])
            labels = inst.get("labels") or {}
            tags = set((inst.get("tags") or {}).get("items") or [])
            nics = inst.get("networkInterfaces") or []
            ext = [ac.get("natIP") for nic in nics for ac in nic.get("accessConfigs") or [] if ac.get("natIP")]
            zone = _last(inst.get("zone")) or "?"
            assets[vid] = {
                "id": vid, "hostname": inst["name"], "category": "cloud", "asset_type": "GCP Compute VM", "environment": "cloud",
                "ip": nics[0].get("networkIP") if nics else None, "os": _os_of(inst), "vendor": "Google Cloud",
                "model": _last(inst.get("machineType")), "owner": labels.get("owner") or labels.get("team"),
                "criticality": _crit(labels, bool(ext)), "status": "healthy" if inst.get("status") == "RUNNING" else "degraded",
                "software": {"project": project, "zone": zone, "instance_id": inst.get("id"), "gcp_status": inst.get("status"), "external_ips": ext,
                             "service_accounts": [sa.get("email") for sa in inst.get("serviceAccounts") or []],
                             "labels": labels, "network_tags": sorted(tags), "created": inst.get("creationTimestamp")},
                "tags": sorted({"gcp", *(["external-ip"] if ext else [])} | {f"tag:{t}" for t in tags})}
            for nic in nics:
                net = _last(nic.get("network"))
                sub = nic.get("subnetwork")
                if sub:
                    region = sub.split("/regions/")[1].split("/")[0] if "/regions/" in sub else "global"
                    sid = _sub_id(project, region, _last(sub))
                    if sid in assets:
                        edges.add((vid, sid, "routes_through", "medium"))
                    elif net:
                        edges.add((vid, _net_id(project, net), "routes_through", "medium"))
                elif net:
                    edges.add((vid, _net_id(project, net), "routes_through", "medium"))
                if net:
                    vm_by_net.setdefault(net, []).append((vid, tags))

        # firewall analysis: internet exposure + tag-based east-west reachability
        reach = 0
        for fw in res.get("firewalls") or []:
            if fw.get("disabled") or fw.get("direction", "INGRESS") != "INGRESS" or not fw.get("allowed"):
                continue
            net = _last(fw.get("network"))
            members = vm_by_net.get(net or "", [])
            target_tags = set(fw.get("targetTags") or [])
            accounts = set(fw.get("targetServiceAccounts") or [])
            targets = sorted({v for v, t in members if (not target_tags or t & target_tags)
                              and (not accounts or accounts.intersection(assets[v]["software"]["service_accounts"]))})
            ports = _allowed_ports(fw)
            if _ranges_open(fw.get("sourceRanges") or []):
                for v in targets:
                    exposures.append({"asset_id": v, "rule": fw["name"], "ports": ports})
                    assets[v]["tags"] = sorted(set(assets[v]["tags"]) | {"internet-exposed"})
                    if assets[v].get("criticality") in ("medium", "low"):
                        assets[v]["criticality"] = "high"
                    edges.add(("gcp-internet", v, "exposes", "high"))
            src_tags = set(fw.get("sourceTags") or [])
            if src_tags:
                sources = [v for v, t in members if t & src_tags]
                for s_ in sources:
                    if reach >= MAX_REACH_EDGES:
                        break
                    for t_ in targets:
                        if reach >= MAX_REACH_EDGES:
                            break
                        if s_ != t_ and reach < MAX_REACH_EDGES:
                            edges.add((s_, t_, "can_reach", "medium"))
                            reach += 1

    if any(e[0] == "gcp-internet" for e in edges):
        assets["gcp-internet"] = {"id": "gcp-internet", "hostname": "Internet (0.0.0.0/0)", "category": "network",
                                  "asset_type": "External network", "environment": "network", "criticality": "medium",
                                  "vendor": None, "software": {}, "tags": ["gcp", "external"]}

    from ..host import classifier
    for a in assets.values():
        a.setdefault("zone", "gcp")
        a.setdefault("status", "healthy")
        a["discovery_sources"] = ["gcp_compute_api"]
        cls = classifier.classify_asset(a)
        a.setdefault("software", {})
        a["software"].update({
            "asset_class": cls["asset_class"],
            "classification_tier": cls["classification_tier"],
            "data_sensitivity": cls["data_sensitivity"],
            "governance_gaps": cls["governance_gaps"],
            "risk_score": cls["risk_score"],
            "geo": cls["geo"],
            "applications": cls["applications"],
        })
    return {"assets": list(assets.values()),
            "edges": [{"source": s, "target": t, "relation": r, "criticality": c} for s, t, r, c in sorted(edges)],
            "exposures": exposures,
            "classification": classifier.summary({a["id"]: a for a in assets.values()})}


def posture_findings(norm: dict[str, Any]) -> list[dict[str, Any]]:
    """Derive actionable cloud security posture & governance findings from normalized GCP inventory."""
    findings: list[dict[str, Any]] = []
    assets_by_id = {a["id"]: a for a in norm.get("assets", [])}
    for exp in norm.get("exposures", []):
        aid = exp["asset_id"]
        vm = assets_by_id.get(aid, {})
        ports = ", ".join(exp.get("ports") or ["all"])
        findings.append({
            "id": "GCP-EXP-" + hashlib.sha256(f"{aid}/{exp['rule']}".encode()).hexdigest()[:32],
            "cve": "GCP-PUBLIC-INGRESS",
            "title": f"GCP VM '{vm.get('hostname', aid)}' matches public ingress allow rule '{exp['rule']}' ({ports})",
            "asset_id": aid,
            "software": "GCP VPC Firewall",
            "installed_version": f"Public source range, allowed ports: {ports}",
            "fixed_version": None,
            # The legacy record requires numeric scores. Zero means unscored
            # here; this rule match supplies no CVE or exploitation evidence.
            "cvss": 0.0,
            "exploitability": 0.0,
            "known_exploited": False,
        })

    default_sa_vms = []
    unowned_vms = []
    terminated_vms = []
    for a in norm.get("assets", []):
        if a.get("asset_type") != "GCP Compute VM":
            continue
        sw = a.get("software") or {}
        gaps = sw.get("governance_gaps") or []
        if "default_compute_service_account" in gaps:
            default_sa_vms.append(a)
        if "missing_owner_label" in gaps:
            unowned_vms.append(a)
        if "terminated_unreclaimed_vm" in gaps:
            terminated_vms.append(a)

    if default_sa_vms:
        anchor = next((v for v in default_sa_vms if "internet-exposed" in (v.get("tags") or [])), default_sa_vms[0])
        findings.append({
            "id": "GCP-IAM-DEFAULT-SA",
            "cve": "T1078.004",
            "title": f"{len(default_sa_vms)} GCP VMs (incl. {anchor['hostname']}) run with over-privileged Default Compute Service Account",
            "asset_id": anchor["id"],
            "software": "GCP IAM Service Account",
            "installed_version": "*-compute@developer.gserviceaccount.com",
            "fixed_version": "Bind dedicated least-privilege Workload Service Account per tier",
            "cvss": 7.8,
            "exploitability": 0.76,
            "known_exploited": False,
        })
    if unowned_vms:
        anchor = unowned_vms[0]
        findings.append({
            "id": "GCP-GOV-OWNERSHIP",
            "cve": "T1580",
            "title": f"{len(unowned_vms)} discovered GCP Compute VMs lack mandatory owner/team CMDB attribution labels",
            "asset_id": anchor["id"],
            "software": "GCP Resource Governance",
            "installed_version": "owner=unset",
            "fixed_version": "Apply mandatory labels (owner, team, env, data_classification) via Org Policy",
            "cvss": 6.4,
            "exploitability": 0.52,
            "known_exploited": False,
        })
    if terminated_vms:
        anchor = terminated_vms[0]
        findings.append({
            "id": "GCP-DRIFT-ORPHANED",
            "cve": "T1578",
            "title": f"{len(terminated_vms)} terminated ad-hoc gcloud VMs remain un-reclaimed with attached persistent disks",
            "asset_id": anchor["id"],
            "software": "GCP Compute Lifecycle",
            "installed_version": f"{len(terminated_vms)} TERMINATED instances",
            "fixed_version": "Snapshot & reclaim idle ad-hoc lab instances older than TTL",
            "cvss": 5.3,
            "exploitability": 0.38,
            "known_exploited": False,
        })
    return findings


# ----------------------------------------------------------------------------- persistence
def persist(norm: dict[str, Any]) -> dict[str, int]:
    from ..db import Asset, Dependency, Vulnerability, session_scope, utcnow

    cols = {c.key for c in Asset.__table__.columns}
    added = updated = new_edges = cloud_vulns = 0
    tier_conf = {"known_managed": 0.99, "known_unmanaged": 0.88, "unknown_authorized": 0.76, "unknown_unauthorized": 0.68}
    with session_scope() as s:
        all_assets = {x.id: x for x in s.query(Asset).all()}
        for a in norm["assets"]:
            row = s.get(Asset, a["id"])
            fields = {k: v for k, v in a.items() if k in cols}
            tier = (a.get("software") or {}).get("classification_tier", "known_managed")
            managed = tier == "known_managed"
            conf = tier_conf.get(tier, 0.9)
            if row is None:
                s.add(Asset(**fields, known=True, managed=managed, classification_confidence=conf,
                            first_seen=utcnow(), last_seen=utcnow()))
                added += 1
            else:
                for k, v in fields.items():
                    if k == "status" and row.status not in ("healthy", "degraded"):
                        continue  # keep incident-driven status
                    setattr(row, k, v)
                row.managed = managed
                row.classification_confidence = conf
                row.last_seen = utcnow()
                updated += 1
        s.flush()

        # Bridge live host node <-> matching GCP Compute VM (same IP or hostname)
        live_hosts = [x for x in all_assets.values() if "this-host" in (x.tags or []) or x.id.startswith("host-")]
        bridge_edges: list[dict[str, str]] = []
        for lh in live_hosts:
            for a in norm["assets"]:
                if a.get("asset_type") == "GCP Compute VM" and (
                    (lh.ip and a.get("ip") == lh.ip) or (lh.hostname and a.get("hostname", "").lower() == lh.hostname.lower())
                ):
                    bridge_edges.append({"source": lh.id, "target": a["id"], "relation": "hosted_on_cloud_vm", "criticality": "critical"})
                    bridge_edges.append({"source": a["id"], "target": lh.id, "relation": "hosts_runtime", "criticality": "critical"})

        existing = {(d.source, d.target, d.relation) for d in s.query(Dependency).all()}
        for e in list(norm["edges"]) + bridge_edges:
            if (e["source"], e["target"], e["relation"]) not in existing:
                s.add(Dependency(source=e["source"], target=e["target"], relation=e["relation"],
                                 criticality=e["criticality"], discovered=True))
                existing.add((e["source"], e["target"], e["relation"]))
                new_edges += 1

        # Persist GCP cloud posture findings and prune stale GCP-* rows
        existing_vulns = {v.id: v for v in s.query(Vulnerability).all()}
        gcp_findings = posture_findings(norm)
        current_ids = {vf["id"] for vf in gcp_findings}
        for vid, vrow in list(existing_vulns.items()):
            if vid.startswith("GCP-") and vid not in current_ids and vrow.status == "open":
                s.delete(vrow)
        for vf in gcp_findings:
            vrow = existing_vulns.get(vf["id"])
            if vrow is None:
                s.add(Vulnerability(**vf, status="open"))
                cloud_vulns += 1
            elif vrow.status == "open":
                for k, val in vf.items():
                    setattr(vrow, k, val)

        from ..cloud_findings import reconcile
        reconcile(s)
    from ..graphsvc import invalidate_cache
    invalidate_cache()
    return {"assets_added": added, "assets_updated": updated, "edges_added": new_edges, "cloud_findings": cloud_vulns}


def sync() -> dict[str, Any]:
    """Collect -> normalise -> persist. Never raises; returns a summary with errors."""
    with _lock:
        t0 = time.time()
        projects = project_ids()
        if not enabled() or not projects:
            summary = {"ok": False, "skipped": True, "reason": "GCP discovery not configured: run `gcloud auth login` or set GOOGLE_APPLICATION_CREDENTIALS",
                       "projects": projects, "errors": []}
        else:
            got = collect(projects)
            norm = normalize(got["raw"])
            counts = persist(norm) if not got["errors"] else {}
            by_type: dict[str, int] = {}
            for a in norm["assets"]:
                by_type[a["asset_type"]] = by_type.get(a["asset_type"], 0) + 1
            summary = {"ok": not got["errors"], "auth_mode": auth_mode(), "partial": bool(got["errors"]) and bool(norm["assets"]),
                       "projects": projects, "by_type": by_type, "edges": len(norm["edges"]),
                       "exposures": norm["exposures"], "errors": got["errors"], **counts,
                       "duration_ms": int((time.time() - t0) * 1000)}
        from ..db import utcnow
        _state.update(last_sync=utcnow().isoformat() + "Z", last_summary=summary,
                      last_error=(summary["errors"][0]["message"] if summary.get("errors") else None))
        return summary
