"""Unified Asset & Configuration Item (CI) Classification Engine.

Classifies IT, OT, Host, Network, and Google Cloud assets across:
1. 2x2 Governance & Management Matrix (`classification_tier`):
   - `known_managed`:        Registered/sanctioned asset enrolled in management & telemetry agents
   - `known_unmanaged`:      Sanctioned program/app asset missing owner or management enrollment
   - `unknown_authorized`:   Ad-hoc / shadow cloud or LAN asset (`vm_add-gcloud`, ARP) without CMDB tags
   - `unknown_unauthorized`: Rogue process, suspicious listener, or unowned internet-exposed CI with broad IAM

2. Functional CI / Workload Class (`asset_class`):
   ai_soc_platform | dfir_forensics | cicd_orchestrator | ai_gpu_compute | dev_workstation |
   cloud_network | cloud_compute | web_server | database | security_tool | identity |
   remote_access | messaging | file_sharing | dns | monitoring | workload | system | network | unknown

3. Risk Score (0-100), Data Sensitivity Tier, Governance Gaps, and Geo-Location Insights.
"""
from __future__ import annotations

from typing import Any

# --- port -> (application_class, service_name)
PORT_CLASS: dict[int, tuple[str, str]] = {
    21:    ("file_sharing",   "FTP"),
    22:    ("remote_access",  "SSH"),
    23:    ("remote_access",  "Telnet"),
    25:    ("messaging",      "SMTP"),
    53:    ("dns",            "DNS"),
    80:    ("web_server",     "HTTP"),
    88:    ("identity",       "Kerberos"),
    110:   ("messaging",      "POP3"),
    135:   ("system",         "MS-RPC"),
    139:   ("file_sharing",   "NetBIOS"),
    143:   ("messaging",      "IMAP"),
    389:   ("identity",       "LDAP"),
    443:   ("web_server",     "HTTPS"),
    445:   ("file_sharing",   "SMB"),
    636:   ("identity",       "LDAPS"),
    1433:  ("database",       "MS SQL Server"),
    1521:  ("database",       "Oracle DB"),
    3306:  ("database",       "MySQL"),
    3389:  ("remote_access",  "RDP"),
    5432:  ("database",       "PostgreSQL"),
    5900:  ("remote_access",  "VNC"),
    5985:  ("remote_access",  "WinRM HTTP"),
    5986:  ("remote_access",  "WinRM HTTPS"),
    6379:  ("database",       "Redis"),
    8080:  ("web_server",     "HTTP alt"),
    8088:  ("workload",       "Operations Portal"),
    8443:  ("web_server",     "HTTPS alt"),
    8000:  ("web_server",     "Aegis API"),
    9200:  ("database",       "Elasticsearch"),
    27017: ("database",       "MongoDB"),
    47001: ("system",         "WinRM listener"),
}

PROC_CLASS: dict[str, str] = {
    "iis":         "web_server",
    "w3wp":        "web_server",
    "nginx":       "web_server",
    "apache":      "web_server",
    "httpd":       "web_server",
    "sqlservr":    "database",
    "mysqld":      "database",
    "postgres":    "database",
    "mongod":      "database",
    "redis":       "database",
    "lsass":       "identity",
    "winlogon":    "identity",
    "sshd":        "remote_access",
    "mstsc":       "remote_access",
    "msmpeng":     "security_tool",
    "carbonblack": "security_tool",
    "crowdstrike": "security_tool",
    "splunk":      "monitoring",
    "nxlog":       "monitoring",
    "filebeat":    "monitoring",
    "python":      "workload",
    "node":        "workload",
    "java":        "workload",
    "dotnet":      "workload",
}

GCP_REGION_GEO: dict[str, dict[str, Any]] = {
    "asia-south1":     {"region": "asia-south1", "city": "Mumbai, India", "country": "IN", "lat": 19.076, "lon": 72.877},
    "asia-south2":     {"region": "asia-south2", "city": "Delhi, India", "country": "IN", "lat": 28.613, "lon": 77.209},
    "asia-southeast1": {"region": "asia-southeast1", "city": "Singapore", "country": "SG", "lat": 1.352, "lon": 103.820},
    "asia-east1":      {"region": "asia-east1", "city": "Changhua, Taiwan", "country": "TW", "lat": 24.051, "lon": 120.516},
    "asia-northeast1": {"region": "asia-northeast1", "city": "Tokyo, Japan", "country": "JP", "lat": 35.676, "lon": 139.650},
    "europe-west1":    {"region": "europe-west1", "city": "St. Ghislain, Belgium", "country": "BE", "lat": 50.450, "lon": 3.817},
    "europe-west2":    {"region": "europe-west2", "city": "London, UK", "country": "GB", "lat": 51.507, "lon": -0.128},
    "europe-west3":    {"region": "europe-west3", "city": "Frankfurt, Germany", "country": "DE", "lat": 50.110, "lon": 8.682},
    "us-central1":     {"region": "us-central1", "city": "Iowa, USA", "country": "US", "lat": 41.261, "lon": -95.860},
    "us-east1":        {"region": "us-east1", "city": "South Carolina, USA", "country": "US", "lat": 33.196, "lon": -80.013},
    "us-east4":        {"region": "us-east4", "city": "Northern Virginia, USA", "country": "US", "lat": 39.043, "lon": -77.487},
    "us-west1":        {"region": "us-west1", "city": "Oregon, USA", "country": "US", "lat": 45.594, "lon": -121.178},
    "australia-southeast1": {"region": "australia-southeast1", "city": "Sydney, Australia", "country": "AU", "lat": -33.868, "lon": 151.209},
}


def _infer_geo(asset: dict[str, Any]) -> dict[str, Any]:
    aid = asset.get("id", "")
    sw = asset.get("software") or {}
    ip = asset.get("ip") or ""
    zone_or_region = str(sw.get("zone") or sw.get("region") or "")
    for prefix, geo in GCP_REGION_GEO.items():
        if zone_or_region.startswith(prefix):
            return dict(geo)
    if ip.startswith("203.0.113.") or "documentation" in (asset.get("tags") or []):
        return {"region": "external-c2", "city": "TEST-NET-3 Adversary Relay", "country": "EXT", "lat": 50.110, "lon": 8.682}
    if aid == "gcp-internet" or asset.get("zone") == "internet":
        # Distribute external endpoints realistically across global cloud/CDN hubs by IP octet
        try:
            first = int(ip.split(".")[0]) if "." in ip else 0
        except ValueError:
            first = 0
        if first in (13, 20, 40, 52, 104, 142, 172, 34, 35):
            return {"region": "us-east", "city": "North America Cloud Edge", "country": "US", "lat": 38.907, "lon": -77.036}
        if first in (18, 51, 185, 195):
            return {"region": "eu-west", "city": "European Edge Relay", "country": "DE", "lat": 50.110, "lon": 8.682}
        return {"region": "global-edge", "city": "Global Internet Ingress", "country": "GLB", "lat": 37.774, "lon": -122.419}
    if ip.startswith("10.69.") or ip.startswith("10.80.") or ip.startswith("10.90.") or "this-host" in (asset.get("tags") or []):
        return dict(GCP_REGION_GEO["asia-south1"])
    return {"region": "corp-core", "city": "Enterprise Core DC", "country": "US", "lat": 40.712, "lon": -74.006}


def classify_service_by_port(port: int, process: str = "") -> tuple[str, str]:
    """Return (application_class, service_name) for a port/process combination."""
    if port in PORT_CLASS:
        return PORT_CLASS[port]
    proc_lower = (process or "").lower().replace(".exe", "")
    for hint, cls in PROC_CLASS.items():
        if hint in proc_lower:
            return cls, process or f":{port}"
    from . import probe
    if port in probe.SUSPICIOUS_PORTS:
        return "unknown", f"suspicious:{port}"
    if port > 49152:
        return "system", f"ephemeral:{port}"
    return "unknown", f"unknown:{port}"


def _is_gcp_asset(asset: dict[str, Any]) -> bool:
    aid = asset.get("id", "")
    tags = asset.get("tags") or []
    return aid.startswith("gcp-") or "gcp" in tags or asset.get("zone") == "gcp"


def _classify_gcp_asset(asset: dict[str, Any]) -> dict[str, Any]:
    aid = asset.get("id", "")
    hostname = (asset.get("hostname") or "").lower()
    atype = asset.get("asset_type") or ""
    sw = asset.get("software") or {}
    labels = sw.get("labels") or {}
    tags = set(asset.get("tags") or [])
    net_tags = set(sw.get("network_tags") or [])
    sas = sw.get("service_accounts") or []
    owner = asset.get("owner") or labels.get("owner") or labels.get("team")
    has_ops_agent = "goog-ops-agent-policy" in labels
    has_app_meta = any(k in labels for k in ("app", "application", "program", "criticality", "tier"))
    gcloud_adhoc = labels.get("goog-ec-src") == "vm_add-gcloud" and not has_app_meta and not owner
    default_sa = any("-compute@developer.gserviceaccount.com" in str(sa) for sa in sas)
    exposed = "internet-exposed" in tags or bool(sw.get("external_ips"))
    gcp_status = sw.get("gcp_status", "RUNNING")

    gaps: list[str] = []
    if not owner and atype == "GCP Compute VM":
        gaps.append("missing_owner_label")
    if default_sa:
        gaps.append("default_compute_service_account")
    if exposed:
        gaps.append("internet_exposed_ingress")
    if gcp_status == "TERMINATED":
        gaps.append("terminated_unreclaimed_vm")
    if gcloud_adhoc:
        gaps.append("adhoc_cli_provisioned_no_cmdb_tags")
    if atype == "GCP Compute VM" and not has_ops_agent and not owner:
        gaps.append("unmanaged_telemetry_agent")

    # Functional CI class
    if atype in ("GCP VPC network", "GCP subnet", "External network") or asset.get("category") == "network":
        app_class = "cloud_network"
        app_name = atype or "Cloud Network"
        tier = "unknown_authorized" if aid == "gcp-internet" else "known_managed"
    else:
        role = (labels.get("role") or "").lower()
        app_lbl = (labels.get("app") or labels.get("application") or labels.get("program") or "").lower()
        if "ai-soc" in app_lbl or hostname.startswith("ai-soc"):
            app_class = "ai_soc_platform"
            app_name = "AI-SOC Security Platform"
        elif "dfir" in app_lbl or hostname.startswith("dfir-"):
            app_class = "dfir_forensics"
            app_name = f"DFIR ({role or 'analysis'})"
        elif role in ("cicd", "orchestrator") or "cicd" in hostname or "orch" in hostname:
            app_class = "cicd_orchestrator"
            app_name = f"Remediation {role.upper() or 'Orchestrator'}"
        elif role == "gpu" or "gpu" in hostname:
            app_class = "ai_gpu_compute"
            app_name = "AI/ML GPU Compute Node"
        elif "web" in net_tags or "web" in hostname:
            app_class = "web_server"
            app_name = "Cloud Web Tier"
        elif "db" in net_tags or "db" in hostname or "sql" in hostname:
            app_class = "database"
            app_name = "Cloud Database Tier"
        elif gcloud_adhoc or role in ("dev", "developer") or labels.get("env") == "dev":
            app_class = "dev_workstation"
            app_name = "Cloud Dev / Lab Workstation"
        else:
            app_class = "cloud_compute"
            app_name = "GCP Compute Instance"

        # 2x2 Governance Tier
        if exposed and not owner and default_sa:
            tier = "unknown_unauthorized"
        elif gcloud_adhoc:
            tier = "unknown_authorized"
        elif owner or (has_app_meta and has_ops_agent):
            tier = "known_managed"
        elif has_app_meta:
            tier = "known_unmanaged"
        else:
            tier = "unknown_authorized"

    # Data sensitivity classification
    crit = asset.get("criticality", "medium")
    if app_class in ("dfir_forensics", "ai_soc_platform", "database", "identity") or crit == "critical":
        sensitivity = "restricted_crown_jewel"
    elif labels.get("env") in ("prod", "production") or app_class == "cicd_orchestrator" or crit == "high":
        sensitivity = "confidential_prod"
    elif tier in ("unknown_authorized", "unknown_unauthorized"):
        sensitivity = "unclassified_shadow"
    else:
        sensitivity = "internal_operational"

    return {
        "asset_class": app_class,
        "app_name": app_name,
        "classification_tier": tier,
        "data_sensitivity": sensitivity,
        "governance_gaps": gaps,
    }


def classify_tier(asset: dict[str, Any]) -> str:
    """Map an asset dict to its 2x2 governance classification tier."""
    if _is_gcp_asset(asset):
        return _classify_gcp_asset(asset)["classification_tier"]

    aid = asset.get("id", "")
    category = asset.get("category", "")
    managed = asset.get("managed", True)
    known = asset.get("known", True)
    tags = asset.get("tags") or []
    zone = asset.get("zone", "")

    if "this-host" in tags or aid.startswith("svc-local-aegis") or aid in ("svc-wl-operations-portal", "wl-ops-portal"):
        return "known_managed"
    if category == "workload":
        return "known_managed"
    if category == "process" or "untrusted-process" in tags:
        return "unknown_unauthorized"
    if category in ("remote", "network") or zone in ("lan", "internet"):
        return "unknown_authorized"
    if zone == "exposed" and "listener" in tags:
        from . import probe
        try:
            port = int(aid.replace("svc-", ""))
            if port in probe.SUSPICIOUS_PORTS:
                return "unknown_unauthorized"
        except (ValueError, AttributeError):
            pass
    if zone == "local" and "listener-group" in tags:
        return "known_managed"
    if known and managed:
        return "known_managed"
    if known and not managed:
        return "known_unmanaged"
    return "unknown_unauthorized"


def compute_risk_score(asset: dict[str, Any], tier: str, gaps: list[str]) -> int:
    """Deterministic CI Risk Score (0-100) combining criticality, exposure, status, and governance."""
    crit_base = {"critical": 34, "high": 24, "medium": 14, "low": 6}.get(asset.get("criticality", "medium"), 12)
    status = asset.get("status", "healthy")
    status_pts = {
        "compromised": 42,
        "suspicious": 30,
        "isolated": 18,
        "degraded": 10,
        "discovered": 12,
        "recovering": 14,
        "recovered": 4,
        "healthy": 0,
    }.get(status, 0)
    tier_pts = {
        "unknown_unauthorized": 26,
        "known_unmanaged": 12,
        "unknown_authorized": 10,
        "known_managed": 0,
    }.get(tier, 8)
    tags = set(asset.get("tags") or [])
    exposure_pts = 22 if ("internet-exposed" in tags or asset.get("zone") == "exposed") else 0
    gap_pts = min(18, len(gaps) * 5)
    vuln_pts = min(20, int(asset.get("open_vulns") or 0) * 8)
    return min(100, crit_base + status_pts + tier_pts + exposure_pts + gap_pts + vuln_pts)


def classify_asset(asset: dict[str, Any]) -> dict[str, Any]:
    """Return enriched classification, governance, geo, and risk fields for any asset."""
    if _is_gcp_asset(asset):
        gcp_cls = _classify_gcp_asset(asset)
        tier = gcp_cls["classification_tier"]
        app_class = gcp_cls["asset_class"]
        app_name = gcp_cls["app_name"]
        gaps = gcp_cls["governance_gaps"]
        sensitivity = gcp_cls["data_sensitivity"]
    else:
        aid = asset.get("id", "")
        category = asset.get("category", "")
        software = dict(asset.get("software") or {})
        tags = list(asset.get("tags") or [])
        tier = classify_tier(asset)
        gaps = []
        if not asset.get("owner") and category in ("server", "service", "ot", "cloud"):
            gaps.append("missing_owner")
        if "untrusted-process" in tags:
            gaps.append("untrusted_executable_path")
        if asset.get("zone") == "exposed":
            gaps.append("network_exposed_listener")

        app_class = "unknown"
        app_name = None
        if "this-host" in tags or category == "server":
            app_class = "system"
            app_name = "Windows Defense Host"
        elif category == "workload":
            app_class = "workload"
            app_name = asset.get("asset_type") or "Protected Workload"
        elif category == "ot":
            app_class = "system"
            app_name = asset.get("asset_type") or "OT Controller"
        elif category == "identity":
            app_class = "identity"
            app_name = asset.get("asset_type") or "Identity Principal"
        elif category == "process":
            proc = (asset.get("asset_type") or "").lower()
            for hint, cls in PROC_CLASS.items():
                if hint in proc:
                    app_class = cls
                    break
            app_name = "Untrusted Process"
        elif category == "service":
            try:
                port = int(aid.replace("svc-", "").split("-")[0])
                proc = software.get("process", "")
                app_class, app_name = classify_service_by_port(port, proc)
            except (ValueError, AttributeError):
                pass
        elif category in ("network", "remote"):
            app_class = "network"
            app_name = asset.get("asset_type") or "Network Node"

        sensitivity = (
            "restricted_crown_jewel" if asset.get("criticality") == "critical"
            else "unclassified_shadow" if tier in ("unknown_unauthorized", "unknown_authorized")
            else "internal_operational"
        )

    software = dict(asset.get("software") or {})
    applications: list[str] = []
    if app_name:
        applications.append(app_name)
    for svc in [software.get("process"), asset.get("os"), asset.get("asset_type")]:
        if svc and svc not in applications:
            applications.append(str(svc))

    geo = _infer_geo(asset)
    risk_score = compute_risk_score(asset, tier, gaps)

    return {
        "asset_class": app_class,
        "classification_tier": tier,
        "data_sensitivity": sensitivity,
        "governance_gaps": gaps,
        "risk_score": risk_score,
        "geo": geo,
        "applications": applications[:5],
    }


def enrich_topology_nodes(nodes: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Add classification fields to all topology nodes in-place (mutates values)."""
    for nid, node in nodes.items():
        cls = classify_asset({"id": nid, **node})
        node.setdefault("software", {})
        node["software"]["asset_class"] = cls["asset_class"]
        node["software"]["classification_tier"] = cls["classification_tier"]
        node["software"]["data_sensitivity"] = cls["data_sensitivity"]
        node["software"]["governance_gaps"] = cls["governance_gaps"]
        node["software"]["risk_score"] = cls["risk_score"]
        node["software"]["geo"] = cls["geo"]
        node["software"]["applications"] = cls["applications"]
        existing_tags = list(node.get("tags") or [])
        tier = cls["classification_tier"]
        if tier not in existing_tags:
            existing_tags.append(tier)
        node["tags"] = existing_tags
    return nodes


def summary(nodes: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Summarise classification, sensitivity, geo distribution, and risk across all nodes."""
    tiers: dict[str, int] = {}
    classes: dict[str, int] = {}
    sensitivity: dict[str, int] = {}
    regions: dict[str, dict[str, Any]] = {}
    high_risk: list[dict[str, Any]] = []

    for nid, node in nodes.items():
        sw = node.get("software") or {}
        if "classification_tier" not in sw:
            cls = classify_asset({"id": nid, **node})
        else:
            cls = sw
        t = cls.get("classification_tier", "unknown")
        c = cls.get("asset_class", "unknown")
        sens = cls.get("data_sensitivity", "internal_operational")
        risk = int(cls.get("risk_score") or 0)
        geo = cls.get("geo") or _infer_geo({"id": nid, **node})

        tiers[t] = tiers.get(t, 0) + 1
        classes[c] = classes.get(c, 0) + 1
        sensitivity[sens] = sensitivity.get(sens, 0) + 1

        reg_key = geo.get("region", "global")
        reg = regions.setdefault(reg_key, {
            "region": reg_key,
            "city": geo.get("city", reg_key),
            "country": geo.get("country", ""),
            "lat": geo.get("lat", 0.0),
            "lon": geo.get("lon", 0.0),
            "assets": 0,
            "threats": 0,
            "max_risk": 0,
        })
        reg["assets"] += 1
        if risk >= 55 or node.get("status") in ("compromised", "suspicious") or t == "unknown_unauthorized":
            reg["threats"] += 1
        reg["max_risk"] = max(reg["max_risk"], risk)

        high_risk.append({
            "id": nid,
            "hostname": node.get("hostname", nid),
            "asset_class": c,
            "tier": t,
            "risk_score": risk,
            "status": node.get("status", "healthy"),
            "zone": node.get("zone", ""),
        })

    high_risk.sort(key=lambda x: -x["risk_score"])
    return {
        "by_tier": tiers,
        "by_class": classes,
        "by_sensitivity": sensitivity,
        "by_region": list(regions.values()),
        "top_risk_entities": high_risk[:10],
        "total": len(nodes),
        "known": tiers.get("known_managed", 0) + tiers.get("known_unmanaged", 0),
        "known_managed": tiers.get("known_managed", 0),
        "known_unmanaged": tiers.get("known_unmanaged", 0),
        "unknown": tiers.get("unknown_authorized", 0) + tiers.get("unknown_unauthorized", 0),
        "unknown_authorized": tiers.get("unknown_authorized", 0),
        "unauthorized": tiers.get("unknown_unauthorized", 0),
    }
