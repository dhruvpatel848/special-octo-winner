"""Reproducible synthetic enterprise ("Helix Dynamics") generator.

Everything is deterministic (seeded RNG + fixed anchor time) and internally consistent:
alerts reference real assets/telemetry, vulnerabilities reference patches in the catalog,
backups reference real files on disk for sandbox-backed assets.
"""
from __future__ import annotations

import hashlib
import random
from datetime import datetime, timedelta
from typing import Any

from .db import (
    AgentVersion,
    Alert,
    Approval,
    Asset,
    AuditEvent,
    Backup,
    Base,
    BusinessService,
    Dependency,
    Evidence,
    Mission,
    Patch,
    Policy,
    TelemetryEvent,
    Vulnerability,
    engine,
    session_scope,
)
from .sandbox import golden_state, sandbox

T0 = datetime(2026, 12, 15, 8, 0, 0)
COMPROMISE_AT = T0 + timedelta(hours=5)
ATTACKER_IP = "203.0.113.66"
EXFIL_IP = "198.51.100.23"

# id, hostname, category, type, env, ip, os, vendor, model, owner, criticality, zone, sandbox, software, known
ASSETS: list[tuple] = [
    ("srv-ad-01", "hx-dc01", "server", "Domain Controller / IdP", "identity", "10.10.1.10", "Windows Server 2022", "Microsoft", "VM", "Identity Team", "critical", "core", "identity", {"helix-idp": "4.2.0"}, True),
    ("srv-web-01", "hx-portal01", "server", "Customer Portal Web", "it", "10.20.1.21", "Ubuntu 22.04", "Canonical", "VM", "Digital Channels", "high", "dmz", "portal", {"helixportal": "2.3.1", "nginx": "1.24.0"}, True),
    ("srv-web-02", "hx-www02", "server", "Marketing Web", "it", "10.20.1.22", "Ubuntu 22.04", "Canonical", "VM", "Marketing", "medium", "dmz", None, {"nginx": "1.24.0", "wordpress": "6.4.1"}, True),
    ("srv-app-01", "hx-payapi01", "server", "Payments API", "it", "10.30.1.31", "RHEL 9.3", "Red Hat", "VM", "Payments Engineering", "high", "app", "app", {"payments-api": "3.8.2", "openssl": "3.0.13"}, True),
    ("srv-app-02", "hx-orders01", "server", "Order Service", "it", "10.30.1.32", "RHEL 9.3", "Red Hat", "VM", "Fulfilment", "high", "app", None, {"orders-svc": "5.1.0", "openjdk": "17.0.8"}, True),
    ("srv-app-03", "hx-payapi-sb", "server", "Payments API Standby", "it", "10.30.1.33", "RHEL 9.3", "Red Hat", "VM", "Payments Engineering", "high", "app", "standby", {"payments-api": "3.8.2"}, True),
    ("srv-db-01", "hx-paydb01", "server", "Payments Database", "it", "10.40.1.41", "RHEL 9.3", "Red Hat", "VM", "Data Platform", "critical", "data", "db", {"postgresql": "15.6"}, True),
    ("srv-db-02", "hx-ordersdb", "server", "Orders Database", "it", "10.40.1.42", "RHEL 9.3", "Red Hat", "VM", "Data Platform", "high", "data", None, {"postgresql": "14.9"}, True),
    ("srv-file-01", "hx-fs01", "server", "File Server", "it", "10.10.2.15", "Windows Server 2019", "Microsoft", "VM", "IT Operations", "medium", "corp", None, {"smb": "3.1.1"}, True),
    ("srv-mail-01", "hx-mx01", "server", "Mail Relay", "it", "10.10.2.25", "Ubuntu 20.04", "Canonical", "VM", "IT Operations", "medium", "corp", None, {"postfix": "3.4.13"}, True),
    ("cld-k8s-prod", "orders-cluster", "cloud", "Kubernetes Cluster", "cloud", "172.16.10.5", "K8s 1.28", "Generic Cloud", "Managed K8s", "Platform Team", "high", "cloud", None, {"kubernetes": "1.28.3"}, True),
    ("cld-fn-billing", "billing-fn", "cloud", "Serverless Function", "cloud", None, "Runtime py3.11", "Generic Cloud", "Function", "Finance Systems", "medium", "cloud", None, {"billing-fn": "1.4.0"}, True),
    ("cld-obj-backup", "immutable-vault", "cloud", "Immutable Backup Vault", "cloud", None, "Object Storage", "Generic Cloud", "Object Lock", "IT Operations", "critical", "cloud", None, {}, True),
    ("cld-db-analytics", "analytics-db", "cloud", "Managed Analytics DB", "cloud", "172.16.20.8", "Managed PostgreSQL", "Generic Cloud", "DBaaS", "Data Platform", "medium", "cloud", None, {"postgresql": "15.4"}, True),
    ("cld-apigw", "public-apigw", "cloud", "API Gateway", "cloud", None, "Managed", "Generic Cloud", "API Gateway", "Platform Team", "high", "cloud", None, {}, True),
    ("net-fw-edge", "hx-fw-edge", "network", "Edge Firewall", "network", "10.0.0.1", "FortiSim OS 7.2", "SimNet", "FW-600", "Network Team", "critical", "edge", None, {"fwos": "7.2.4"}, True),
    ("net-core-sw-01", "hx-core-sw01", "network", "Core Switch", "network", "10.0.0.2", "SimSwitch 17.3", "SimNet", "CS-9500", "Network Team", "critical", "core", None, {"swos": "17.3.1"}, True),
    ("net-vpn-gw", "hx-vpn01", "network", "VPN Gateway", "network", "10.0.0.3", "SimVPN 9.1", "SimNet", "VPN-300", "Network Team", "high", "edge", None, {"vpnos": "9.1.2"}, True),
    ("net-dmz-sw", "hx-dmz-sw", "network", "DMZ Switch", "network", "10.20.0.2", "SimSwitch 16.9", "SimNet", "CS-3850", "Network Team", "medium", "dmz", None, {"swos": "16.9.4"}, True),
    ("net-ot-fw", "hx-ot-fw", "network", "OT Boundary Firewall", "network", "10.50.0.1", "FortiSim OS 7.0", "SimNet", "FW-200R", "OT Engineering", "critical", "ot", None, {"fwos": "7.0.12"}, True),
    ("ot-plc-line1", "plc-line1", "ot", "PLC (Line 1)", "ot", "10.50.1.10", "Firmware", "Rockline-Sim", "CL-5580", "OT Engineering", "critical", "ot", None, {"firmware": "33.011"}, True),
    ("ot-plc-line2", "plc-line2", "ot", "PLC (Line 2)", "ot", "10.50.1.11", "Firmware", "Rockline-Sim", "CL-5580", "OT Engineering", "critical", "ot", None, {"firmware": "32.012"}, True),
    ("ot-historian", "ot-hist01", "ot", "Process Historian", "ot", "10.50.2.20", "Windows Server 2019", "HistoriSim", "PH-2020", "OT Engineering", "high", "ot", None, {"historian": "2020.1"}, True),
    ("ot-eng-ws", "ot-eng01", "ot", "Engineering Workstation", "ot", "10.50.2.30", "Windows 10 LTSC", "Dell-Sim", "Precision", "OT Engineering", "high", "ot", None, {"studio": "32.0"}, True),
    ("ot-sis-01", "sis-line2", "ot", "Safety Instrumented System", "ot", "10.50.1.12", "Firmware", "SafeSim", "SIS-3000", "Process Safety", "critical", "ot", None, {"firmware": "4.1"}, True),
    ("id-svc-payments", "svc-payments", "identity", "Service Account", "identity", None, None, None, None, "Payments Engineering", "high", "identity", None, {}, True),
    ("id-adm-ops", "adm-ops", "identity", "Privileged Admin", "identity", None, None, None, None, "IT Operations", "critical", "identity", None, {}, True),
    ("id-svc-backup", "svc-backup", "identity", "Backup Service Account", "identity", None, None, None, None, "IT Operations", "high", "identity", None, {}, True),
    # Unknown until discovered
    ("unk-srv-17", "ubuntu-legacy", "server", "Unmanaged Server", "it", "10.20.5.17", "Ubuntu 18.04", None, None, None, "medium", "dmz", None, {"openssh": "7.6p1", "apache2": "2.4.29"}, False),
    ("unk-ot-hmi", None, "ot", "HMI Panel", "ot", "10.50.1.21", None, None, None, None, "high", "ot", None, {}, False),
]

DEPENDENCIES: list[tuple[str, str, str, str]] = [
    ("srv-web-01", "srv-app-01", "depends_on", "high"),
    ("srv-web-01", "net-dmz-sw", "routes_through", "medium"),
    ("net-dmz-sw", "net-fw-edge", "routes_through", "high"),
    ("srv-web-02", "net-dmz-sw", "routes_through", "low"),
    ("srv-app-01", "srv-db-01", "stores_data_in", "critical"),
    ("srv-app-01", "srv-ad-01", "authenticates_via", "critical"),
    ("srv-app-01", "id-svc-payments", "runs_as", "high"),
    ("srv-app-01", "net-core-sw-01", "routes_through", "high"),
    ("srv-app-03", "srv-db-01", "stores_data_in", "critical"),
    ("srv-app-03", "srv-ad-01", "authenticates_via", "critical"),
    ("srv-app-03", "id-svc-payments", "runs_as", "high"),
    ("srv-app-03", "srv-app-01", "standby_for", "high"),
    ("srv-db-01", "srv-ad-01", "authenticates_via", "critical"),
    ("srv-db-01", "net-core-sw-01", "routes_through", "critical"),
    ("srv-db-01", "cld-obj-backup", "backs_up_to", "high"),
    ("id-svc-payments", "srv-ad-01", "hosted_by", "high"),
    ("id-adm-ops", "srv-ad-01", "hosted_by", "critical"),
    ("id-svc-backup", "srv-ad-01", "hosted_by", "high"),
    ("cld-obj-backup", "id-svc-backup", "authenticates_via", "high"),
    ("srv-ad-01", "net-core-sw-01", "routes_through", "critical"),
    ("srv-app-02", "srv-db-02", "stores_data_in", "high"),
    ("srv-app-02", "srv-ad-01", "authenticates_via", "high"),
    ("srv-app-02", "cld-k8s-prod", "depends_on", "high"),
    ("srv-db-02", "net-core-sw-01", "routes_through", "high"),
    ("srv-db-02", "cld-obj-backup", "backs_up_to", "medium"),
    ("cld-k8s-prod", "cld-apigw", "depends_on", "medium"),
    ("cld-apigw", "srv-app-01", "depends_on", "high"),
    ("cld-fn-billing", "cld-db-analytics", "stores_data_in", "medium"),
    ("cld-fn-billing", "cld-apigw", "depends_on", "medium"),
    ("cld-db-analytics", "srv-db-02", "replicates_from", "medium"),
    ("srv-file-01", "srv-ad-01", "authenticates_via", "medium"),
    ("srv-mail-01", "srv-ad-01", "authenticates_via", "medium"),
    ("srv-file-01", "net-core-sw-01", "routes_through", "medium"),
    ("net-vpn-gw", "net-fw-edge", "routes_through", "high"),
    ("net-vpn-gw", "srv-ad-01", "authenticates_via", "high"),
    ("net-core-sw-01", "net-fw-edge", "routes_through", "critical"),
    ("net-ot-fw", "net-core-sw-01", "routes_through", "critical"),
    ("ot-plc-line1", "net-ot-fw", "routes_through", "high"),
    ("ot-plc-line2", "net-ot-fw", "routes_through", "high"),
    ("ot-historian", "ot-plc-line1", "reads_from", "medium"),
    ("ot-historian", "ot-plc-line2", "reads_from", "medium"),
    ("ot-eng-ws", "ot-plc-line1", "programs", "high"),
    ("ot-sis-01", "ot-plc-line2", "safeguards", "critical"),
    ("ot-historian", "net-ot-fw", "routes_through", "medium"),
]

BUSINESS_SERVICES = [
    ("bs-payments", "Online Payments", "Card and wallet payment processing for all digital channels.", "tier0", "Payments Engineering", 15, 184000,
     ["srv-web-01", "srv-app-01", "srv-app-03", "srv-db-01", "srv-ad-01", "id-svc-payments", "net-core-sw-01", "net-dmz-sw", "net-fw-edge"], "srv-web-01"),
    ("bs-orders", "Order Fulfilment", "Order capture, picking and shipment orchestration.", "tier1", "Fulfilment", 60, 72000,
     ["srv-app-02", "srv-db-02", "cld-k8s-prod", "srv-ad-01", "net-core-sw-01"], "srv-app-02"),
    ("bs-portal", "Customer Self-Service Portal", "Account management, invoices and support for customers.", "tier1", "Digital Channels", 30, 41000,
     ["srv-web-01", "srv-app-01", "srv-ad-01", "net-dmz-sw"], "srv-web-01"),
    ("bs-line2", "Plant Line 2 Production", "Packaging line 2 control and monitoring at the Riverside plant.", "tier0", "OT Engineering", 30, 96000,
     ["ot-plc-line2", "ot-sis-01", "ot-historian", "net-ot-fw", "unk-ot-hmi"], "ot-plc-line2"),
    ("bs-billing", "Billing & Invoicing", "Monthly billing runs and invoice analytics.", "tier2", "Finance Systems", 240, 12000,
     ["cld-fn-billing", "cld-db-analytics", "cld-apigw", "srv-db-02"], "cld-fn-billing"),
]

# id, cve, title, asset, software, installed, fixed, cvss, expl, kev, patch_id
VULNS = [
    ("VULN-001", "CVE-2026-31337", "HelixPortal server-side template injection (synthetic)", "srv-web-01", "helixportal", "2.3.1", "2.3.4", 9.8, 0.94, True, "PT-001"),
    ("VULN-002", "CVE-2026-10421", "nginx HTTP/2 rapid reset resource exhaustion", "srv-web-01", "nginx", "1.24.0", "1.24.1", 7.5, 0.41, False, "PT-002"),
    ("VULN-003", "CVE-2026-20871", "OpenSSL X.400 type confusion", "srv-app-01", "openssl", "3.0.13", "3.0.14", 7.4, 0.12, False, "PT-003"),
    ("VULN-004", "CVE-2026-22010", "PostgreSQL privilege escalation via extension", "srv-db-01", "postgresql", "15.6", "15.7", 8.8, 0.35, False, "PT-004"),
    ("VULN-005", "CVE-2026-1188", "IdP token signing downgrade", "srv-ad-01", "helix-idp", "4.2.0", "4.2.1", 8.1, 0.22, False, "PT-005"),
    ("VULN-006", "CVE-2026-7742", "WordPress authenticated stored XSS", "srv-web-02", "wordpress", "6.4.1", "6.4.3", 5.4, 0.08, False, "PT-006"),
    ("VULN-007", "CVE-2026-30112", "OpenJDK deserialization gadget", "srv-app-02", "openjdk", "17.0.8", "17.0.10", 8.1, 0.18, False, "PT-007"),
    ("VULN-008", "CVE-2026-1922", "PostgreSQL 14 memory disclosure", "srv-db-02", "postgresql", "14.9", "14.11", 6.5, 0.05, False, "PT-008"),
    ("VULN-009", "CVE-2026-0330", "SMBv3 compression overflow", "srv-file-01", "smb", "3.1.1", "3.1.1-p4", 8.8, 0.31, False, "PT-009"),
    ("VULN-010", "CVE-2026-5521", "Postfix SMTP smuggling", "srv-mail-01", "postfix", "3.4.13", "3.4.21", 5.3, 0.09, False, "PT-010"),
    ("VULN-011", "CVE-2026-6011", "Kubernetes kubelet path traversal", "cld-k8s-prod", "kubernetes", "1.28.3", "1.28.6", 7.2, 0.14, False, "PT-011"),
    ("VULN-012", "CVE-2026-8840", "Billing function dependency RCE (requests-sim)", "cld-fn-billing", "billing-fn", "1.4.0", "1.4.2", 8.0, 0.11, False, "PT-012"),
    ("VULN-013", "CVE-2026-2201", "Managed PostgreSQL logical replication leak", "cld-db-analytics", "postgresql", "15.4", "15.6", 5.9, 0.04, False, "PT-013"),
    ("VULN-014", "CVE-2026-4409", "FortiSim SSL-VPN heap overflow", "net-fw-edge", "fwos", "7.2.4", "7.2.7", 9.6, 0.81, True, "PT-014"),
    ("VULN-015", "CVE-2026-4410", "SimVPN pre-auth command injection", "net-vpn-gw", "vpnos", "9.1.2", "9.1.4", 9.1, 0.66, True, "PT-015"),
    ("VULN-016", "CVE-2026-3307", "SimSwitch web UI CSRF", "net-dmz-sw", "swos", "16.9.4", "16.9.6", 6.1, 0.03, False, "PT-016"),
    ("VULN-017", "CVE-2026-3390", "SimSwitch IOx privilege escalation", "net-core-sw-01", "swos", "17.3.1", "17.3.4", 7.8, 0.07, False, "PT-017"),
    ("VULN-018", "CVE-2026-9101", "OpenSSH regreSSHion-style race (synthetic)", "unk-srv-17", "openssh", "7.6p1", "9.8p1", 8.1, 0.52, True, "PT-018"),
    ("VULN-019", "CVE-2026-9102", "Apache 2.4.29 mod_proxy SSRF", "unk-srv-17", "apache2", "2.4.29", "2.4.59", 7.5, 0.37, False, "PT-019"),
    ("VULN-020", "CVE-2026-1040", "FortiSim OT firewall admin bypass", "net-ot-fw", "fwos", "7.0.12", "7.0.15", 8.6, 0.21, False, "PT-020"),
    ("VULN-021", "CVE-2026-11701", "Rockline-Sim CL-5580 CIP DoS", "ot-plc-line2", "firmware", "32.012", "33.011", 7.5, 0.10, False, None),
    ("VULN-022", "CVE-2026-11702", "Rockline-Sim CL-5580 unauthenticated tag write", "ot-plc-line1", "firmware", "33.011", None, 8.2, 0.12, False, None),
    ("VULN-023", "CVE-2026-11810", "HistoriSim SQL injection", "ot-historian", "historian", "2020.1", "2020.4", 7.1, 0.06, False, None),
    ("VULN-024", "CVE-2026-11811", "Engineering studio project file RCE", "ot-eng-ws", "studio", "32.0", "33.0", 7.8, 0.09, False, None),
    ("VULN-025", "CVE-2026-11900", "SafeSim SIS diagnostic port info leak", "ot-sis-01", "firmware", "4.1", "4.2", 5.3, 0.02, False, None),
]

POLICIES = [
    ("POL-001", "Critical asset containment requires human approval", "Any isolation or disruptive action against an asset with criticality=critical must be approved by a human before execution.", "containment", {"criticality": ["critical"]}),
    ("POL-002", "OT actions are recommendation-only", "Agents may only recommend actions for OT/ICS assets (HMI, historian, engineering workstations). No automated changes are executed in the OT zone.", "ot_safety", {"zones": ["ot"]}),
    ("POL-003", "No automated PLC or safety-controller shutdown", "Automatic shutdown, stop or isolation of PLCs and safety instrumented systems is prohibited in all circumstances.", "ot_safety", {"asset_types": ["PLC (Line 1)", "PLC (Line 2)", "Safety Instrumented System"]}),
    ("POL-004", "Evidence threshold for containment", "Containment requires correlated evidence with confidence >= threshold from at least two independent telemetry sources.", "detection", {"min_confidence": 0.7, "min_sources": 2}),
    ("POL-005", "Snapshot before change", "A verified snapshot/backup must exist before any patch or configuration change; failed verification triggers rollback.", "patching", {}),
    ("POL-006", "Only approved catalog patches", "Only patches marked approved in the local catalog with matching checksum may be installed.", "patching", {}),
    ("POL-007", "Trusted recovery source", "Recovery must use an immutable backup created before the compromise time with verified integrity and clean scan result.", "recovery", {}),
    ("POL-008", "Restart gate", "Restart requires: containment confirmed, patch verified (or compensating control), trusted recovery source and dependency readiness. Timer expiry never authorises restart.", "restart", {}),
    ("POL-009", "Sandbox resource allow-list", "Automated actions may only target project-owned sandbox resources: identity, app, db, portal, standby.", "execution", {"allow": ["identity", "app", "db", "portal", "standby"]}),
    ("POL-010", "Generated agents are least-privilege", "Generated agents cannot modify policies, request new permissions, access network, filesystem or secrets, and require approval before activation.", "agent_factory", {"allowed_permissions": ["read:telemetry", "emit:asset_attributes", "emit:relationships"]}),
    ("POL-011", "Mission closure requires assurance PASS", "A mission cannot be closed as successful unless independent assurance returns PASS on all mandatory checks.", "assurance", {}),
]

CORE_AGENTS = [
    ("defense-orchestrator", "Self-Evolving Defense Orchestrator", ["mission_planning", "agent_selection", "policy_enforcement", "rollback"]),
    ("asset-inventory", "Autonomous Asset Inventory (Agent 1)", ["dhcp", "dns", "edr", "cloud_inventory", "ot_passive_summary", "graph_build"]),
    ("threat-detection", "Shared Threat Detection & Correlation", ["auth_anomaly", "network_anomaly", "vuln_software", "config_drift", "ransomware_fim"]),
    ("threat-containment", "Autonomous Threat Containment (Agent 2)", ["host_isolation", "session_revocation", "credential_rotation", "ot_recommendation"]),
    ("autonomous-patching", "Autonomous Patching (Agent 3)", ["patch_correlation", "snapshot", "controlled_update", "rollback"]),
    ("cyber-recovery", "Autonomous Cyber Recovery (Agent 4)", ["recovery_point_selection", "integrity_validation", "dependency_sequencing", "data_restore"]),
    ("autonomous-restart", "Autonomous Restart (Agent 5)", ["controlled_restart", "failover", "clean_redeploy", "transaction_test"]),
    ("independent-assurance", "Independent Assurance Engine", ["containment_check", "vuln_closure_check", "backup_integrity", "identity_integrity", "service_availability"]),
    ("agent-factory", "Recursive Agent Factory (Agent 6)", ["gap_analysis", "spec_generation", "code_generation", "sandbox_testing", "registration"]),
]


def _mac(rng: random.Random) -> str:
    return "02:" + ":".join(f"{rng.randint(0, 255):02x}" for _ in range(5))


def _telemetry(rng: random.Random) -> list[dict[str, Any]]:
    ev: list[dict[str, Any]] = []
    known_ip = {a[0]: a[5] for a in ASSETS if a[5] and a[14]}
    hostname = {a[0]: a[1] for a in ASSETS}

    def add(ts: datetime, source: str, etype: str, asset: str | None, payload: dict, sev: str = "info",
            raw: str | None = None, parsed: bool = True, parser: str | None = None) -> None:
        ev.append(dict(ts=ts, source=source, event_type=etype, asset_id=asset, payload=payload, severity=sev,
                       raw=raw, parsed=parsed, parser=parser or (source if parsed else None)))

    # --- Attack chain (core, always present) --------------------------------------------
    for i in range(18):
        add(COMPROMISE_AT - timedelta(minutes=40 - i), "auth", "auth_failure", "srv-web-01",
            {"account": "svc-payments", "src_ip": ATTACKER_IP, "geo": "Unrecognised (TEST-NET-3)", "method": "password"}, "low")
    add(COMPROMISE_AT - timedelta(minutes=21), "auth", "auth_success", "srv-web-01",
        {"account": "svc-payments", "src_ip": ATTACKER_IP, "geo": "Unrecognised (TEST-NET-3)", "method": "password", "mfa": False}, "high")
    add(COMPROMISE_AT - timedelta(minutes=19), "edr", "process_start", "srv-web-01",
        {"process": "helixportal-render", "child": "sh -c id", "parent_user": "www-data", "indicator": "template-injection-child-shell (synthetic)"}, "high")
    add(COMPROMISE_AT - timedelta(minutes=12), "netflow", "lateral_connection", "srv-web-01",
        {"src": "10.20.1.21", "dst": "10.30.1.31", "dst_port": 8443, "bytes": 48211, "note": "portal -> payments API using svc-payments"}, "medium")
    add(COMPROMISE_AT - timedelta(minutes=4), "config", "config_change", "srv-db-01",
        {"file": "pg_hba.conf", "change": "auth method token -> trust", "ticket": None, "actor": "svc-payments"}, "high")
    for i in range(6):
        add(COMPROMISE_AT + timedelta(minutes=i), "fim", "mass_file_modification", "srv-db-01",
            {"files_changed": 1200 + i * 310, "extension": ".helixlock", "entropy": 7.92, "indicator": "synthetic ransomware marker"}, "critical")
    add(COMPROMISE_AT + timedelta(minutes=7), "netflow", "outbound_volume", "srv-web-01",
        {"src": "10.20.1.21", "dst": EXFIL_IP, "dst_port": 443, "bytes": 914_000_000, "baseline_bytes": 12_000_000}, "high")
    add(COMPROMISE_AT - timedelta(hours=2), "vuln_scan", "software_observed", "srv-web-01",
        {"software": "helixportal", "version": "2.3.1", "scanner": "local-inventory"}, "medium")

    # --- Discovery evidence for unknown assets ------------------------------------------
    add(T0 + timedelta(hours=1, minutes=3), "dhcp", "lease", None,
        {"ip": "10.20.5.17", "mac": "02:5e:17:aa:41:09", "hostname": "ubuntu-legacy", "vendor_oui": "unknown"})
    add(T0 + timedelta(hours=1, minutes=4), "dns", "query", None,
        {"client_ip": "10.20.5.17", "query": "archive.ubuntu.com", "qtype": "A"})
    add(T0 + timedelta(hours=1, minutes=9), "netflow", "flow", None,
        {"src": "10.20.5.17", "dst": "10.20.1.21", "dst_port": 22, "bytes": 5321})
    add(T0 + timedelta(hours=1, minutes=11), "netflow", "flow", None,
        {"src": "10.20.5.17", "dst": "10.20.0.2", "dst_port": 161, "bytes": 820})
    for i in range(4):
        add(T0 + timedelta(hours=2, minutes=i * 7), "ot_passive", "ot_flow", None,
            {"src": "10.50.1.21", "dst": "10.50.1.11", "protocol": "CIP", "function": "read_tag", "packets": 40 + i})
    add(T0 + timedelta(hours=2, minutes=40), "ot_passive", "ot_flow", None,
        {"src": "10.50.1.21", "dst": "10.50.0.1", "protocol": "TCP/44818", "function": "session", "packets": 12})

    # --- Unsupported proprietary passive OT telemetry (needs a specialist parser) --------
    raw_devices = [
        ("10.50.1.21", "10.50.1.11", "Rockline-Sim", "PanelView-Sim 7", "HMI", "8.2.1", "LINE2_TEMP", "0x4C"),
        ("10.50.1.21", "10.50.1.11", "Rockline-Sim", "PanelView-Sim 7", "HMI", "8.2.1", "LINE2_SPEED", "0x4D"),
        ("10.50.1.21", "10.50.1.12", "Rockline-Sim", "PanelView-Sim 7", "HMI", "8.2.1", "SIS_STATUS", "0x4C"),
        ("10.50.2.30", "10.50.1.10", "Dell-Sim", "Precision 7680", "EWS", "32.0", "LINE1_PROG", "0x52"),
        ("10.50.2.20", "10.50.1.10", "HistoriSim", "PH-2020", "HIST", "2020.1", "LINE1_ALL", "0x4C"),
        ("10.50.2.20", "10.50.1.11", "HistoriSim", "PH-2020", "HIST", "2020.1", "LINE2_ALL", "0x4C"),
        ("10.50.1.10", "10.50.2.20", "Rockline-Sim", "CL-5580", "PLC", "33.011", "IDENTITY", "0x01"),
        ("10.50.1.11", "10.50.2.20", "Rockline-Sim", "CL-5580", "PLC", "32.012", "IDENTITY", "0x01"),
        ("10.50.1.12", "10.50.2.20", "SafeSim", "SIS-3000", "SIS", "4.1", "IDENTITY", "0x01"),
    ]
    for i in range(36):
        src, dst, vendor, model, role, fw, tag, svc = raw_devices[i % len(raw_devices)]
        ts = T0 + timedelta(hours=1, minutes=17 + i * 6)
        raw = (f"CIPX/2|ts={ts.strftime('%Y%m%dT%H%M%S')}|src={src}|dst={dst}|svc={svc}|vend={vendor}"
               f"|prod={model}|role={role}|fw={fw}|tag={tag}|seq={1000 + i}")
        add(ts, "ot_passive_raw", "unparsed_frame", None, {"format": "CIPX/2", "collector": "ot-tap-01"}, raw=raw, parsed=False)

    # --- Baseline noise to reach exactly 500 events --------------------------------------
    asset_ids = [a[0] for a in ASSETS if a[14] and a[2] in ("server", "network") and a[5]]
    cloud_ids = [a[0] for a in ASSETS if a[2] == "cloud"]
    ot_ids = [a[0] for a in ASSETS if a[2] == "ot" and a[14]]
    accounts = ["svc-payments", "adm-ops", "svc-backup", "j.alvarez", "m.chen", "s.okafor", "r.lindqvist"]
    sources = ["dhcp", "dns", "edr", "cloud_inventory", "ot_passive", "auth", "netflow", "config"]
    while len(ev) < 500:
        src = rng.choice(sources)
        ts = T0 + timedelta(minutes=rng.randint(0, 600))
        if src == "dhcp":
            aid = rng.choice(asset_ids)
            add(ts, "dhcp", "lease", aid, {"ip": known_ip[aid], "hostname": hostname[aid], "mac": _mac(rng)})
        elif src == "dns":
            aid = rng.choice(asset_ids)
            add(ts, "dns", "query", aid, {"client_ip": known_ip[aid], "query": rng.choice(["updates.helix.internal", "idp.helix.internal", "api.helix.internal", "time.helix.internal"]), "qtype": "A"})
        elif src == "edr":
            aid = rng.choice([a for a in asset_ids if a.startswith("srv")])
            add(ts, "edr", rng.choice(["heartbeat", "process_start"]), aid, {"process": rng.choice(["sshd", "nginx", "java", "postgres", "svchost.exe", "python3"]), "agent": "edr-sim 5.2"})
        elif src == "cloud_inventory":
            aid = rng.choice(cloud_ids)
            add(ts, "cloud_inventory", "resource_snapshot", aid, {"resource": aid, "region": "region-sim-1", "tags": {"owner": "platform"}})
        elif src == "ot_passive":
            aid = rng.choice(ot_ids)
            add(ts, "ot_passive", "ot_flow", aid, {"src": known_ip.get(aid), "dst": "10.50.2.20", "protocol": "CIP", "function": "read_tag", "packets": rng.randint(5, 80)})
        elif src == "auth":
            aid = rng.choice([a for a in asset_ids if a.startswith("srv")])
            ok = rng.random() > 0.08
            add(ts, "auth", "auth_success" if ok else "auth_failure", aid, {"account": rng.choice(accounts), "src_ip": f"10.10.{rng.randint(1, 4)}.{rng.randint(10, 250)}", "geo": "HQ", "method": rng.choice(["kerberos", "password+mfa", "certificate"])})
        elif src == "netflow":
            aid = rng.choice(asset_ids)
            add(ts, "netflow", "flow", aid, {"src": known_ip[aid], "dst": f"10.{rng.choice([10, 30, 40])}.1.{rng.randint(10, 50)}", "dst_port": rng.choice([443, 5432, 8443, 88, 389]), "bytes": rng.randint(800, 250000)})
        else:
            aid = rng.choice(asset_ids)
            add(ts, "config", "config_change", aid, {"file": rng.choice(["sshd_config", "nginx.conf", "app.yaml", "ntp.conf"]), "change": "approved change", "ticket": f"CHG-{rng.randint(10000, 99999)}", "actor": "adm-ops"})
    ev.sort(key=lambda e: e["ts"])
    return ev[:500]


ALERTS = [
    ("ALR-001", COMPROMISE_AT - timedelta(minutes=21), "AUTH-BRUTE-SUCCESS", "Brute force followed by successful login (svc-payments)", "srv-web-01", "high", 0.82, "Credential Access", "T1110", {"src_ip": ATTACKER_IP, "failures": 18}),
    ("ALR-002", COMPROMISE_AT - timedelta(minutes=19), "EDR-CHILD-SHELL", "Web process spawned shell (template injection pattern)", "srv-web-01", "high", 0.88, "Execution", "T1059", {"process": "helixportal-render"}),
    ("ALR-003", COMPROMISE_AT - timedelta(minutes=12), "NET-LATERAL", "Unusual lateral connection portal -> payments API", "srv-app-01", "medium", 0.64, "Lateral Movement", "T1021", {"dst_port": 8443}),
    ("ALR-004", COMPROMISE_AT - timedelta(minutes=4), "CFG-UNAUTH-CHANGE", "pg_hba.conf changed without change ticket", "srv-db-01", "high", 0.9, "Defense Evasion", "T1562", {"file": "pg_hba.conf"}),
    ("ALR-005", COMPROMISE_AT + timedelta(minutes=2), "FIM-RANSOMWARE", "Mass file modification with high entropy", "srv-db-01", "critical", 0.95, "Impact", "T1486", {"extension": ".helixlock"}),
    ("ALR-006", COMPROMISE_AT + timedelta(minutes=7), "NET-EXFIL-VOLUME", "Outbound volume 76x baseline to external host", "srv-web-01", "high", 0.79, "Exfiltration", "T1048", {"dst": EXFIL_IP}),
    ("ALR-007", T0 + timedelta(hours=1, minutes=9), "NET-UNKNOWN-HOST", "Traffic from unregistered host 10.20.5.17", None, "medium", 0.6, "Discovery", "T1046", {"ip": "10.20.5.17"}),
    ("ALR-008", T0 + timedelta(hours=2), "OT-UNKNOWN-TALKER", "Unregistered device reading PLC line 2 tags", "ot-plc-line2", "medium", 0.58, "Discovery", "T0846", {"src": "10.50.1.21"}),
    ("ALR-009", T0 + timedelta(hours=3, minutes=12), "AUTH-MFA-FATIGUE", "Repeated MFA pushes for j.alvarez (user confirmed legitimate)", "srv-file-01", "low", 0.35, "Credential Access", "T1621", {}),
    ("ALR-010", T0 + timedelta(hours=1, minutes=48), "VULN-KEV-EXPOSED", "Known-exploited vulnerability exposed on edge firewall", "net-fw-edge", "high", 0.7, "Initial Access", "T1190", {"cve": "CVE-2026-4409"}),
    ("ALR-011", T0 + timedelta(hours=4, minutes=2), "DNS-RARE-DOMAIN", "Rare domain lookup from mail relay (benign CDN)", "srv-mail-01", "low", 0.3, "Command and Control", "T1071", {}),
    ("ALR-012", T0 + timedelta(hours=2, minutes=26), "CLOUD-PUBLIC-BUCKET", "Analytics export bucket policy review", "cld-db-analytics", "low", 0.4, "Collection", "T1530", {}),
    ("ALR-013", T0 + timedelta(hours=6, minutes=40), "EDR-PS-ENCODED", "Encoded PowerShell on file server (admin script)", "srv-file-01", "medium", 0.45, "Execution", "T1059.001", {}),
    ("ALR-014", T0 + timedelta(hours=3, minutes=55), "VPN-IMPOSSIBLE-TRAVEL", "Impossible travel for r.lindqvist (VPN egress change)", "net-vpn-gw", "medium", 0.5, "Initial Access", "T1078", {}),
    ("ALR-015", T0 + timedelta(hours=7, minutes=5), "K8S-PRIV-POD", "Privileged pod scheduled in orders namespace", "cld-k8s-prod", "medium", 0.55, "Privilege Escalation", "T1611", {}),
]


ENV_TABLES = [Asset, Dependency, BusinessService, TelemetryEvent, Vulnerability, Patch, Backup, Alert, Policy]


def reset_database(full: bool) -> None:
    tables = None if full else [m.__table__ for m in ENV_TABLES]
    with engine.begin() as connection:
        # sqlite3's legacy mode does not start a transaction for DDL.
        # Concurrent readers must never see a partially dropped schema.
        if not connection.connection.driver_connection.in_transaction:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
        Base.metadata.drop_all(connection, tables=tables)
        Base.metadata.create_all(connection)
    if not full:
        with session_scope() as s:  # pending approvals of old missions can no longer be acted on
            s.query(Approval).filter(Approval.status == "pending").update({"status": "expired"})
            s.query(AgentVersion).filter(AgentVersion.status == "pending_approval").update({"status": "rejected"})


def seed_all(reset_sandbox: bool = True, full: bool = True) -> dict[str, int]:
    """full=True wipes everything (incl. mission history + registry); full=False resets only the enterprise environment."""
    rng = random.Random(20261215)
    reset_database(full)
    if reset_sandbox:
        sandbox.reset()
    with session_scope() as s:
        has_core = s.query(AgentVersion).filter(AgentVersion.kind == "core").count() > 0
    with session_scope() as s:
        for a in ASSETS:
            (aid, host, cat, atype, env, ip, os_, vendor, model, owner, crit, zone, sbx, sw, known) = a
            s.add(Asset(id=aid, hostname=host or "unknown", category=cat, asset_type=atype, environment=env, ip=ip,
                        mac=_mac(rng) if ip else None, os=os_, vendor=vendor, model=model, owner=owner,
                        criticality=crit, zone=zone, known=known, managed=known, sandbox_service=sbx, software=sw,
                        status="healthy", classification_confidence=1.0 if known else 0.0,
                        firmware=sw.get("firmware"), tags=[env, zone],
                        discovery_sources=["cmdb"] if known else [],
                        first_seen=T0 - timedelta(days=rng.randint(30, 900)) if known else None,
                        last_seen=T0 + timedelta(hours=9) if known else None))
        s.flush()
        for src, dst, rel, crit in DEPENDENCIES:
            s.add(Dependency(source=src, target=dst, relation=rel, criticality=crit))
        for bs in BUSINESS_SERVICES:
            s.add(BusinessService(id=bs[0], name=bs[1], description=bs[2], tier=bs[3], owner=bs[4], rto_minutes=bs[5],
                                  revenue_per_hour=bs[6], assets=bs[7], entry_asset=bs[8]))
        for e in _telemetry(rng):
            s.add(TelemetryEvent(**e))
        for v in VULNS:
            s.add(Vulnerability(id=v[0], cve=v[1], title=v[2], asset_id=v[3], software=v[4], installed_version=v[5],
                                fixed_version=v[6], cvss=v[7], exploitability=v[8], known_exploited=v[9], patch_id=v[10]))
        for v in VULNS:
            if not v[10]:
                continue
            asset = next(a for a in ASSETS if a[0] == v[3])
            cfg = {"template_eval": False, "debug": False, "requires": {"libhelix": "3.0"}} if v[10] == "PT-001" else {}
            body = f"{v[10]}:{v[4]}:{v[5]}->{v[6]}:{sorted(cfg.items())}"
            s.add(Patch(id=v[10], name=f"{v[4]} {v[6]} security update", software=v[4], from_version=v[5],
                        to_version=v[6], approved=v[10] not in ("PT-019",), requires_reboot=v[4] in ("helixportal", "openssl", "postgresql"),
                        maintenance_window="emergency" if v[9] else "any", compatible_os=[asset[6]] if asset[6] else [],
                        sha256=hashlib.sha256(body.encode()).hexdigest(), config_changes=cfg))
        # Backups: real files for sandbox-backed assets
        id_data = golden_state("identity")["data"]
        db_data = golden_state("db")["data"]
        backups = [
            ("BKP-001", "srv-db-01", T0 - timedelta(hours=36), "full", db_data, "db"),
            ("BKP-002", "srv-db-01", T0 - timedelta(hours=12), "incremental", db_data, "db"),
            ("BKP-003", "srv-db-01", COMPROMISE_AT + timedelta(hours=1), "incremental", None, "db"),
            ("BKP-004", "srv-ad-01", T0 - timedelta(hours=24), "full", id_data, "identity"),
            ("BKP-005", "srv-ad-01", T0 - timedelta(hours=6), "incremental", id_data, "identity"),
            ("BKP-006", "srv-app-01", T0 - timedelta(hours=24), "snapshot", golden_state("app"), "app"),
            ("BKP-007", "srv-web-01", T0 - timedelta(hours=48), "snapshot", golden_state("portal"), "portal"),
            ("BKP-008", "srv-db-02", T0 - timedelta(hours=24), "full", None, None),
            ("BKP-009", "ot-historian", T0 - timedelta(hours=72), "full", None, None),
            ("BKP-010", "cld-k8s-prod", T0 - timedelta(hours=24), "snapshot", None, None),
        ]
        for bid, aid, ts, kind, data, svc in backups:
            path, digest, scan = None, hashlib.sha256(bid.encode()).hexdigest(), "clean"
            if data is not None:
                path, digest = sandbox.write_backup_file(bid, svc, data)
            if bid == "BKP-003":  # taken after compromise: contains encrypted rows
                tainted = {"records": [{"id": f"row-{i}", "encrypted": True} for i in range(32)]}
                path, digest = sandbox.write_backup_file(bid, "db", tainted)
                scan = "suspicious: high-entropy content"
            s.add(Backup(id=bid, asset_id=aid, created_at=ts, kind=kind, immutable=bid not in ("BKP-006",),
                         size_mb=rng.randint(200, 9000), sha256=digest, location="cld-obj-backup" if path else "vault-sim",
                         file_path=path, malware_scan=scan))
        for al in ALERTS:
            s.add(Alert(id=al[0], ts=al[1], rule=al[2], title=al[3], asset_id=al[4], severity=al[5], confidence=al[6],
                        tactic=al[7], technique=al[8], evidence=al[9],
                        status="false_positive" if al[0] in ("ALR-009", "ALR-011") else "new"))
        for p in POLICIES:
            s.add(Policy(id=p[0], name=p[1], description=p[2], category=p[3], params=p[4]))
        for name, desc, caps in ([] if has_core else CORE_AGENTS):
            s.add(AgentVersion(name=name, version="1.0.0", kind="core", status="active", description=desc,
                               capabilities=caps, permissions=["sandbox:allow-listed"] if name in (
                                   "threat-containment", "autonomous-patching", "cyber-recovery", "autonomous-restart") else ["read:*"],
                               activated_at=T0, generated_by="built-in"))
    return counts()


def counts() -> dict[str, int]:
    with session_scope() as s:
        return {
            "assets": s.query(Asset).count(),
            "known_assets": s.query(Asset).filter(Asset.known.is_(True)).count(),
            "dependencies": s.query(Dependency).count(),
            "telemetry": s.query(TelemetryEvent).count(),
            "vulnerabilities": s.query(Vulnerability).count(),
            "alerts": s.query(Alert).count(),
            "patches": s.query(Patch).count(),
            "backups": s.query(Backup).count(),
            "business_services": s.query(BusinessService).count(),
            "policies": s.query(Policy).count(),
            "missions": s.query(Mission).count(),
            "approvals": s.query(Approval).count(),
            "audit": s.query(AuditEvent).count(),
            "evidence": s.query(Evidence).count(),
        }
