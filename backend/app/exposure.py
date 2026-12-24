"""Read-only observation history for public TCP administration on GCP VMs."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections import defaultdict
from ipaddress import IPv4Address

ADMIN_PORTS = {22, 3389}
SOURCE = "gcp_compute_vpc_configuration"

SCHEMA = """
    CREATE TABLE IF NOT EXISTS exposure_workspace(
        project TEXT PRIMARY KEY, workspace TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS exposure_snapshot(
        project TEXT PRIMARY KEY, observed_at REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS exposure(
        project TEXT NOT NULL, id TEXT NOT NULL, status TEXT NOT NULL,
        body TEXT NOT NULL, PRIMARY KEY(project, id)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS exposure_history(
        project TEXT NOT NULL, id TEXT NOT NULL, at REAL NOT NULL,
        body TEXT NOT NULL, PRIMARY KEY(project, id, at)) WITHOUT ROWID;
"""


def retain_projects(db: sqlite3.Connection, workspaces: dict[str, str]) -> None:
    """Prevent historic evidence following a project into a different workspace."""
    for project, previous_owner in db.execute("SELECT project,workspace FROM exposure_workspace").fetchall():
        if workspaces.get(project) == previous_owner:
            continue
        db.execute("DELETE FROM exposure_history WHERE project=?", (project,))
        db.execute("DELETE FROM exposure WHERE project=?", (project,))
        db.execute("DELETE FROM exposure_snapshot WHERE project=?", (project,))
        db.execute("DELETE FROM exposure_workspace WHERE project=?", (project,))
    db.executemany("INSERT OR IGNORE INTO exposure_workspace VALUES (?,?)", workspaces.items())


def _public_admin_ports(rule: dict) -> list[int]:
    if rule.get("direction", "INGRESS") != "INGRESS" or rule.get("disabled"):
        return []
    ranges = rule.get("sourceRanges") or []
    default_public = not (ranges or rule.get("sourceTags") or rule.get("sourceServiceAccounts"))
    if "0.0.0.0/0" not in ranges and not default_public:
        return []
    # The first cohort is intentionally limited to unrestricted IPv4 destinations.
    if set(rule.get("destinationRanges") or []) - {"0.0.0.0/0"}:
        return []
    found = set()
    for allowed in rule.get("allowed") or []:
        protocol = allowed.get("IPProtocol", "").lower()
        if protocol == "all" or (protocol in {"tcp", "6"} and not allowed.get("ports")):
            return sorted(ADMIN_PORTS)
        if protocol not in {"tcp", "6"}:
            continue
        for interval in allowed["ports"]:
            match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", interval)
            if match is None:
                continue
            low = int(match[1])
            high = int(match[2] or match[1])
            if 0 <= low <= high <= 65535:
                found.update(port for port in ADMIN_PORTS if low <= port <= high)
    return sorted(found)


def _public_ipv4(nic: dict) -> bool:
    return any(
        cfg.get("natIP") and IPv4Address(cfg["natIP"]).is_global
        for cfg in nic.get("accessConfigs") or []
    )


def _network(value: str) -> str:
    # Compute sometimes uses abbreviated links. Keep the project in the key.
    return value.split("projects/", 1)[-1]


def candidates(project: str, raw: dict) -> dict[str, dict]:
    """Check configuration-only candidates. This never asserts effective access."""
    instances = defaultdict(list)
    for vm in raw["instances"]:
        if vm.get("status") != "RUNNING":
            continue
        networks = {
            _network(nic["network"]) for nic in vm.get("networkInterfaces") or []
            if nic.get("network") and _public_ipv4(nic)
        }
        for network in networks:
            instances[network].append(vm)
    records = {}
    for rule in raw["firewalls"]:
        ports = _public_admin_ports(rule)
        if not ports or not rule.get("network"):
            continue
        network = _network(rule["network"])
        # Limit this detector to project-owned VPC rules and interfaces.
        if not network.startswith(f"{project}/global/networks/"):
            continue
        tags = set(rule.get("targetTags") or [])
        accounts = set(rule.get("targetServiceAccounts") or [])
        for vm in instances[network]:
            if tags and tags.isdisjoint((vm.get("tags") or {}).get("items") or []):
                continue
            if accounts and accounts.isdisjoint(sa.get("email") for sa in vm.get("serviceAccounts") or []):
                continue
            zone = (vm.get("zone") or "").rsplit("/", 1)[-1]
            rule_id = str(rule.get("id") or rule["name"])
            identity = json.dumps([project, zone, str(vm["id"]), rule_id])
            exposure_id = hashlib.sha256(identity.encode()).hexdigest()
            labels = vm.get("labels") or {}
            records[exposure_id] = {
                "id": exposure_id, "project": project, "asset": vm["name"],
                "asset_id": f"gcp-vm-{project}-{vm['id']}", "zone": zone,
                "owner": labels.get("owner") or labels.get("team"), "rule": rule["name"],
                "rule_id": rule_id, "ports": ports, "network": network,
                "rule_priority": rule.get("priority"), "source": SOURCE,
                "effective_access": "unknown",
            }
    return records


def reconcile(db: sqlite3.Connection, project: str, observed_at: float, observed: dict[str, dict]) -> None:
    """Persist only complete snapshots inside the caller's inventory transaction."""
    previous = {
        rid: json.loads(body)
        for rid, body in db.execute("SELECT id,body FROM exposure WHERE project=?", (project,))
    }
    for rid, record in observed.items():
        prior = previous.pop(rid, None)
        reopened = bool(prior and prior["status"] == "no_longer_observed")
        event = None
        if prior is None:
            event = "observed"
        elif reopened:
            event = "reopened"
        elif any(prior.get(key) != value for key, value in record.items()):
            event = "observed"
        record.update(
            status="candidate", first_seen=prior["first_seen"] if prior else observed_at,
            last_seen=observed_at, changed_at=observed_at if event else prior["changed_at"],
            reopened=(prior["reopened"] if prior else 0) + int(reopened),
        )
        _save(db, project, record, observed_at, event)
    for prior in previous.values():
        if prior["status"] == "candidate":
            prior.update(status="no_longer_observed", changed_at=observed_at)
            _save(db, project, prior, observed_at, "no_longer_observed")
    db.execute("INSERT OR REPLACE INTO exposure_snapshot VALUES (?,?)", (project, observed_at))


def _save(db: sqlite3.Connection, project: str, record: dict, at: float, event: str | None) -> None:
    db.execute("INSERT OR REPLACE INTO exposure VALUES (?,?,?,?)",
               (project, record["id"], record["status"], json.dumps(record)))
    if event:
        db.execute("INSERT INTO exposure_history VALUES (?,?,?,?)",
                   (project, record["id"], at, json.dumps({**record, "at": at, "event": event})))
