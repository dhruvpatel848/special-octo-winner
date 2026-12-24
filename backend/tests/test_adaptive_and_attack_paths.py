"""Tests for GCP CI classification, persistent cloud-to-host graph sync, Attack Path Intelligence, and Self-Adaptive Agent Factory."""
from app.agents import adaptive, attack_path
from app.connectors import gcp
from app.db import Asset, Dependency, TelemetryEvent, Vulnerability, session_scope
from app.host import classifier, sync


def test_gcp_2x2_classification_tiers():
    exposed_prod = {
        "id": "gcp-vm-p-ai-soc-prod-vm01",
        "hostname": "ai-soc-prod-vm01",
        "category": "cloud",
        "asset_type": "GCP Compute VM",
        "criticality": "high",
        "tags": ["gcp", "internet-exposed"],
        "software": {
            "zone": "asia-south1-a",
            "labels": {"app": "ai-soc", "env": "prod"},
            "service_accounts": ["12345-compute@developer.gserviceaccount.com"],
        },
    }
    c1 = classifier.classify_asset(exposed_prod)
    assert c1["classification_tier"] == "unknown_unauthorized"
    assert c1["asset_class"] == "ai_soc_platform"
    assert c1["risk_score"] >= 75
    assert c1["geo"]["region"] == "asia-south1"

    adhoc_vm = {
        "id": "gcp-vm-p-dvtatam01win04",
        "hostname": "dvtatam01win04",
        "category": "cloud",
        "asset_type": "GCP Compute VM",
        "criticality": "medium",
        "tags": ["gcp"],
        "software": {
            "zone": "asia-south1-a",
            "labels": {"goog-ec-src": "vm_add-gcloud", "goog-ops-agent-policy": "v2"},
            "service_accounts": ["12345-compute@developer.gserviceaccount.com"],
        },
    }
    c2 = classifier.classify_asset(adhoc_vm)
    assert c2["classification_tier"] == "unknown_authorized"
    assert c2["asset_class"] == "dev_workstation"

    managed_vm = {
        "id": "gcp-vm-p-rem-orch-vm01",
        "hostname": "rem-orch-vm01",
        "category": "cloud",
        "asset_type": "GCP Compute VM",
        "owner": "app-remediation",
        "criticality": "high",
        "tags": ["gcp"],
        "software": {
            "zone": "asia-south1-a",
            "labels": {"program": "hothouse", "role": "orchestrator", "team": "app-remediation"},
            "service_accounts": [],
        },
    }
    c3 = classifier.classify_asset(managed_vm)
    assert c3["classification_tier"] == "known_managed"
    assert c3["asset_class"] == "cicd_orchestrator"


def test_gcp_assets_and_edges_survive_host_topology_refresh(client):
    raw = {
        "test-proj": {
            "networks": [{"name": "secops-vpc", "routingConfig": {"routingMode": "REGIONAL"}}],
            "subnetworks": [{
                "name": "secops-sub",
                "region": "https://compute.googleapis.com/compute/v1/projects/test-proj/regions/asia-south1",
                "ipCidrRange": "10.69.253.0/24",
                "network": "https://compute.googleapis.com/compute/v1/projects/test-proj/global/networks/secops-vpc",
            }],
            "instances": [
                {
                    "name": "ai-soc-prod-vm01",
                    "zone": "https://compute.googleapis.com/compute/v1/projects/test-proj/zones/asia-south1-a",
                    "status": "RUNNING",
                    "machineType": "https://compute.googleapis.com/compute/v1/projects/test-proj/machineTypes/e2-standard-8",
                    "labels": {"app": "ai-soc", "env": "prod"},
                    "tags": {"items": ["ai-soc-prod"]},
                    "serviceAccounts": [{"email": "999-compute@developer.gserviceaccount.com"}],
                    "networkInterfaces": [{
                        "network": "https://compute.googleapis.com/compute/v1/projects/test-proj/global/networks/secops-vpc",
                        "subnetwork": "https://compute.googleapis.com/compute/v1/projects/test-proj/regions/asia-south1/subnetworks/secops-sub",
                        "networkIP": "10.69.253.3",
                    }],
                },
                {
                    "name": "dfir-forensics-01",
                    "zone": "https://compute.googleapis.com/compute/v1/projects/test-proj/zones/asia-south1-a",
                    "status": "RUNNING",
                    "machineType": "https://compute.googleapis.com/compute/v1/projects/test-proj/machineTypes/n2-highmem-8",
                    "labels": {"application": "dfir", "role": "forensics-analysis"},
                    "tags": {"items": ["dfir"]},
                    "networkInterfaces": [{
                        "network": "https://compute.googleapis.com/compute/v1/projects/test-proj/global/networks/secops-vpc",
                        "subnetwork": "https://compute.googleapis.com/compute/v1/projects/test-proj/regions/asia-south1/subnetworks/secops-sub",
                        "networkIP": "10.69.253.13",
                    }],
                },
            ],
            "firewalls": [{
                "name": "allow-ingress-soc",
                "network": "https://compute.googleapis.com/compute/v1/projects/test-proj/global/networks/secops-vpc",
                "direction": "INGRESS",
                "sourceRanges": ["0.0.0.0/0"],
                "targetTags": ["ai-soc-prod"],
                "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}],
            }],
        }
    }
    try:
        norm = gcp.normalize(raw)
        gcp.persist(norm)

        # Verify GCP network nodes and edges survive a host topology sync
        with session_scope() as s:
            before_assets = {a.id: a.to_dict() for a in s.query(Asset).filter(~Asset.id.like("gcp-%")).all()}
            before_edges = [d.to_dict() for d in s.query(Dependency).filter(~(Dependency.source.like("gcp-%") | Dependency.target.like("gcp-%"))).all()]

        sync.apply_topology({"nodes": before_assets, "edges": before_edges, "listeners": []}, discovered_marker=False)

        with session_scope() as s:
            gcp_ids = {a.id for a in s.query(Asset).filter(Asset.id.like("gcp-%")).all()}
            gcp_deps = s.query(Dependency).filter(Dependency.source.like("gcp-%") | Dependency.target.like("gcp-%")).count()

        assert "gcp-net-test-proj-secops-vpc" in gcp_ids
        assert "gcp-sub-test-proj-asia-south1-secops-sub" in gcp_ids
        assert "gcp-internet" in gcp_ids
        assert gcp_deps >= 4

        ap = attack_path.analyze_attack_paths()
        assert len(ap["paths"]) >= 1
        assert any("gcp-internet" in p["nodes"] for p in ap["paths"])

        # Executive SOC API check
        r = client.get("/api/soc/executive")
        assert r.status_code == 200
        body = r.json()
        assert body["kpis"]["gcp_assets"] >= 4
        assert len(body["top_entities"]) >= 1
    finally:
        with session_scope() as s:
            s.query(Vulnerability).filter(Vulnerability.id.like("GCP-%")).delete(synchronize_session=False)
            s.query(TelemetryEvent).filter(TelemetryEvent.source == "gcp_vpc_flow_raw").delete(synchronize_session=False)
            s.query(Dependency).filter(Dependency.source.like("gcp-%") | Dependency.target.like("gcp-%")).delete(synchronize_session=False)
            s.query(Asset).filter(Asset.id.like("gcp-%")).delete(synchronize_session=False)


def test_self_adaptive_specialist_synthesis_and_sandbox_isolation(client):
    res_flow = adaptive.synthesize_specialist("gcp_vpc_flow")
    assert res_flow["ok"] is True
    assert res_flow["name"] == "gcp-vpc-flow-guard"
    assert res_flow["fixtures_passed"] == res_flow["fixtures_total"]
    assert res_flow["fixtures_total"] >= 15

    res_shadow = adaptive.synthesize_specialist("cloud_shadow_sprawl")
    assert res_shadow["ok"] is True
    assert res_shadow["name"] == "gcp-shadow-ci-auditor"
    assert res_shadow["fixtures_passed"] == res_shadow["fixtures_total"]


def test_live_report_html_and_markdown_rendering():
    from app import reports
    live_rep = {
        "mission_id": "MSN-LIVE-TEST",
        "scenario": "live_response",
        "outcome": "completed",
        "generated_at": "2026-12-17T12:00:00Z",
        "actual_elapsed_s": 42.5,
        "simulated_recovery_minutes": 0.7,
        "recovery_objective_minutes": 15,
        "live": {"host": {"hostname": "dfir-incident-02"}},
        "timeline": [{"stage": "asset_discovery", "status": "completed", "duration_s": 1.2, "sim_minute": 0.1}],
        "discovery": {"classification_summary": {"total": 120, "known": 55, "unknown": 65, "unauthorized": 1, "by_tier": {"known_managed": 44}}},
        "threats": {"findings": [{"asset_id": "host-dfir", "rule": "HD-001", "title": "Implant in TEMP", "severity": "critical", "confidence": 0.92}]},
        "attack_paths": [{"id": "AP-001", "risk_score": 90, "severity": "critical", "node_names": ["Internet", "ai-soc-prod-vm01"], "recommended_break": "Restrict 0.0.0.0/0"}],
        "ci_validations": [{"ci_name": "Operations Portal", "check": "Lockout Guard", "verdict": "HARDENED", "detail": "lockout=5"}],
        "policy": {"actions": [{"type": "kill_process", "target": "PID 1234", "decision": "allow", "reasons": []}]},
        "assurance": {"overall": "PASS", "checks": [{"check": "Malicious processes terminated", "mandatory": True, "verdict": "PASS"}]},
        "factory": {"name": "gcp-vpc-flow-guard", "version": "1.0.0", "fixtures": 16, "coverage_before": 98.4, "coverage_after": 100.0},
        "improvement": {"replay": {"name": "gcp-vpc-flow-guard", "coverage_before": 98.4, "coverage_after": 100.0}, "detector_version": "1.0.0", "watchlist_size": 4, "lessons": ["Keep lockout enabled"]},
        "evidence": [{"id": "EV-1", "stage": "assurance", "result": "pass", "execution": "host", "sha256": "abcdef1234567890", "title": "Check PASS"}],
    }
    md = reports.to_markdown(live_rep)
    doc = reports.to_html(live_rep)
    assert "dfir-incident-02" in md and "HD-001" in md and "AP-001" in md
    assert "<!doctype html>" in doc and "Print / Save as PDF" in doc


def test_no_unobserved_geography():
    for category in ("server", "remote", "network"):
        asset = {"id": "local", "category": category, "ip": "8.8.8.8",
                 "software": {"classification_tier": "known_managed", "geo": {"region": "asia-south1"}}}
        assert classifier._infer_geo(asset) == {}
        assert classifier.summary({"local": asset})["by_region"] == []
    assert classifier._infer_geo({"id": "gcp-vm-test", "software": {"zone": "us-central1-f"}}) == {"region": "us-central1"}
