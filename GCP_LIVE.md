# Dedicated GCP firewall pilot

The workspace requires [independent publishers and verified retention](GCP_EVIDENCE.md) before live dispatch. Follow that guide before enrollment.

**Release gate is open for testing only.** No live Google project has been validated for this build. The packaged workspace uses [Settings enrollment](UPGRADE.md) and has its own independent write path. This page documents the standalone service. Never deploy both against the same project. This separate API can change a real global network firewall policy. Keep it isolated from the dashboard, on a dedicated trusted runner with its own identities, HTTPS ingress and ledger. Do not start it on a shared observation host.

## Before enrollment

Use an authorized disposable project labeled `emberwatch-sandbox=true`, with a dedicated VPC, no shared VPC or cross-project service accounts, a noncritical VM, out-of-band access and a named incident owner. Freeze other writers, VM provisioning and service account changes during the exercise. The Compute fingerprint protects a policy revision, not changes to other resources.

The only supported correction narrows an existing IPv4 TCP ingress allow rule from public to one private source. Do not create public access for testing. Use a dedicated global policy with exactly one network association, no packet mirroring, and an exclusive VM service account. The policy description must already be `aegis-live:<scope.id>:ready`. Capture the full rules and fingerprint, and verify the primary and fallback paths and emergency access independently. If any condition is missing, leave the service disabled. An empty or paginated inventory cannot establish exclusivity.

The workload identity for the runner needs Application Default Credentials and permission to obtain short-lived access tokens for exactly three distinct service accounts through IAM Credentials. Use a dedicated workload identity with no direct policy or monitoring writes. Never distribute account keys. Keep the three delegated identities separate from the VM and from the authenticated callers. Grant only the following access within the isolated project.

* The writer reads project metadata, lists and reads instances, reads and patches the dedicated global network firewall policy, and reads global operations.
* The policy reader reads that policy, instance, effective interface firewalls and Monitoring time series. The health reader reads Monitoring time series only.
* Separate trusted systems supply the policy and health observations described below. Deny metric writes to the runner and all three delegated accounts. Restrict other metric publishers and record Google Cloud audit logs externally. Both readers run in the same process, so the runner remains a trusted boundary.

Enable Compute, Cloud Resource Manager, IAM Credentials and Monitoring APIs. Require a dedicated HTTPS audience. Seven distinct Google subjects must authenticate using Google-signed ID tokens for this audience issued within five minutes. The writer and both verifiers require verified service-account email claims. Access to the product UI grants no pilot permissions.

## Enrollment and start

Store a read-only UTF-8 JSON file outside this checkout. Its root has exactly these fields. All IDs and subjects are strings. Never store tokens or keys in it.

| Field | Value |
| --- | --- |
| audience | Dedicated HTTPS audience, identical to GCP_PILOT_AUDIENCE |
| project_number | Numeric project number as a string |
| window | Two integer UTC epoch seconds, inclusive start and exclusive end, at most one hour apart |
| accounts | Object mapping writer, policy and health to distinct service account emails in this project |
| scope | Object with id, project (project ID), asset_id (numeric VM ID), rule_id (numeric **policy** ID), service, primary_route, fallback_route, writer_ref, policy_revision, authority_ref and principals |
| scope.principals | Object mapping requester, security, owner, writer, policy_verifier, health_verifier and operator to distinct Google sub values |
| firewall | Object containing policy (name), network, zone, instance, nic, target_service_account, priority and port (integers), primary_cidr, fallback_cidr and rules |
| firewall.rules | Complete reviewed Compute rules array including defaults. The managed priority must allow INGRESS to just target_service_account, with a match containing only srcIpRanges and one layer4Configs entry for tcp and the exact port string. Both replacement CIDRs must be nonoverlapping RFC1918 ranges. |

Use distinct route references. Record the change ticket in authority_ref. The enrollment, provider identities, window and audience are pinned in the ledger and cannot be changed in place. Use one persistent ledger per deployment. Never clear it to bypass a stop.

From the ZIP root, on an isolated runner with attached workload identity, export GCP_PILOT_LIVE_PROJECT (project ID), GCP_PILOT_AUDIENCE and ENROLLMENT (absolute host file path). Ensure UID 10001 can read the file. Use a private network and authenticated TLS reverse proxy on the runner. Never expose the loopback API directly. No rehearsal settings should be present.

```sh
docker build -f backend/Dockerfile -t emberwatch-pilot .
docker run --name emberwatch-pilot --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,nodev \
  -p 127.0.0.1:8094:8094 -v emberwatch-pilot-data:/data \
  --mount "type=bind,source=$ENROLLMENT,target=/enrollment.json,readonly" \
  -e GCP_PILOT_LIVE_FILE=/enrollment.json -e GCP_PILOT_STATE=/data/pilot.sqlite3 \
  -e GCP_PILOT_LIVE_PROJECT -e GCP_PILOT_AUDIENCE emberwatch-pilot \
  python -m uvicorn app.gcp_pilot:app --host 0.0.0.0 --port 8094 --no-proxy-headers
```

Back up the dedicated volume independently. For PostgreSQL use a dedicated database and inject GCP_PILOT_DSN via a trusted secret manager. The main application backup excludes this ledger.

## Verification contract

Provide independent Cloud Monitoring boolean GAUGE samples on the global resource for the project. The API reads these samples and never generates them. Each publisher must obtain the current case challenge, verify its own observations and publish fresh samples. Include metric labels scope, project, asset_id, rule_id, service, challenge, operation (baseline before dispatch, then effect_operation) and revision (current Compute fingerprint). Use a single matching series in the last 120 seconds. An ambiguous series or missing sample blocks advancement.

* `custom.googleapis.com/aegis/pilot/policy_read` reports whether public administration remains possible, with private_route set to the applicable enrolled route. Check all applicable controls. The API also checks Compute effective firewalls and the policy fingerprint.
* `custom.googleapis.com/aegis/pilot/health_read` reports private service health from an independent service check, with fallback_route and fallback_ready (true or false strings). After compensation, measure the fallback path.

## Authorized change procedure

Send a bearer ID token for the acting role on every request. Use JSON for events. The pilot is API-driven. No scheduler auto-approves, dispatches or rolls back.

1. Operator calls GET /v1/preflight. Check the project, VM, rules, window and fingerprint. This read cannot prove write permission or connectivity.
2. Requester calls POST /v1/cases. All roles can read GET /v1/cases/{id} for the reviewed scope, challenge, status and paginated audit. Verify mode live, the ticket, private routes and the proposed fallback.
3. Once independent samples exist, policy_verifier and health_verifier each call POST /v1/cases/{id}/observe. Confirm matching revisions.
4. Security and owner each POST /v1/cases/{id}/events with kind approve, revision equal to the observed fingerprint and confirm_project equal to the enrolled project ID. Both approve the correction and conditional fallback. Writer sends the same fields with kind claim, then POST /v1/cases/{id}/execute. The case authorization lasts at most 15 minutes. Grants also expire with evidence or the change window.
5. After at least 30 seconds, gather fresh samples for the new challenge and operation, then repeat both observations. Require verified. A successful PATCH alone is insufficient.
6. For rollback_available after failed primary health, the writer must claim the new owned revision and execute within the window. This switches to the preapproved private fallback and never restores public exposure. Repeat both checks after 30 seconds and require rolled_back. If held or evidence is unavailable, preserve the ledger, inspect Google logs and contact the incident owner.
7. Operator can POST /v1/stop at any stage. The local stop is durable and blocks subsequent claims and writes. A confirmed provider fence changes the policy description and fingerprint. It cannot undo an already accepted write. HTTP 503 means local stop only until confirmed. Freeze writer IAM and independently check effective state if confirmation fails. There is no API to resume. After window expiry no provider writes are allowed, including the stop marker.
8. For a lost execute response inspect the case first. After ten seconds the same execute request can reconcile by readback only. Never create another case to retry an ambiguous write. Preserve case audit, Google operation ID, fingerprints, external observations and the final private state before ending the exercise.
