# GCP pilot readiness and CXO review

**Decision. Approve the rehearsal protocol. Keep live enforcement disabled.** The CXO review applied the approved strategy to one correction of public administrative access on an enrolled, noncritical GCP workload. The correction preserves the primary private route. If private service health fails and an approved fallback remains ready, compensation switches to the fallback while keeping public administration closed. The CXO perspectives below are role-based.

| Perspective | Decision |
| --- | --- |
| CEO | Require an attributable result on the same residual exposure class before broadening the pilot. The rehearsal establishes protocol behavior. Partner evidence establishes product value. |
| CTO | Keep Fleet read-only. Use a separate, durable pilot ledger and require an immutable control ID, current revision and named infrastructure-as-code writer of record. |
| CISO | Separate requester, security approver, service owner, writer, effective-policy verifier, health verifier and emergency operator. Tie evidence to an enrolled target, current challenge and provider operation. Hold work when ownership or outcome is uncertain. |
| CPO | Provide one scoped case record linking the authorization, exact proposed state, evidence, outcome and rollback history. Make the rehearsal mode explicit in grants and case responses. |
| COO | Verify private continuity, preserve the outcome across restart, and block duplicate claims. An ambiguous effect or a failed rollback needs an accountable owner and a documented disposition. |

## Implemented controls

- **Enrollment and authorization.** The standalone pilot API starts disabled. A configured scope binds one project, immutable numeric control and asset IDs, named service, writer reference, policy revision, customer authority reference and distinct Google subjects. A caller derives its scope and role from a verified Google OIDC token for the dedicated audience. The writer and both verifiers require verified service-account identities. Two distinct approvers authorize the same observed revision. Configuration changes cannot silently rebind an existing ledger scope.
- **Independent verification.** The policy identity attests effective public administrative access and the private route. The health identity attests private-service health and fallback readiness. Both observations must agree on the revision and match the enrolled scope, active challenge and applicable operation. The API rejects replayed, stale, future or premature observations. A writer receipt alone cannot establish closure. Post-change readback begins 30 seconds after the receipt. This measures delayed samples.
- **Writer and stop fence.** The IaC writer stores the desired-state intent and stop flag in one preprovisioned Cloud Storage object. The approved revision is its generation. The writer reads generation-bound content, checks scope and grant expiry, then sends an upload with the exact `ifGenerationMatch` value. Stop also uses a conditional update on that object. If the stop wins the race, the in-flight write cannot replace it. A stop failure leaves the ledger stopped and reports that the writer fence is unconfirmed. A durable dispatch reservation prevents a second upload after an uncertain response. Recovery reads back the exact operation and approved intent, including an operation that committed before stop. [Cloud Storage generation preconditions](https://docs.cloud.google.com/storage/docs/request-preconditions)
- **Compensation and evidence.** A rollback grant requires matching ownership and a ready fallback. It goes through the same generation precondition and stop fence and keeps public administration closed. The scoped case and audit record persist in SQLite or PostgreSQL. They record authenticated actors, approvals, readbacks, grants and confirmed fence generations. A successful intent upload enters verification. It does not close the case.
- **Integrated readback.** The policy and health verifier roles pull distinct Cloud Monitoring time series from separate configured sources. A series must identify the exact enrolled scope, project, control, asset, service, challenge and operation. The latest boolean sample and associated labels supply the observation, revision and route. Missing, ambiguous or stale evidence does not advance the case. Integrated scopes reject manually posted evidence and receipts. The ledger pins the source and writer configuration across restarts. [Cloud Monitoring time-series API](https://docs.cloud.google.com/monitoring/api/ref_v3/rest/v3/projects.timeSeries/list)

## Rehearsal operation

Run the standalone service from the backend directory with Python 3.12 and the repository dependencies.

```powershell
.venv/Scripts/python -m uvicorn app.gcp_pilot:app --host 127.0.0.1 --port 8094
```

Configure `GCP_PILOT_AUDIENCE` for the pilot service, `GCP_PILOT_REHEARSAL_SCOPES` as a JSON array of enrollments, and `GCP_PILOT_STATE` for a dedicated local database. `GCP_PILOT_DSN` selects PostgreSQL. Use a dedicated deployment and secure access to its database and configuration. The following enrollment uses illustrative identifiers.

```json
[{
  "id": "admin-canary",
  "project": "example-pilot",
  "asset_id": "10001",
  "rule_id": "20001",
  "service": "private-admin",
  "primary_route": "iac/private-route/primary",
  "fallback_route": "iac/private-route/fallback",
  "writer_ref": "iac/admin-canary",
  "policy_revision": "reviewed-policy-1",
  "authority_ref": "rehearsal/authorization-1",
  "principals": {
    "requester": "101", "security": "102", "owner": "103", "writer": "104",
    "policy_verifier": "105", "health_verifier": "106", "operator": "107"
  }
}]
```

Use `POST /v1/cases` to open a case, `GET /v1/cases` to recover recent case IDs and `GET /v1/cases/{id}` to inspect a case and its audit. Submit `policy_read`, `health_read`, `approve`, `claim`, `receipt`, `uncertain` or `cancel` to `POST /v1/cases/{id}/events` using the assigned identity. Use `POST /v1/stop` for the enrolled operator's emergency stop. The executable HTTP examples are in [test_gcp_pilot.py](backend/tests/test_gcp_pilot.py).

To exercise the integrated path, configure `GCP_PILOT_REHEARSAL_IO` as a JSON object keyed by the scope ID. Each entry supplies `writer_origin`, `bucket`, `object`, `policy_origin` and `health_origin`. Use three distinct `http://127.0.0.1:<port>` origins. The rehearsal transport rejects cloud origins and redirects. Start with fresh scope state. The Storage emulator needs a seeded intent object with `mode: rehearsal`, `stopped: false` and the enrolled binding. The binding fields and fixture protocol are in [gcp_pilot_io.py](backend/app/gcp_pilot_io.py) and the HTTP tests.

In integrated mode the writer calls `POST /v1/cases/{id}/execute` after claiming a grant. Each verifier calls `POST /v1/cases/{id}/observe` with its role identity. The monitored metric types are `custom.googleapis.com/aegis/pilot/policy_read` and `custom.googleapis.com/aegis/pilot/health_read`. The metric contract in the integration tests shows the required labels. Separate readback producers are responsible for measuring effective policy and private service health. Storage intent is never an evidence source for either measurement.

## Validation

The full backend suite passed **110 tests** with PostgreSQL enabled for the legacy pilot and integrated Storage writer in separate databases. Compute protocol scenarios exercised conditional policy PATCH, provider operation readback, stop racing a stale fingerprint, correction and private rollback, lost-response reconciliation and refusal to verify when the effective policy is absent. Final focused checks include rejection of a recreated VM at the same policy fingerprint. The integrated tests used separate loopback HTTP services for Compute, Storage and Monitoring. Tests used no GCP projects or customer credentials.

## Release gate

**Live release remains a no-go.** The pilot now supports a dedicated Compute Network Firewall Policy deployment protocol in addition to the IaC intent handoff. The deployment adapter uses the same loopback-only transport. No cloud write route or live enable switch is present. Validation on a customer-authorized canary still needs to confirm Compute behavior with asynchronous operations, IAM isolation, target service account exclusivity, real policy and health producers, and service continuity. The matched partner baseline in the [approved strategy](AUTONOMOUS_DEFENCE_STRATEGY.md) remains required.

### Dedicated Compute deployment rehearsal

- **Provider revision.** The writer uses the policy resource's `fingerprint` on the full-policy PATCH. It checks the immutable policy ID, its single approved network association, and the complete reviewed rule list. It also rechecks the enrolled VM ID, target account and interface before dispatch. The correction changes only the reviewed administrative rule's IPv4 source range. It keeps the same target service account, TCP port, and all other rules. Recovery changes that source to the separately enrolled private fallback. [Network Firewall Policy PATCH](https://docs.cloud.google.com/compute/docs/reference/rest/v1/networkFirewallPolicies/patch)
- **Stop and reconciliation.** Stop writes a reserved description marker on the same policy under the current fingerprint, without changing rules. The API confirms stop only after the marker and advanced fingerprint are observed. An already accepted provider operation cannot be cancelled by this marker. A reserved dispatch is never reissued after a lost response. Reconciliation requires the matching grant marker and reviewed rule state. A stop or intervening policy change that prevents attribution leaves the outcome unconfirmed.
- **Independent readback.** The policy verifier checks the VM's immutable identity, dedicated target account and interface network. It reads the effective policy on that interface and requires the configured global network policy and administrative rule to match the independently reported Monitoring sample and current fingerprint. The separate health source supplies revision-bound primary and fallback observations. An effective-rule readback establishes configuration, while the external policy and service probes must establish reachability and continuity. [Effective firewall readback](https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/getEffectiveFirewalls) · [Google Connectivity Tests](https://docs.cloud.google.com/network-intelligence-center/docs/connectivity-tests/concepts/overview)

To select Compute in `GCP_PILOT_REHEARSAL_IO`, retain the three separate loopback origins and replace `bucket` and `object` with a `firewall` object. It accepts `policy`, `network`, `zone`, `instance`, `nic`, `target_service_account`, `priority`, `port`, `primary_cidr`, `fallback_cidr` and the complete reviewed `rules` array. The enrolled `rule_id` field is the immutable numeric policy ID for this adapter. Seed the dedicated policy description as `aegis-rehearsal:<scope-id>:ready`. Use a fresh enrollment when switching writer types. The [Compute emulator and tests](backend/tests/test_gcp_pilot.py) show the exact HTTP contract.

## Release review — operations and dependency visibility

**Decision — local read-only evaluation can continue. Live enforcement and commercial rollout remain on hold.**

- Product and operations. The graph opens on the most connected asset, with direct neighbours grouped by category. Search, inspection, recentering and the full canvas remain available. Diagnostics prioritizes recorded findings in place of estimated geography.
- Engineering. The production build passed. Browser checks at 1257 × 635 and 390 × 844 exercised the local graph, group filtering, search, switching focus, asset inspection, reset and the full canvas. The backend suite reported 121 passes and three skips. These results do not establish production-scale performance.
- Security. Production access controls, encrypted model settings and revocable incoming alert credentials are in place. The feed contract requires normalized JSON. Customer SIEM, EDR, model services and independent GCP verification still require environment-specific acceptance.
- Release gates. Run the Compose smoke test and a recovery drill on the target infrastructure. Docker was unavailable locally. Validate load and availability requirements beyond single-node SQLite, finish customer onboarding, MCP configuration, scheduling and notification workflows, and retain the firewall stop and rollback gates above.


## Asset fix review gate

Operators and administrators can send an asset finding, predicted path recommendation or priority asset recommendation to the existing Approvals queue. A separate approver or administrator records the decision. A single bootstrap administrator cannot complete both steps. Each request stores its reviewed fix, actual target, service context, requester and note. The decision and audit record commit together. The server rechecks the scope before approval. Connection counts are snapshots and do not predict downtime.

The backend suite passed 123 tests with three skips. The isolated browser workflow verified mobile submission, an independent decision, both audit events and an unchanged open finding. Preview only was exercised against the local observation workspace. This approval cannot trigger mission execution, change a host or firewall, or authorize live GCP enforcement.


## Emberwatch workspace accounts

The authenticated Settings screen supports viewer, operator and approver enrollment, token replacement, role changes, disabling and reactivation. Deployment identities remain protected. Account changes write an audit record and invalidate existing browser sessions. The new account table is created at startup. Existing deployment keys remain compatible.

The isolated browser check started with only a deployment administrator. The administrator created both named accounts in Settings. The operator submitted from a mobile viewport and the approver decided from a desktop session. The audit records matched both user names, the finding remained open and disabling the operator revoked the session. No test identities were provisioned in the running workspace. Backend results were 124 passed and three skipped. Live enforcement remains disabled.


## Identity and approval gate

**Decision — remain observation only.** Local account tests passed. No permission to deploy a firewall change follows from an approval.

- Product and security selected native email, password and mandatory authenticator enrollment for the single-host deployment. No Keycloak service is required. The first administrator activates privately. Settings issues one-time invitations for separate operator and approver identities.
- Engineering verified email recovery against a local SMTP receiver and session revocation on password reset. The isolated browser run covered enrollment, backup-code recovery, mobile submission, a different approver, both audit actors, an unchanged finding and operator revocation.
- QA recorded 125 backend tests passed and three skipped, 11 targeted access tests passed on recheck, two deployment tests passed and a successful frontend build. Compose configuration validated. Docker Engine was unavailable for a container smoke run.
- Operations must complete initial administrator enrollment, verify customer STARTTLS mail delivery if enabled, protect the integration key, and test restoration of MFA access before rollout. This review does not certify external SSO, cloud writes, or production release.

## Detections, inbound sources and email delivery

**Gate remains observation only.** The operator can investigate structured evidence and open linked assets. Incoming inventory and alerts never grant approval or start remediation.

- A production-profile browser run configured a local STARTTLS relay through Settings. The receiver delivered the test message, two activation invitations and a reset email. Enrollment and password recovery consumed the emailed codes. The independent approval and session revocation checks passed. Customer relay and inbox delivery remain unverified.
- The browser registered inventory and alert sources, imported a ServiceNow-format asset and submitted a Splunk-format event with its asset ID. Search, evidence inspection and the linked asset panel passed. The data came from isolated test senders. Customer tenants, polling and outbound SOAR execution were outside this validation.
- The frontend build passed. The backend suite passed 139 tests with three skipped. The running workspace returned 401 for anonymous access to alerts and all three integration endpoints. See [inventory formats](INVENTORY_CONNECTIONS.md) and [alert formats](ALERT_SOURCES.md) for deployment contracts.


## Direct API connections and scheduled observations

**Release decision — observation only.** Administrators can test and schedule ServiceNow, NetBox, Intune, Elastic Security, Cortex XSOAR 6 and Microsoft Defender. The Settings interface uses direct HTTPS connections. Manual file import and JSON entry were removed. Previously enrolled machine senders remain compatible.

The isolated browser workflow registered ServiceNow and Elastic connections, verified automatic first runs, paused them, repeated reads on demand and opened the linked asset from Detections. Tests covered OAuth token exchange and pagination using local test responses, redaction, duplicate prevention, role checks, stale edits and cancellation of an in-flight commit. The backend suite passed 148 tests with three skipped. The frontend built successfully. The local workspace returned 401 to anonymous requests for connections.

No real tenant credentials were supplied. Validate access scopes, expected counts and schedule intervals against each customer's tenant before rollout. Sync limits and failure behavior appear in [deployment guidance](DEPLOYMENT.md#direct-inventory-and-alert-connections). No cloud policy deployment, playbook execution or host remediation was authorized by this gate.


## Expanded API connection gate

**Decision — keep enforcement off.** Added read-only Splunk fired alerts, Sentinel incidents, CrowdStrike Falcon alerts, Wazuh indexer alerts and AWS EC2, Azure VM and GCP Compute Engine inventory. Settings tests the credential before save, encrypts it and schedules reads without a restart. Cloud scopes are explicit and provider domains are constrained.

The isolated browser run exercised all seven new connection forms plus ServiceNow and Elastic against local HTTPS fixtures. Tests covered initial automatic sync, pause, manual repeat, record counts, credential redaction, linked detection inspection and independent approval without remediation. The backend suite passed 167 tests with three skips. Production frontend build, dependency checks and local health checks passed.

No customer tenants were contacted. Confirm each real provider's account permissions, TLS trust, expected counts and recurring delivery before customer rollout. AWS currently uses dedicated long-term IAM keys in commercial regions. Falcon supports US-1, US-2 and EU-1. See [inventory](INVENTORY_CONNECTIONS.md) and [alert](ALERT_SOURCES.md) guides for scope and credentials.

## Cloud findings and asset correlation

**Decision — observation only.** AWS Security Hub, GuardDuty, Microsoft Defender for Cloud and global project-level Google Security Command Center now use the existing read-only scheduled connection workflow. Resource-scoped matches appear in Detections, the asset drawer and Graph. Multi-resource findings retain one local alert. Ambiguous and missing resources do not trigger speculative links.

The isolated browser run passed against local HTTPS fixtures for all four new connectors and nine existing connectors. It verified the automatic first run, manual repeat, matching when inventory arrived later, Graph counts and navigation to each finding and back to the asset. The backend suite recorded 174 passes and three skips. A subsequent focused run recorded 13 passes including the added native GCP collector match. The frontend production build passed. The running app rejected anonymous access to connections, alerts and graph.

Live cloud credentials were not used. Validate TLS, permissions, coverage, regional scope and recurring delivery in each customer tenant before rollout. Correlation currently targets EC2 instances, Azure VMs and Google Compute Engine instances. See [provider setup](ALERT_SOURCES.md#cloud-security-findings). No enforcement gate changed.

## Non-compute cloud discovery

**Release decision — read-only validation.** Settings now supports AWS Config, Azure Resource Graph and Google Cloud Asset Inventory on independent schedules. Existing VM grants remain unchanged. See [coverage and permissions](INVENTORY_CONNECTIONS.md#non-compute-discovery). Live enforcement remains off.

The backend suite passed 182 tests with three skipped. After adding numeric project normalization and its regression test, all 16 focused cloud tests passed. Tests covered 15 cloud and resource family combinations, repeated sync, ambiguous matches, scope isolation, pagination and partial Azure responses. The production frontend build passed. The isolated browser run verified 16 HTTPS connectors and linked S3, Azure SQL and Google Cloud firewall findings from Graph through Detections to the asset panel. The restarted backend passed its health check and rejected anonymous connector access.

Customer rollout still requires authorized tenant credentials, comparison against provider inventory and a recurring sync in each scope. Coverage depends on recording, indexing, IAM visibility and exact finding identifiers. Pre-upgrade alerts without correlation keys require a fresh provider observation. No live tenant or enforcement action was exercised.

## Cloud dependency and IAM review

**Decision — read-only graph enabled. Live enforcement remains off.** Scheduled inventory now extracts configuration references, selected grants and exposure indicators across the three clouds. Graph and asset detail views display direct evidence and bounded potential paths. These observations remain separate from operational recovery and remediation decisions.

The backend suite recorded 187 passes and three skips. After the IAM warning refinement, 48 focused tests passed. The production frontend built successfully. The isolated HTTPS browser run exercised 16 scheduled sources, verified role evidence, public ingress, dependency labels and navigation from a potential path to the linked asset, and passed the existing finding and approval workflows. The restarted API was healthy and rejected anonymous access to Graph, attack paths and connection settings.

Tenant validation remains outstanding. Compare representative links against actual configuration and independent IAM and routing reviews before using them to make access decisions. See [cloud coverage and limits](INVENTORY_CONNECTIONS.md#cloud-relationships-and-access-review).

## Diagnostics and cloud access observations

**Live enforcement remains off.** The dashboard separates active investigations from recent alerts, shows the observation time and summarizes historical API and network decisions for each configured log source. CloudWatch Logs, Azure Monitor Logs and Google Cloud Logging use read-only queries. A successful sync replaces the one-hour snapshot. Failures preserve the prior snapshot and mark the source failed.

The full backend suite passed 194 tests with three skipped. The production frontend build passed. An isolated browser test exercised 19 scheduled HTTPS integrations, rendered Diagnostics at desktop and mobile widths, checked the three provider summaries and verified Graph, Detections and the independent approval flow. The running application rejected anonymous requests for diagnostics data, Graph and connection settings.

**Remaining limit.** These are aggregate observations from recorded events. They cannot establish effective IAM permissions, prove current network reachability or certify any attack path. Those outcomes remain unverified. Browser testing used local provider fixtures without customer credentials. See [log source setup](DEPLOYMENT.md#cloud-access-diagnostics).

## Graph access evidence and test data cleanup

Graph → Access logs now shows the same authenticated, source-level observations as Diagnostics, including timestamps and explanations. Cloud trails explicitly show unknown reachability and explain gaps in IAM visibility and unresolved references. No path is certified by aggregate logs. No active validation or enforcement was enabled.

The full backend run passed 194 tests with three skipped. The production frontend built successfully. The isolated browser run passed across 19 provider fixtures, including access evidence and unknown-state explanations. Anonymous access to the new endpoint returned 401. The test database and screenshots now use disposable directories. After cleanup and rerun, zero test directories remained. No live customer credential or cloud tenant was used in validation.
