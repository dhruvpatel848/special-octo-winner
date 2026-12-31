# Emberwatch | Board decision and enterprise product review

## Linux resilience decision for f01a845

**Approve an observation-only pilot. Hold production HA, customer recovery guarantees and live enforcement.** This assessment uses release evidence and still requires customer sign-off. The [six validation jobs](https://github.com/dhruvpatel848/special-octo-winner/actions/runs/52930848827) passed, including backend, browser, Compose, upgrade and recovery checks. The 196-file observation ZIP has SHA-256 `40557445f4a00a2ae867d173392b72e9058fbf93128e3505258116d92784e44d`. See [qualification procedures](RESILIENCE.md).

**CTO and platform.** [Linux worker loss and rejoin](https://github.com/dhruvpatel848/special-octo-winner/actions/runs/52930852783) passed. The first drill exposed HTTP 400 responses to Kubernetes probes. The generator now uses the trusted internal host. After verified worker shutdown, Kubernetes reported the worker unknown at 46.65 seconds. Following the out-of-service taint, replacement readiness, committed record readback and gateway checks passed at 62.24 seconds from shutdown. Rejoin restored two gateways with the same single replacement writer. The kind nodes share one physical host and test directory. Independent node fencing, production CSI movement, network partitions, external load balancing and zone loss remain unproven.

**COO and security.** The [hosted Ubuntu source](https://github.com/dhruvpatel848/special-octo-winner/actions/runs/52930865599) published only encrypted synthetic recovery material. The separate Linux Docker receiver rejected corrupted ciphertext, recovered 100,000 events, an asset and linked alert, decrypted evidence, verified the journal and confirmed frozen controls and disabled dispatch. A later write was correctly absent. Receiver time of 47.31 seconds includes build, negative test and health checks after download. The measurement excludes transfer, key retrieval and customer cutover. Temporary recovery artifacts were removed. The original host-wide 6,000-event cleanup affected unrelated telemetry. Cleanup now targets local collector records. Older deleted evidence requires independent recovery. Optional mounted replicas support verified publication and missing-copy alerts. Neither the temporary transfer nor a mounted path certifies geographic separation or immutability.

**SOC and product.** The [one-hour Ubuntu Docker workload](https://github.com/dhruvpatel848/special-octo-winner/actions/runs/52930848714) exercised 50 paced MFA viewers, 1,000 seeded assets, 10,000 seeded alerts, concurrent writes and a workbench reader. The full-concurrency phase returned 87,258 successful reads with zero failures. Across 12 intervals p95 ranged from 163 to 193 ms and p99 from 275 to 338 ms. All 1,401,100 ingested events were retained. Inventory processed 1,396,900 row operations. Workbench p95 was 103.81 ms over 8,278 requests. A second writer was rejected and process recovery took 6.11 seconds. Transactional totals removed repeated scans. Last-window p95 was 179 ms compared with 1,056 ms in the [earlier full-retention run](https://github.com/dhruvpatel848/special-octo-winner/actions/runs/52921716454). Different hosted runners limit causal comparison. Container memory including cache ranged from 393 to 823 MiB and free disk fell 401 MiB between samples. Capacity estimates must account for paced reads and direct database ingestion.

| Priority | Owner | Release requirement |
| --- | --- | --- |
| P0 | Platform and customer operations | Witness fencing and durable volume recovery on the target cluster. Rehearse restoration with independently held keys, immutable off-site storage, sign-in and traffic cutover against agreed recovery targets. |
| P0 | Security | Keep enforcement and autonomous changes disabled. Require separate authorized GCP pilot evidence and independent verification before enabling writes. |
| P1 | SOC and engineering | Define external telemetry retention and archival. Test multi-day memory and disk growth, provider ingestion, burst traffic and backup overlap at customer volumes. Confirm alerts reach the external on-call team. |
| P2 | Product and architecture | Publish workload-specific sizing profiles and repeatable regional recovery evidence. Evaluate replicated storage and database options against measured outage targets. |

Earlier sections below describe prior builds.

## Discovery and availability review

**Controlled observation only.** Google dispatch, legacy host changes and autonomous remediation remain disabled. The [marketplace](DISCOVERY.md) has 28 general connection profiles and 139 AWS Config service filters using 472 resource schema names. These are not 167 independently validated products. Read-only endpoint publishing, recorded monitoring metrics, directory reads and mapped API snapshots complement existing cloud and vendor connectors. There is no active network scanner. New metadata tables initialize on startup. Cross-source merging requires an explicit shared identifier domain. Verify identity reuse and source ownership before merging.

**CTO and operations.** The [HA overlay](HA.md) took over twice on disposable Linux containers, preserving a shared-volume marker. A paired encrypted backup job stopped both API containers and restored into a disposable volume. The first pair backup measured 14.11 seconds of downtime. The single host and volume remain shared failure points. The optional cluster generator has structural tests only. Require CSI fencing, replacement-host restore, web replica and node-loss drills, independent outage monitoring, immutable off-site retention and business recovery objectives before production.

**SOC and security.** The browser saved a custom inventory mapping, observed scheduled collection and rejected a revoked feed. The HTTPS endpoint reporter refreshed a stable asset twice and failed after revocation. The synthetic HTTPS load run returned 1,621 successful paced reads across three stages, with 459 ms p95 at 50 sessions. Seven host tests include HTTPS alert delivery, replay, deduplication and recovery using an isolated receiver. External monitoring recipients, publisher deployment and actual tenant permissions remain customer acceptance gates. Verify provider-level counts, repeated identifiers, secret rotation, stale assets, collector outage and authorized retention. No performance or uptime guarantee is implied.

**Reproduce** with the repository tests in backend/tests/test_discovery.py, scripts/test_cluster.py, scripts/test_host_health.py and frontend/scripts/check-fix-review.mjs. Build the ZIP before scripts/test_host_recovery.py, scripts/test_failover.py and scripts/load_release.py. Use separate installation and project names and no live credentials. See [operator procedures](HOST_HEALTH.md).

## CXO acceptance update for acf3edf

**Approve a read-only evaluation. Keep live dispatch disabled.** This is a role-based assessment of implementation evidence. Customer or executive signatures are outstanding. See the [executive guide](Emberwatch-Executive-Brief.pdf), [release tests](https://github.com/dhruvpatel848/special-octo-winner/actions/runs/52914194133), [upgrade notes](UPGRADE.md) and [host monitoring guide](HOST_HEALTH.md).

| Owner and priority | Engineering evidence | Required external decision or proof |
| --- | --- | --- |
| CISO and privacy, P0 | The gateway checks provider, endpoint, model and primary or fallback role against recorded terms before testing and routing. A changed destination needs fresh confirmation. Unreviewed legacy configurations stay offline. The encrypted profile carries the assertion and the settings audit records its digest. | A responsible owner must confirm contract, region and retention for every destination. Review is self-attested. Confirm real account removal, federated group revocation and secret handling before production data. |
| Cloud architect and audit, P0 | The pinned archive now reads up to four historic objects as well as its head per reconciliation. Progress persists. An older missing receipt blocked repeated checks until repaired in an intercepted API test. Independent monitoring, rollback, stop, recovery and refusal paths remain under contract tests. | An authorized disposable project, VM, dedicated rule, separate identities, retention lock, fresh private service checks, change window and recovery owner are still required. Witness real conflicts, interrupted replies, stop races and fallback against Google audit logs. Rotating comparisons take time. They are not proof of independent custody. |
| SOC lead, P1 | Administrators see interrupted and stale syncs, failure history and linked, ambiguous, unmatched, missing and removed asset references. The browser opened an unresolved alert in Detections. | Sample links against the authoritative inventory, including closed alerts. Name an owner for stale feeds, false positives, unresolved mappings and monitoring failures. |
| CTO and COO, P1 | The host probe checks capacity, service status, backup age and optionally the update service. Docker exercises covered outage and missing backups. An isolated 512 MiB generated payload took 25.77 seconds to back up and 5.08 seconds to restore with matching checksum. A second writer was blocked. | Configure external paging and a missing-heartbeat alarm. Prove systemd after logout and restore production-scale data on a replacement host with controlled keys. Agree outage and data loss limits. The single writer has no automatic failover. |
| CEO and product, P2 | Pilot comparison records final, audited matches to real asset-fix decisions, rejects duplicates and reports completeness and timing medians by comparison group. The browser completed this after separate operator and approver sessions. | Obtain consent for matched trials. Track unmatched cases, errors, onboarding hours, support cost and buyer feedback. No paid demand, renewal or competitive advantage has been demonstrated. |

### Validation and reproducibility

The application revision passed 314 backend tests, 10 deployment tests and four host-monitor tests. Browser exercises used local provider endpoints, disposable accounts and controlled update feeds. No customer records were packaged. The ZIP has 185 files with SHA-256 `27a16caa9b9973ff2ab67f6a48ac3d16a38a80b9fb674f51c01b08fcbdf30274`.

The first local HTTPS exercise completed 1,629 paced reads across 4, 20 and 50 sessions, all HTTP 200. Overall p95 by stage was 62, 148 and 442 ms. Concurrent work included 136 Workbench reads, 23,200 telemetry inserts and 23,200 inventory updates. Single-host writer recovery took 6.62 seconds. These are short local measurements, not an SLA.

A separate 150-second mixed run returned 3,846 of 3,846 successful reads. Stage p95 was 55, 180 and 169 ms. There were 349 additional Workbench reads, 58,900 telemetry inserts and 58,500 inventory updates. The second writer was rejected and restart took 6.62 seconds. Both temporary deployments were removed. Neither run establishes long-term stability or enterprise capacity.

From a clean checkout with backend dependencies use `python scripts/package_release.py` followed by `EMBER_MIXED_SECONDS=150 python scripts/load_release.py` on an isolated Docker host. This uses port 18443, generated credentials and an ephemeral project. The mixed window accepts 60 to 3,600 seconds. Run `EMBER_RESTORE_MIB=512 python scripts/test_deployment.py` for a generated recovery payload (128 to 8,192 MiB). Allow space for the source, encrypted backup and restored copy. Production-size tests require a representative database and customer targets.

### Partner decision record

Before a trial, agree on one comparable cohort, selection rules, a single control workflow per category and a common definition of complete evidence. Report absolute counts, elapsed time, labor time and exceptions separately. Fail on any unauthorized action. Review all unmatched and rejected cases. Ask the buyer which workflow they would replace and the budget they would approve. Track setup and support hours and compute monthly contribution after hosting, model and service costs. Record a named renewal owner, decision date, success conditions and written pilot outcome. Keep the comparison internal until both parties approve disclosure.

## Settings update management | 30 December 2026

**Evaluation only, with live dispatch disabled.** The [operator instructions](UPGRADE.md#settings--updates) cover the one-time host service and UI. Local unrestricted administrators can request a published release, schedule a daily UTC window and revert to a recorded predecessor. The privileged part runs on the deployment host. The application has no Docker socket. Retain independent backups, pin deployment permissions and restrict access to the host manager.

The host accepts fixed actions, rejects stale revisions and rechecks the selected release before installation. A previous version must remain available and compatible with current data. Downgrading to an older UI can require a host operator to reconnect management. A healthy rollback does not reverse external effects. Verify local systemd availability, user namespace settings and the maintenance window on each installation.

The Ubuntu browser drill used MFA and controlled release metadata with two fixture packages. It saved a schedule, checked the feed, completed two real Docker swaps, reconnected and verified the schedule was paused after manual rollback. The separate failure drill verified automatic recovery. These tests ran the Linux manager process directly. Customer service installation and public release timing remain environment-dependent.

## Linux upgrade and rollback | 30 December 2026

**Evaluation channel only. Google dispatch remains off.** [Operator guide](UPGRADE.md#one-command-linux-upgrade)

- Operations tested the P3 ZIP in a disposable Docker project. A successful upgrade preserved a database setting and the existing environment file. During a second deployment, the drill modified the candidate value and injected an error after migration. Rollback returned to the previous volume and image versions, verified service health and read the original value. API requests returned 503 during the maintenance gate.
- The launcher trusts GitHub's published digest and checksum, builds before shutdown and verifies the encrypted backup by unpacking it into a fresh volume. Recovery copies of settings and TLS keys require private storage. Retained images and volumes need a retention policy and independent backups.
- The optional daily check uses the deployment account's systemd user manager. Timer generation and channel selection are unit-tested. Confirm service account availability, registry permissions, local time and maintenance approval before enabling it. A stopped user manager cannot run the timer.
- Recovery after abrupt host loss requires the original disk and a rerun or the independent disaster recovery process. This is a single-host migration, with downtime and no reversal of upstream activity. Production cloud and partner acceptance gates remain unchanged.

## P3 evaluation | 30 December 2026

**Controlled evaluation only. Keep live Google dispatch off.** Gate D deferred P3 without a feature list. This engineering pass interprets the request as progressing two explicitly deferred areas, workflow customization and support for isolated installations. It does not establish commercial expansion criteria, shared tenancy, a general automation builder or authority for autonomous cloud writes.

[Startup and support instructions](DEPLOYMENT.md#startup-and-support-diagnostics) · [Review policy setup](UPGRADE.md#case-operations)

| Perspective | Delivered and checked | Remaining risk |
| --- | --- | --- |
| Product and SOC | An administrator can require a reusable checklist on an individual registered boundary. The operator sees the fixed steps. Every reviewer must attest independently. The browser exercised this through approval, intercepted change, rollback, ticket readback, emergency stop and retirement. | No policy is added retroactively. Existing boundaries start with optional steps. A human attestation alone cannot verify that work was performed. |
| CISO and cloud | The server checks the current journal version, active template and signed creation record during request creation. Changes require an unrestricted local administrator and recorded reason. Stale requests, bypass attempts and retirement of bound templates are rejected. Active reviews lock policy edits. | Restrict administrator access. The administrator can clear a requirement before a request or following cancellation. No live provider or customer identity validation was performed. All earlier P0 gates stand. |
| CTO and operations | The launcher builds first, then waits separately for backend and frontend health, with a final paired check. A diagnostic command reports allowlisted health and resource failure fields. It never exports environment values, raw logs or health probe bodies. The test runner reserves separate local port ranges after overlapping test runs conflicted. | The old failure only recorded a Compose dependency timeout. Its host-level cause could not be reconstructed. The new launcher replaces that wait path. It cannot guarantee healthy startup during prolonged host pauses, storage failures or exhausted resources. |
| Enterprise customer | From a clean extracted ZIP on Docker, the backend was observed healthy after 14 seconds and the frontend after another 7 seconds, excluding builds. A second isolated project injected a 32-second backend delay. A 15-second limit correctly kept the frontend absent. A retry with 120 seconds per service reached healthy status. Both test projects were removed. | The diagnostic report is local and read-only. No remote support identity, cross-host failover or service-level guarantee is included. Evaluate representative upgrade sizes and run a restore drill before rollout. |

### Validation record

- All 305 backend tests passed with temporary PostgreSQL databases after correcting the scoped-user test fixture and isolating colliding test services. Ten deployment tests passed. The production browser build passed. ServiceNow and Google responses were intercepted for workflow testing. The customer profile pins Google dispatch off. No customer credential, cloud change or external ticket write was used.
- HTTPS load testing against the unmodified ZIP returned HTTP 200 on 1,630 of 1,630 measured reads. At 4, 20 and 50 clients overall p95 was 55, 219 and 547 ms. At 50 clients alert p95 was 558 ms. The concurrent Workbench recorded 134 reads at 203 ms p95. The second writer was blocked. Forced single-host restart through readback took 12.91 seconds. This is a short local drill.
- Test commands from the source repository include `python scripts/test_deployment.py`, `python scripts/test_startup.py` for deliberate delay on loopback port 18444, and `python scripts/load_release.py` for HTTPS load on 18443. Place the released ZIP and checksum in `release/` before running the Docker tests. Use a disposable Docker host.
- All 179 packaged files matched source and the ZIP passed CRC and digest checks. SHA-256 `f5c4f7c8a45dbca9befa9bf4efccbb6ed0d755b60d4134e4ec9aa103ca521000`.

## P2 release decision | 30 December 2026

**Approve controlled evaluation. Keep Google Cloud enforcement off.** This release addresses the three competitive priorities from the 29 December integration review. The historical partner trials and production gates remain open. The observation ZIP explicitly disables Google dispatch. No production credentials, ticket writes or live cloud changes were used for validation.

[Setup, operating limits and acceptance steps](UPGRADE.md#case-operations) · [Deployment](DEPLOYMENT.md) · [Independent evidence](GCP_EVIDENCE.md)

### Product and operational review

| Perspective | Shipped and exercised | Remaining work before production acceptance |
| --- | --- | --- |
| Product and customer | Settings supports on-demand ServiceNow change updates. The admin can test and rotate an OAuth token, publish the current case ID and status to a dedicated field, then see the state returned by ServiceNow. | Validate a dedicated field, ACLs and token expiry against a customer test instance. The initial probe only tests table access. The first sync verifies the actual write. Scheduled synchronization, inbound webhooks and other ticket systems are outside this release. |
| Security and cloud | The application encrypts the token, restricts sync to unrestricted administrators and records intent and outcome. A changed destination, ambiguous lookup, foreign field value or stale case blocks a confirmed sync. Retrying reads the field before writing. A cold restore clears the connector and receipts. Ticket state has no authority over approvals or dispatch. | A remote update and a local receipt cannot commit atomically. Reconcile uncertain responses, give the field one exclusive writer and rotate the service credential. Disconnect does not erase the remote field. All prior live Google gates still apply. |
| SOC lead | Operators may attach a reusable checklist. Cases retain the original steps after template retirement. Every approver must independently confirm the pinned steps. The signed journal supplies time to final approval, actor handoffs, verified changes, rejections, holds and time to verified rollback. | A checklist is optional process guidance. It does not replace policy or prove a human inspected evidence. An actor change is a handoff proxy. The medians measure console activity, not full outage duration. |
| CTO and operations | Reports compare journal events with current case state before returning all-history medians and the newest 50 cases. Single-host restart preserved checklists and blocked a second cooperating writer. | Reporting scans the journal. Benchmark on a customer-sized history before promising response times. Multi-host failover and a sustained service level remain unproven. |
| Commercial | The product now records measurements needed for comparison. | Run equivalent cases with analysts on Falcon Next-Gen SIEM and Cortex XSIAM. There are no head-to-head results or claims of parity. |

### Validation of the P2 ZIP

- 302 backend tests passed with temporary PostgreSQL databases. Six deployment tests passed including a 128 MiB encrypted restore. The production frontend built successfully.
- The browser used real application sessions and local persistence. It tested creating a checklist, connecting and rotating the ticket credential, separate operator and dual approver decisions, disabled approval with missing steps, simulated enforcement, failed health, verified fallback, ticket readback, outcome reporting, emergency stop, retirement and re-enrollment review. Google and ServiceNow responses were intercepted. Additional API tests exercised access denial, stale inputs, lost responses, duplicate prevention, integrity checks and rejection.
- The 179-file ZIP matched the packaged source files and passed archive and checksum checks. A clean HTTPS Compose installation verified MFA, authenticated WebSockets, disabled dispatch, an unconfigured ticket connection, empty reports and checklist persistence after forced restart. Benchmark records lived only in temporary volumes.

| HTTPS test from packaged source | First completed run | Repeat |
| --- | ---: | ---: |
| Successful reads across 4, 20 and 50 clients | 1,596 / 1,596 | 1,650 / 1,650 |
| Overall p95 at 50 clients | 813 ms | 338 ms |
| Alerts p95 at 50 clients | 1,362 ms | 272 ms |
| Concurrent Workbench reads / p95 | 133 / 219 ms | 140 / 125 ms |
| Forced restart through post-restart checks | 6.83 s | 6.62 s |

Both completed runs blocked the second writer and confirmed that dispatch stayed off. An intervening deployment timed out waiting for backend readiness before measurement. The same package passed a fresh retry. The timeout cause is unresolved. Collect host and container diagnostics on recurrence. These short mixed-load tests do not establish a latency or uptime guarantee.

Archive SHA-256 `80789cb539f149450da690dddc0bc52e83f995c7dcf463ef331e35e32744ee52`. To reproduce in a disposable environment, run the repository's Product validation workflow and use `python scripts/load_release.py` with the ZIP and checksum under `release/`. This benchmark creates an isolated Compose project and deliberately stops its backend. Never use a customer volume.

## P1 release decision | 30 December 2026

**Approve isolated evaluation with live dispatch disabled. Hold production enforcement.** This update covers the current three P1 workstreams defined in the 29 December integration review. Older roadmap tables remain historical. The shipped Docker profile explicitly turns off Google writes, including live recovery and provider fencing. No GCP credentials or target were supplied. All cloud responses used for enforcement testing were intercepted.

[Upgrade and operator guide](UPGRADE.md) · [Deployment and recovery](DEPLOYMENT.md) · [Independent evidence](GCP_EVIDENCE.md)

### Product and operational review

| Owner | Implemented and tested | Remaining acceptance condition |
| --- | --- | --- |
| CISO and IAM | Current OIDC sessions can serve as operators and approvers. Fresh authorization checks blocked dispatch after an approved actor lost access. Retirement requires a local administrator and a separate eligible reviewer, a ticket, a 15-minute window and archived decision evidence. The old boundary loses its stored delegation key. Replacement credentials require a new scope and new approvals. | Confirm the customer's IdP and SCIM lifecycle against its own groups. Revoke obsolete keys at Google and account for backups. No cloud key was created or revoked by these tests. |
| Product and cloud | The browser exercised stop, retirement and separately approved enrollment recovery. Old scopes remain disabled. Unresolved changes block retirement. A recovery vote cannot switch on cloud dispatch. | Service owners must independently reconcile held operations before recovery. Live operations remain subject to the earlier P0 conditions. |
| SOC | The Workbench links visible firewall case IDs, revision and outcome to the alert. Earlier assessments are labeled separately when evidence changes. Missing asset, telemetry and exposure coverage produce explicit warnings. | Obtain analyst feedback on warning clarity, relevance and alert coverage with representative customer cases. History is limited to the latest eight entries within the same identity and access context. Pre-upgrade entries lack a cross-version index. |
| CTO and operations | Streaming encrypted backup, sequence validation, legacy format support, post-restore freeze and single-host exclusive volume ownership. Six deployment checks covered a 128 MiB random payload, digest comparison, truncation, wrong key, reordering, replay, mixed frames and restore restrictions. | Run a drill at actual customer scale and RTO. This is single-host restart and writer exclusion. It does not provide automatic cross-host failover or distributed fencing. |
| Enterprise customer | The customer ZIP includes migrations, setup, maintenance and operations guides. No installed data, credentials, test services or load fixtures are bundled. | Keep the deployment restricted to a dedicated local Docker volume. The exercise provides no sustained enterprise SLA, production audit attestation or external sign-off. |

### Performance and validation

The first mixed-load run showed that unrelated telemetry writes could invalidate the entire alert response. Transactional per-view revisions now refresh alerts on alert, asset identity and mapping changes. A regression test checks both reuse and invalidation. WebSocket clients are served concurrently with bounded sends.

Local validation passed all 295 backend tests with temporary PostgreSQL databases, six deployment tests, the production build and the four browser runners covering authentication, scoped review, Google connections, gateway, Workbench, retirement and recovery.

| Concurrent sessions | Final calls | Overall p95 | Alerts p95 before | Alerts p95 after |
| ---: | ---: | ---: | ---: | ---: |
| 4 | 172 | 75 ms | 327 ms | 91 ms |
| 20 | 471 | 244 ms | 2,181 ms | 329 ms |
| 50 | 971 | 483 ms | 6,597 ms | 772 ms |

All 1,614 paced calls returned HTTP 200 in the final fresh HTTPS Docker run. During the 20 and 50 session stages, the harness also made 133 Workbench reads (203 ms p95), ingested 22,500 synthetic events and processed 23,000 inventory row updates over approximately one minute. These are local persistence measurements. External connector retrieval and model generation were excluded. The test used 1,000 starting assets, 10,000 alerts, 50 MFA sessions and disposable volumes. CPU contention from parallel suites varied. The two runs are directional comparisons.

- Telemetry and inventory batch commit p95 were 143.24 and 46.04 ms. Maximum measured write lock waits were 19.24 and 23.56 ms respectively. Full verification of a 5,000-event journal took up to 266.95 ms across 20 iterations. Repeat at longer durations and real tenant volumes before setting capacity targets.
- Both runs blocked a second cooperating writer. Forced backend termination, restart, readiness and authenticated readback took 6.58 and 12.75 seconds respectively. The final run confirmed dispatch remained off. Validate recovery against the customer objective before deployment.
- The 128 MiB cold drill used generated data with a SQLite control database. Recovered payload checksums matched. One concurrent run took 7.22 seconds to back up and 8.27 seconds to restore. This exercise does not model the customer's full database.
- Reproduce from source with `python scripts/test_deployment.py`, the [test instructions](UPGRADE.md#validation) and `python scripts/load_release.py` after packaging. The harness terminates only the backend of its own disposable Compose project.

**Release archive** — 176 files. SHA-256 `85a027edde983da1a2326416b08853c40fa1f90b58df66662059d43018617b21`. Manifest and checksum verified. Earlier review entries below document prior builds.

---


## Independent evidence release gate | 29 December 2026

**Hold production enforcement.** Publish this build for evaluation. The customer will supply the disposable Google Cloud project and access later. No live Google operation, permanent bucket lock or firewall change was attempted. This update supersedes the relevant findings below. It records an engineering assessment against the board criteria, without external certification.

[Independent monitoring and retention setup](GCP_EVIDENCE.md) · [Change and recovery procedure](UPGRADE.md) · [Deployment](DEPLOYMENT.md)

| P0 owner | Implemented and locally exercised | Required witness before acceptance |
| --- | --- | --- |
| Cloud architect and SOC | Separate policy and health publisher processes consume archived challenges. The policy observer checks Compute and effective interface rules. The health observer requires fresh results from separate primary and fallback uptime checks. The console reads distinct monitoring projects and repeats policy checks. | Demonstrate least privilege, publishing isolation, actual private route coverage, and live Google monitoring latency within the proof window. Verify other controls do not allow equivalent public access. |
| CTO | A failed snapshot upload blocks dispatch. Only explicit operator confirmation permits retry of an unreserved claim. A reserved operation permits readback only. Losing a reply, restarting, then reconciling produced one intercepted change. A stop racing an intercepted write left only the stop marker. | Repeat on the approved VM and policy with external audit logs. Observe provider revision conflicts, restart, emergency fencing, an approved private fallback and verified recovery. Exclude competing deployments and prove the out-of-band recovery plan. |
| CISO | Settings pins an existing Cloud Storage bucket. Replication checks locked retention and public access prevention, uses create-only writes, compares returned bytes and rejects divergent history. Emergency stop persists during archive outage. | Independent custodians must verify actual bucket policy, IAM separation, retention duration, ongoing availability, policy for expired objects and stale-volume recovery. Entries awaiting replication depend on host durability. |
| Data protection and enterprise owner | Local provider routing, credential protection and fallback regressions passed. | Organizational approval for each model, fallback destination, residency and retention remains outstanding. Perform live connectivity tests only after approval. |

### Evidence and limitations

- 286 backend tests passed with temporary PostgreSQL databases, including intercepted provider and console cases. Five additional uptime checks rejected stale, conflicting, missing, misdirected and incomplete series. Four installation and recovery tests passed.
- The production build and browser suites passed. Settings, archive pinning, Google discovery, advisory reasoning, scoped decisions, rejection controls, dual approval, conditional fallback and emergency stop were covered across UI and API tests. Cloud and model calls used test services. No customer account or private key was bundled.
- Local tests used the actual publisher and archive code against controlled HTTP responses. They cannot establish real Google IAM behavior or immutable custody. The manual live exercise stays open. No P0 sign-off is implied by publication.
- A fresh Docker rehearsal before final whitespace cleanup served all 1,663 paced reads successfully over TLS. With 50 MFA sessions, p95 was 265 ms and p99 was 422 ms over 1,000 calls. This short test provides no sustained capacity guarantee.
- The application remains single-host. Account replacement, controlled rearm, independent long-term archival review and the earlier enterprise scale and competitive priorities remain open. A separately deployed writer is outside this console's stop domain.

**Candidate archive** — 176 entries, SHA-256 `080e9676dfc61a441bf75809d083450d5cd3cc8bbccd4e5097db3674fdac93ba`. The hash refers to the distributed ZIP. This review and test harness remain in the repository.

---


## Integration and change-control decision | 29 December 2026

**Hold customer production enforcement.** Authorize evaluation in isolation only. No Google Cloud change was performed. This is a role-based assessment incorporating a separate agent review of implementation and release controls. It does not represent customer sign-off, an independent audit or a live-provider attestation. This section supersedes older readiness statements below.

[Organization deployment](ORG_SETUP.md) · [Integration and recovery runbook](UPGRADE.md) · [HTTPS and backups](DEPLOYMENT.md)

### What changed and how to judge it

| Perspective | Evidence and decision |
| --- | --- |
| CTO | Existing FastAPI, SQLite, workers and React application retained. Additive startup migrations register Google accounts, investigations and separate console storage. The seven provider adapters share a reasoning interface. Require cross-process failover tests before scaling beyond one host. |
| CISO | Encrypted credential records, separate read and delegated write roles, asset grants, explicit approvals and pre-dispatch checks passed local tests. The HMAC journal has append-only application controls. Host and key custody are shared. A host owner could roll back the database. No external retention lock has been demonstrated. |
| Product manager | Settings covers read-only account setup, project checks, scheduled ingestion, provider selection, fallback order, boundary preview and execution decisions. Enrollment still needs cloud IAM and independent publishers. Stopped or expired boundaries have no supported rearm or replacement process. |
| SOC lead | Detections supplies bounded evidence to advisory specialists with source attribution. Reviewers can reject a proposal. Model responses cannot authorize a change. A linked alert narrows enrollment. A verified firewall change alone does not prove incident resolution. |
| Cloud architect | Scope is a single eligible public TCP rule on a dedicated global policy and an exclusive VM identity. Correction narrows ingress. The approved fallback narrows to a different private range. Versioned snapshots support review. Arbitrary policy restoration and fleet changes are outside this contract. Two readers share a trusted process and rely on independent external metrics. |
| Enterprise customer | Customer-owned deployment and secrets, HTTPS and scoped accounts are supported. Local operator and approver enrollment is required for this console. Federated identity participation, managed keyless delegation, tenant isolation and high availability remain purchasing gates. |

### Release backlog and exit criteria

**P0 | Before live authorization**

1. Cloud architect and SOC lead must demonstrate the exact IAM grants, visibility, API response formats, effective policy and independent health publication in a disposable labeled project. Preserve before and after evidence, failed approvals, stale fingerprint refusal, recovery and cloud audit identifiers. Confirm no other account can publish trusted observations or operate the same policy.
2. CTO and CISO must witness emergency stop during a delayed write and restart after a lost provider reply. Prove no duplicate change and safe reconciliation. The workspace image rejects standalone live configuration. The local stop cannot govern another deployment, undo completed work or guarantee a Google fence after the change window closes.
3. Security operations must independently retain audit events, snapshots and signed checkpoints with retention enforcement and test restoration after host loss. Verify a restored older volume cannot silently reopen stopped work. Do not distribute writer credentials for observation deployments.
4. Data protection owners must approve each provider and fallback route. Verify real credentials, model availability, routing, failure behavior, data residency and redaction against each permitted service before sending customer observations.

**P1 | Before enterprise rollout**

- Product and IAM teams should implement reviewed boundary retirement, key rotation, stop recovery and identity lifecycle handling for federated actors. Exercise deprovisioning during an active case.
- Operations should measure ingestion lag, database contention, full journal verification cost and recovery time during sustained concurrent sync and investigations. Validate encrypted volume restoration at customer size and single-writer failover. The bundled backup utility is limited to 96 MiB.
- SOC engineering should link verified outcomes to the originating investigation, preserve history across changes to evidence, and validate coverage and missing-data warnings with analysts.

**P2 | Competitive priorities**

[CrowdStrike Falcon Next-Gen SIEM](https://developer.crowdstrike.com/ngsiem/overview/) provides a benchmark for ingestion, correlation and workflow breadth. [Cortex XSIAM playbooks](https://docs-cortex.paloaltonetworks.com/r/Cortex-XSIAM/Cortex-XSIAM-3.x-Documentation/Playbooks) provide a benchmark for reusable multistep response. Measure time to an evidence-backed decision, analyst handoffs and verified recovery against those workflows. Prioritize ticket synchronization, reusable approval steps and outcome reporting. No comparative performance or detection claims were tested.

### Validation record for this archive

- **Passed locally** — 280 backend tests including isolated PostgreSQL coverage, four deployment tests including encrypted backup and restore, TypeScript and production build, and the browser suites for access, approval, cloud ingestion, Google account setup, model routing and SOC investigation. External provider responses were controlled by test fixtures. An HTTPS test endpoint exercised model authentication and fallback.
- **Enforcement** — the browser exercise passed three consecutive times after correcting the test clock precision. Separate sessions requested, approved, applied a simulated policy change, observed failed health, applied the private fallback, verified recovery and stopped dispatch. API tests include single and dual review, rejection, denied access, discovery rotation, atomic proof retry, snapshots, restart persistence and standalone image exclusion.
- **Fresh Docker installation** — the extracted ZIP passed readiness, TLS, authenticated WebSocket and MFA checks. Paced read traffic used temporary assets and alerts. All 1,663 measured calls returned HTTP 200. The temporary project and volume were removed.

| Concurrent clients | Calls | Calls/s | p50 ms | p95 ms | p99 ms |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | 176 | 14.36 | 14 | 55 | 203 |
| 20 | 487 | 18.74 | 16 | 167 | 446 |
| 50 | 1,000 | 23.93 | 21 | 327 | 505 |

The largest stage ran 41.8 seconds. These figures characterize a short single-host read workload. They establish no sustained ingestion, external model latency, production SLA or multi-host capacity.

**Unverified** — real Google project discovery and IAM, live provider connections, real policy mutation, cloud fencing, independent publishers, live rollback and third-party immutable retention. No real cloud accounts or production resources were changed.

**Distribution** — [173-entry ZIP](release/Emberwatch-observation.zip), SHA-256 `8442376ac3bdb2932652753cf3d1fbfcbec2a82982558df862ecc4e468cf5326`. CRC, manifest contents against working files, blank bootstrap fields and private-key material checks passed. The review and source test harness remain outside the customer archive.

---

## Earlier board decisions and evidence


Current [GCP sandbox change-control assessment](#gcp-sandbox-change-control--28-december-2026-utc) and [deployment guide](GCP_LIVE.md).

**27 December 2026 · Repository revision `073be38` · Decision for the next 12–24 months**

**Approve a restricted, read-only design-partner program. Decline general availability as an autonomous defence platform, an EDR replacement or a SIEM of record. Keep live enforcement disabled.** Fund the first 90 days against evidence gates. No revenue, customer efficacy, compliance certification or service-level commitment is established by this review.

The first customer should be an enterprise cloud security team already paying for endpoint protection and a SIEM, with a separate infrastructure owner who approves fixes. Its painful question is *which open findings affect a service we own, who can authorize the change, and what proves the risk went away?* Emberwatch can already answer parts of the first two questions. It cannot reliably answer the third. The product worth funding is a **customer-hosted investigation and remediation assurance layer** that closes this gap across vendors. The make-or-break comparison is with an analyst using the customer's existing consoles and ticketing system.

**Scope and evidence.** This is a role-based review, without external directors, customer interviews or independent certification. It covers the main production profile, UI routes, API, data model, integrations, local monitoring, reasoning, response boundaries, separate fleet/pilot services, CI and deployment. Code references below are relative to this repository. The review did not include a line-by-line audit or penetration test. The earlier releases and GCP pilot record follow this decision. Where claims differ, use the current assessment.

[Execution plan, current controls and test evidence](#7-execution-plan-and-release-evidence)

## 1. Independent assessments and disputed decisions

| Seat | Independent judgment | Decision or condition for support |
|---|---|---|
| CEO | Suite replacement would force buyers to trust an unproven sensor, data store and response engine simultaneously. An installed Falcon or Defender estate is a prospective data source. | Sell one measured outcome to cloud security leads. Require paid evidence of time saved before adding another market. |
| CTO | React, FastAPI and SQLAlchemy are adequate for a pilot. Single-writer storage, synchronous full projections, process-local events and application-bound schedulers constrain failover and volume. | Preserve the modular application. Separate durable ingestion and query workloads first. Require measured recovery and load results before distributed deployment. |
| CISO | MFA, role checks and stale-review rejection are valuable. Authorization to review does not confer authority to change infrastructure. The audit database and the service that writes it share a trust boundary. | Require federated access, scope isolation, independently retained evidence and customer-controlled keys. No production writes authorized. |
| COO | A healthy container can still have stale feeds. The present backup tool has a size boundary, and a successful restore command alone does not establish service recovery. | Require a customer operator to install, rotate credentials, recognize feed loss and recover without developer assistance. |
| CFO | The unknowns are implementation hours per tenant, provider query charges, storage growth, model use and support. No cohort economics or paid demand were supplied. | Stage funding. Offer a bounded annual subscription and validate willingness to pay against measured labour savings. |
| Product manager | The asset drawer, alert links and approval record form a credible workflow. Missing ownership, handoff and closure evidence make the analyst finish outside Emberwatch. | One durable case across Graph, Detections, Approvals and an existing ticket system. Measure task completion and time, not screen count. |
| Product architect | A graph edge may express a dependency, a grant or an association. Those have different semantics. Imported observations, local decisions and verified outcomes also need separate lifecycles. | Use versioned observations, canonical identities, typed edges and an append-only case history. Preserve original provider identifiers. |
| Enterprise security advisor | A customer-hosted appliance still processes sensitive principals, topology and telemetry. A local password policy is insufficient for many procurement processes. | Require a deployment data-flow diagram, threat model, retention/deletion policy, independent security assessment and evidence of access revocation. |
| SOC lead | An absent observation may mean collection failed. Closing alerts on absence and arbitrary list truncation can hide work. | Treat collector health as evidence. Measure reopen rates, missed critical cases and false joins independently of automation speed. |
| MDR lead | Repeated single-customer installations are supportable for early pilots. A shared analyst console without customer boundaries, delegated access and scoped audit is unacceptable. | Defer shared tenancy and 24/7 managed service promises. First demonstrate separate deployments and controlled support access. |
| Independent director, customer value | Existing suites already provide investigation and automation. Another graph has little switching value. | Require a blinded comparison against the incumbent workflow on the same cases. Stop expansion if equivalent outcomes cost less in the incumbent. |
| Independent director, risk and capital | A successful rehearsal can be mistaken for authority to deploy. Counting generated agents rewards complexity. | Release funds only at the gates below. Give the security owner veto over any future change authority. |

**Resolved disagreements**

- The CEO wanted an autonomy-led pitch. The CISO challenged it using the review-only approval code and rehearsal grant checks. **Decision:** market automated collection, correlation and evidence preparation. Make the customer the change owner.
- The CTO considered a platform rewrite. The COO challenged migration risk for existing users. **Decision:** keep the UI, typed adapters and review contract. Move ingestion, storage and evidence behind tested interfaces. Avoid a simultaneous microservice rewrite.
- The SOC lead wanted raw evidence for every event. The CFO and privacy advisor challenged duplicate storage. **Decision:** keep the customer's SIEM as the raw system of record. Retain normalized facts, source references, timestamps and a policy-controlled evidence subset. Export immutable case decisions separately.
- Product proposed expanding the agent catalog. The independent directors required a simpler baseline. **Decision:** compare one bounded investigation assistant with deterministic correlation and normal analyst work. Additional agents require evidence of incremental value.

## 2. What the product actually does

**Implemented** means a working code path for the named scope. **Partial** means useful functionality with a material missing step. **Rehearsal** means an isolated or non-production path. **Missing** means no complete implementation found in the reviewed product. **Planned** below means a proposed investment with no delivery credit. Isolated provider tests leave live deployment unverified.

| Area and status | Code evidence | Consequence |
|---|---|---|
| **Implemented, single-instance deployment** | [Compose](docker-compose.yml), [backend image](backend/Dockerfile), [deployment script](scripts/deploy.py) and [CI](.github/workflows/ci.yml). Production selects live data, disabled host writes, disabled defence sandbox, loopback frontend and a persistent volume. Non-root backend, dropped capabilities, read-only filesystems and health checks are concrete controls. | Suitable starting point for a controlled installation. A customer still needs ingress TLS, secret lifecycle, monitoring and a recovery operator. No HA guarantee. |
| **Implemented, local identity and reviews** | [Identity](backend/app/identity.py), [access rules](backend/app/access.py), [mail](backend/app/mailer.py) and [fix reviews](backend/app/fix_reviews.py). Passwords, TOTP, invitation/reset, role checks, transactional decision, different requester and reviewer, and revision recheck. | Preserve these controls. An approved fix records a decision. It does not perform the fix. The baseline lacked enterprise federation. See section 7 for OIDC and SCIM. Section 7 also covers the restricted resource workspace. Partner verification and independent isolation testing remain open. |
| **Implemented adapters, partial data assurance** | [Catalog and paging](backend/app/vendor_api.py), [cloud sources](backend/app/cloud_sources.py), [scheduler](backend/app/connections.py), [feed normalization](backend/app/feeds.py) and [transport](backend/app/connection_http.py). Encrypted credentials, pinned cloud endpoints, leases, polling and repeatable IDs. The browser suite exercises 19 configured sources. | Splunk fired alerts, Sentinel incidents, Falcon alerts and XSOAR incident search are narrower than their parent platforms. ServiceNow inventory reads do not create or reconcile tickets. Provider availability, coverage and throttling need tenant evidence. |
| **Partial endpoint and detection coverage** | [Host probe](backend/app/host/probe.py), [detectors](backend/app/host/detect.py), [monitor](backend/app/host/monitor.py) and [host sync](backend/app/host/sync.py). Local process/socket observations, posture rules and IOC matches. | The backend sees its execution environment. A Compose container does not gain enterprise endpoint coverage. No managed, tamper-resistant cross-platform EDR fleet or demonstrated prevention efficacy. |
| **Partial multicloud context** | [Resource inventory](backend/app/resource_inventory.py), [finding matches](backend/app/cloud_findings.py), [cloud graph](backend/app/cloud_graph.py) and [access observations](backend/app/access_observations.py). Scoped IDs, many-to-many matches, explicit grants and selected rule indicators. | Missing references remain unresolved. Last-hour log totals replace the prior snapshot. They cannot identify a current, effective permission or certify an end-to-end path. Subscription inheritance, conditions, policy precedence and runtime context are incomplete. |
| **Partial prioritization and service impact** | [Path reasoning](backend/app/agents/attack_path.py), [graph service](backend/app/graphsvc.py) and [service registration](backend/app/host/sync.py). Heuristic weights, centrality, service membership and recovery ordering. Cloud overlays are added after the dependency graph is built. Local services initialize revenue per hour to zero. | Risk scores have no demonstrated probability calibration. Missing cost is unknown. A displayed zero can lead to a wrong business decision. Keep access edges separate from recovery order. |
| **Partial SOC workflow and UX** | [Route map](frontend/src/App.tsx), [Diagnostics](frontend/src/components/Diagnostics.tsx), [Detections](frontend/src/pages/Threats.tsx), [asset drawer](frontend/src/components/AssetDrawer.tsx), [Graph](frontend/src/pages/Graph.tsx), [approvals](frontend/src/pages/Approvals.tsx) and [command view](frontend/src/pages/Command.tsx). | Useful drill-through and separate open/recent queues. A single case with assignment, SLA, evidence freeze, escalation, ticket reconciliation and verified closure is missing. The reports route reuses the command view. Production hides several mission and recovery routes. |
| **Partial AI assistance** | [Reasoner](backend/app/llm.py), [provider settings](backend/app/llm_integrations.py), [adaptive logic](backend/app/agents/adaptive.py) and [Agents UI](frontend/src/pages/Agents.tsx). Advisory output, deterministic fallback, configured model probes and rule-based cadence. | A pressure formula adjusts a threshold without forecasting future events. No representative labelled accuracy, leakage, cost or analyst-benefit evaluation found. Offline success cannot establish hosted model performance. |
| **Rehearsal and demo-only functions** | [Factory](backend/app/agents/factory.py) contains intentional faulty offline attempts and fixture tests. [Assurance](backend/app/assurance.py) checks specific sandbox business transactions. [GCP writer](backend/app/gcp_firewall_pipeline.py) requires rehearsal mode. [Fleet](backend/app/gcp_fleet.py) is a separate read service. | Retain these as regression and safety tools. Do not count them as recursive production learning, real customer recovery, integrated fleet protection or production cloud enforcement. |
| **Implemented backup utility, partial continuity** | [Database](backend/app/db.py), [workflow checkpoints](backend/app/workflow.py) and [storage utility](scripts/storage.py). SQLite table creation, version-one index migration, encrypted cold backup and integrity checks. | The utility directs deployments above 96 MiB to offline volume snapshots. No demonstrated production-scale online recovery or cross-site failover. Platform restore and customer workload recovery are distinct objectives. |

### Evidence that changes the release decision

**Reproduced in this review.** The backend suite passed 194 tests in 88.61 seconds. Three tests skipped because isolated PostgreSQL databases were unavailable, at `test_defence.py:232` and `test_gcp_pilot.py:286,549`. The production frontend built. [The browser exercise](frontend/scripts/check-fix-review.mjs) passed against [isolated HTTPS fixtures](backend/tests/connector_receiver.py) across 19 sources, including enrollment, password recovery, independent approval, mobile diagnostics, scheduled ingestion, cloud evidence and linked asset navigation. It performed no remediation. These results establish integration mechanics. They do not establish detection accuracy, real IAM grants, external mailbox delivery, disaster recovery, production PostgreSQL behavior or customer cloud compatibility.

**Measured scaling signal.** In a disposable SQLite database I inserted preclassified assets with one parent dependency per non-root asset. Five sequential runs per size cleared the application graph cache and timed `graph_payload()` through compact JSON serialization. The figures exclude HTTP, rendering, concurrent users and rich cloud evidence. Local background tests may have added contention.

| Assets | Edges | Uncompressed bytes | Median | Range |
|---:|---:|---:|---:|---:|
| 1,000 | 999 | 632,100 | 41 ms | 33–77 ms |
| 5,000 | 4,999 | 3,181,099 | 241 ms | 224–267 ms |
| 10,000 | 9,999 | 6,361,102 | 532 ms | 517–562 ms |

At 10,000 assets the server constructs over 6 MB before a browser draws one relationship. A short cache can help repeated reads but cannot shrink the payload. First deliver bounded neighborhood queries and incremental refresh. This experiment does not establish a throughput ceiling or justify buying a graph database.

### Highest-risk findings

These are code-review risks and delivery gaps. No compromise or exploitable vulnerability is asserted.

| Priority | Evidence and failure mode | Required release proof |
|---|---|---|
| P0 | In [host monitoring](backend/app/host/monitor.py#L90), local new or triaged alerts absent from the current set can close outside a mission. An incomplete observation can resemble recovery. | Collection interruption must produce unknown or stale. Confirm resolution with independent evidence and preserve the prior alert state. |
| P0 | [Access policy](backend/app/access.py#L159) broadly permits authenticated reads after specific restrictions. Central workspace roles are not customer isolation. [Events](backend/app/events.py) fan out through a process-local client set. | Enforce object scope on queries, exports and event delivery. Prove wrong-scope denial and prompt revocation. Keep deployments separate until proven. |
| P0 | [Evidence digests](backend/app/events.py#L64) cover selected fields and live beside evidence. A hash in the same administrative boundary does not establish independent custody. | Independently retained append-only receipts covering actor, scope, time, revision, decision and outcome. Validate deletion and alteration detection in a controlled audit exercise. |
| P0 | [Connector paging](backend/app/vendor_api.py#L137) stops ordinary pulls above 5,000 records or 60 pages. [Scheduler](backend/app/connections.py) selects four due items per query. A busy source may repeatedly exceed the same window. [Health](backend/app/access.py) returns a static OK. | Distinguish liveness, readiness and evidence freshness. Demonstrate checkpointed replay, bounded retry, explicit gaps and recovery from provider throttling. |
| P0 | The command database, audit and checkpoints share a deployment failure domain. [Storage migration](scripts/storage.py#L15) initializes tables before checking the database version. | Validate compatibility before modifying storage. Restore a representative encrypted dataset on another host with independently recovered keys and reconcile decisions. |
| P1 | [Cloud reconciliation](backend/app/cloud_findings.py#L203) rebuilds indexes and revisits historical findings. [Executive API](backend/app/main.py#L807) reads whole known asset and vulnerability collections. [WebSocket delivery](backend/app/events.py#L33) awaits clients serially. | Measure queue lag and slow-user behavior. Reconcile changed IDs only, isolate slow clients and move expensive projections out of requests. |
| P1 | [Adaptive generation](backend/app/agents/adaptive.py#L555) can mark a passing version active, while [factory generation](backend/app/agents/factory.py#L362) has a pending-approval state. Production access restrictions matter. | One signed release process for all generated content. Keep generation and evaluation isolated from customer execution. |

## 3. Competitive benchmark

**Method.** Official vendor pages document offered capabilities, sometimes across paid modules. They do not demonstrate efficacy, price parity or a head-to-head win. No vendor tenant, third-party benchmark score or customer contract was available. The comparison asks what the buyer can already obtain and what Emberwatch must prove incrementally.

| Competitor | Documented buying alternative | Implication for Emberwatch |
|---|---|---|
| **CrowdStrike Falcon** | [Managed hunting](https://www.crowdstrike.com/en-gb/platform/threat-intelligence/adversary-overwatch/), [exposure management](https://www.crowdstrike.com/en-us/platform/exposure-management/), [Fusion automation](https://www.crowdstrike.com/en-us/platform/next-gen-siem/falcon-fusion/) and [Charlotte AI](https://www.crowdstrike.com/en-us/platform/charlotte-ai/agentic-security-workforce/). | Alert ingestion is far short of endpoint telemetry, managed intelligence or response coverage. Demonstrate faster handoff across Falcon and another cloud tool. |
| **Palo Alto Networks Cortex XSIAM / XDR** | [XSIAM](https://www.paloaltonetworks.com/cortex/cortex-xsiam) and its [platform overview](https://www.paloaltonetworks.com/resources/ebooks/cortex-xsiam) combine endpoint and extended detection, analytics, orchestration, threat intelligence and attack surface management. | Reading XSOAR incidents does not provide orchestration. Compete where customers want independent verification across different vendors and change owners. |
| **Microsoft Defender XDR / Sentinel** | [Unified operations and hunting](https://learn.microsoft.com/en-us/unified-secops/defender-xdr-portal), [automated disruption](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption) and [Defender for Cloud path analysis](https://learn.microsoft.com/en-us/azure/defender-for-cloud/how-to-manage-attack-path). | A Microsoft-only customer has little reason to add a duplicate portal. Prioritize heterogeneous estates and compare against existing incident and hunting workflows. |
| **SentinelOne Singularity** | [Endpoint protection and rollback](https://www.sentinelone.com/platform/singularity-complete/) and [Purple AI investigation](https://www.sentinelone.com/platform/purple/). | Product database backup cannot replace endpoint rollback. Use external response receipts and verify service recovery separately. |
| **Dropzone AI** | [AI SOC Analyst](https://www.dropzone.ai/product/ai-soc-analyst) investigates alerts using connected systems and produces evidence-backed dispositions. | A closer substitute for the proposed investigation layer. Summaries alone have weak differentiation. Benchmark traceability, abstention and handoff quality. |

### Capability-by-capability allocation

**Essential** means required to sell the chosen workflow. **Differentiate** means outperform the incumbent on a measured outcome. **Partner** means consume the capability while avoiding a native rebuild. The categories guide funding decisions.

| Capability | Current status and gap | Relevant comparator | Decision |
|---|---|---|---|
| EDR and XDR | Partial local observation and alert imports. No fleet prevention layer. | Falcon, Singularity, Defender | Partner for sensors. Cross-source attribution is essential. |
| SIEM and log management | Partial bounded pulls and summaries. No high-volume indexed historical search. | Sentinel, XSIAM | Partner for retention. Own reliable ingestion and source references. |
| SOAR and workflow automation | Partial policy evaluation and approval. External execution and durable ticket handoff incomplete. | Fusion, Cortex | Essential review and ticket lifecycle. Defer a general playbook builder. |
| Threat intelligence and hunting | Partial local watchlist and filters. No mature intelligence collection, expiry or federated hunt workflow. | OverWatch, Sentinel | Partner for intelligence. Add provenance and expiry only where decisions change. |
| Attack surface management | Partial indexed inventory and selected cloud exposure checks. No continuous external estate coverage. | Falcon Exposure, Cortex | Essential coverage of enrolled assets. Defer global discovery. |
| Vulnerability management | Partial CVSS and known-exploit prioritization. Broad authenticated scanning and continuous fix verification absent. | Falcon Exposure | Partner for scanning. Differentiate on verified closure. |
| Attack path analysis | Partial typed configuration trails and heuristics. No effective path verdict. | Defender for Cloud | Differentiate through accurate evidence boundaries and review history. |
| AI-driven SOC operations | Partial advisory reasoning and deterministic fallback. Quality and cost unmeasured. | Charlotte AI, Purple AI, Dropzone | Essential evaluation. Fund only measurable investigation lift. |
| Autonomous investigation and response | Partial correlation, approval and rehearsal. Production action outcomes unavailable. | Defender XDR, Dropzone | Differentiate on safe investigation and recorded handoff. Defer autonomous actions. |
| Cloud and workload protection | Partial inventory, findings, configuration and log snapshots. Missing workload runtime prevention. | Falcon, Cortex, Defender | Essential cloud coverage. Partner for runtime controls. |
| Identity security | Partial local MFA and selected cloud grants. No complete effective entitlement or identity threat detection service. | Defender, Falcon | Essential enterprise federation and scoped access. Partner for identity analytics. |
| Detection engineering | Partial rules, parsers and sandbox fixtures. No unified content release lifecycle. | Sentinel, Cortex | Essential replay, owners, versioning and rollback. |
| Incident management and forensics | Partial alerts, evidence and review history. No complete case or independent custody. | Defender, Cortex | Essential case ownership. Partner for deep forensic acquisition. |
| Predictive and proactive defence | Partial posture indicators. No calibrated forecast or prospective validation. | Falcon Exposure, Defender for Cloud | Differentiate on earlier verified fixes. Defer prediction claims. |
| Recovery and business continuity | Partial platform restore and simulated service checks. No proven customer workload recovery. | Singularity rollback and customer backup tools | Essential platform recovery. Partner for workload restores and verify outcomes. |

## 4. Signature outcomes and commercial test

These are bets to validate. None is a demonstrated competitive advantage today.

1. **Every decision carries its evidence.** Show the provider record, scope, age, owner, conflicting evidence and missing data behind each recommendation. Preserve unresolved matches. A reviewer should be able to reproduce a decision without trusting the model. Delivered by priorities 1, 3, 5 and 8.
2. **An approved change stays open until risk reduction and service health are verified.** Connect the customer's change ticket, accountable person, independent readback, recovery record and exception trail. This is the best first differentiator. Delivered by priorities 5, 6 and 9.
3. **Prioritize by service consequences validated by the customer.** Combine service ownership, criticality, confidence and recovery objectives. Display uncertainty when cost or topology is unknown. Beat severity-only ranking in a blinded review. Delivered by priorities 3, 7 and 10.

**Pilot design.** Recruit three independent design partners with an existing SIEM, endpoint platform and change process. Start with one recurring cloud configuration finding class, one customer-owned service and read-only sources. Collect two weeks of baseline data. During the next four weeks compare equivalent severity and service cohorts with and without Emberwatch. Randomize case order, record analyst hands-on minutes separately from waiting time, and have a second analyst adjudicate incorrect joins and missed critical cases. Include unresolved and failed cases in denominators. Report per-customer medians, tail latencies, sample sizes and uncertainty. Do not pool away a poor customer result.

**Commercial go/no-go.** Require at least 100 adjudicated cases per partner, a 30% median reduction in hands-on minutes for at least two partners, no observed increase in missed critical cases, no unauthorized changes and two paid renewals or conversions before scaling sales. Any critical miss requires review even if the median improves. If volume is inadequate, extend observation rather than claiming statistical certainty. If evidence collection costs more than the time saved, narrow the use case or stop.

### CFO planning model

All figures below are illustrative USD assumptions for budgeting. They are not company financials, market prices or a forecast. Validate them against payroll, provider bills and buyer interviews.

| Input | Planning case | Decision implication |
|---|---|---|
| Team and development | Eight full-time equivalents across backend/platform, integrations, security, frontend, operations, QA and product at $180,000 blended fully loaded cost each. $1.44M per year. Add $240,000 for independent assessment, test infrastructure and tooling. | $420,000 first-quarter envelope, $1.68M annualized and $3.36M over 24 months at constant staffing. Sales, corporate overhead and production customer support are additional. Authorize the first quarter only. |
| Price hypothesis | Test an $8,000 six-week paid pilot credited toward a $60,000 annual single-deployment subscription. Include agreed asset and connector bands. Quote exceptional retention or support separately. | Avoid charging per alert. Meter provider query volume, inference, support hours and onboarding effort per account before publishing bands. |
| Cost of service | $350 monthly vendor infrastructure and model costs, $600 support and $150 monitoring per account yield $13,200 annual recurring cost. Include $5,000 one-time onboarding in year one. | 78% recurring contribution margin, about 70% first year. At doubled recurring cost, margin falls to 56%. Disclose customer-paid compute, egress, SIEM and logging bills separately. |
| Commercial threshold | $60,000 less $13,200 yields $46,800 recurring contribution per account. $1.68M divided by $46,800 rounds up to 36 accounts. | This covers the modelled development envelope only. Company break-even also depends on sales, overhead and other costs. Require a credible route to at least 70% recurring margin. |
| Buyer economics | At $90 per loaded analyst hour and 10 minutes saved per investigation, each case saves $15. Annual subscription cost alone requires 4,000 cases, roughly 334 per month. | Qualify for sufficient case volume. At 500 cases per month the illustrative gross annual labour benefit is $90,000 before customer infrastructure and adoption costs. Do not claim avoided breach losses. |

## 5. Ten investments in delivery order

This is the approved baseline. Section 7 tracks implementation against it. Priorities indicate sequencing. P0 blocks unsupervised pilots, P1 blocks repeatable enterprise sales, P2 depends on a measured baseline and P3 is deferred. Complexity describes engineering and validation effort, not calendar time. M means one team and a bounded interface, L means several components, XL means migration or cross-team assurance. The targets below are proposed gates.

### Phase 1 · Months 0–3 · Make observations trustworthy

| Rank, priority, size and owner | Business value and expected outcome | Technical work and dependencies | Acceptance gate |
|---|---|---|---|
| **1 · P0 · L · Platform and SOC** — Collection integrity | Operators know when visibility is incomplete. No false closure during an outage. | Track coverage, high-water marks, replay gaps, error budgets and cause-specific freshness. Make incomplete samples unknown. Add readiness and source alerts. Requires provider fixtures, source owners and polling contracts. | In 100 interrupted, delayed, throttled or replayed test runs, zero silent loss or false closures. Staleness visible within two missed intervals. Reconcile counts with source records. |
| **2 · P0 · L · CISO and identity** — Enterprise access and isolation | Customers can revoke access centrally and control sensitive evidence. | Integrate one OIDC identity provider, group mapping and lifecycle revocation. Scope queries, streams and exports. Separate admin operations from review permissions. Test key rotation, encrypted persistence and restricted egress. Requires a partner IdP and access matrix. | All unauthorized combinations denied across API, UI, exports and WebSockets. Revocation within five minutes. Rotation and recovery drill pass. No unresolved critical or high assessment findings before customer data. |
| **3 · P0 · L · Data engineering** — Canonical evidence and identity | Analysts can trust joins and trace disputes. | Version normalized events, provider scopes, resource aliases, timestamps, confidence and source references. Keep revisions and conflicts. Incrementally reconcile affected keys. Depends on 1 and the access model from 2. | At least 99% precision on 1,000 independently labelled links with at least 95% recall for eligible exact identifiers. Zero wrong-account joins in the regression set. Report unmatched and ambiguous rates independently. |
| **4 · P0 · XL · CTO and operations** — Reliable storage and deployment | Installation, upgrade, backup and recovery become repeatable. | Establish a supported single-customer capacity envelope. Introduce versioned migrations, durable jobs and an outbox. Move operational state to PostgreSQL behind repositories for the enterprise profile. Add bounded graph queries, telemetry retention, off-host restore, software bill of materials and signed releases. Depends on 1–3 contracts. | Two clean installs by non-developers in under one hour after prerequisites. Restore a 1 GiB dataset with ≤15 min data loss and ≤60 min recovery. At 10,000 assets, 20 readers and continuous ingest, p95 first graph response under 2 s and 500 KB. Publish workload and failures. |

**Gate A.** Days 1–30 establish baselines, data contracts and partner scope. Days 31–60 deliver failure handling, access tests and a migration rehearsal. Days 61–90 run restore, load and independent review. In parallel, recruit partners using sanitized data. If the migration overruns, preserve the existing isolated installation and defer enterprise rollout. A date does not waive a gate.

### Phase 2 · Months 4–9 · Close the operational loop

| Rank, priority, size and owner | Business value and expected outcome | Technical work and dependencies | Acceptance gate |
|---|---|---|---|
| **5 · P1 · L · Product and SOC** — One case and change handoff | Less duplicate triage and a named owner for every critical issue. | Add incident, owner, evidence timeline, SLA, disposition, reopening and escalation. Implement one bidirectional customer-selected ServiceNow or Jira integration with idempotent updates. Include source links and a shift handover view. Depends on 2–4 and a partner test instance. | All high-priority pilot cases have an owner or escalation. No duplicate tickets in 100 retry tests. At least 90% of ten representative analysts complete the handoff without help. |
| **6 · P1 · L · Security engineering** — Independent audit and approval | A buyer can reconstruct exactly what was approved, by whom and against which version. | Extend review snapshots with expiry, owner approval where required, separation of duties, externally retained receipts, retention rules and export verification. Requires 2, 3, 5 and customer-controlled storage. | Reconstruct every decision in a 100-case sample. Reject all stale, expired, duplicate and self-approved reviews. Detect all seeded audit discrepancies. |
| **7 · P1 · L · Integrations and detection engineering** — Verified partner coverage | Fewer blind spots and lower onboarding cost. | Certify the first SIEM, EDR, cloud and identity combinations in partner tenants. Add one vulnerability source and directory ownership. Version rules and mappings, replay labelled events and use customer SIEM references for hunting. Depends on 1, 3, 5 and authorized test tenants. | Three partner installations survive credential rotation, pagination, rate limits and schema drift. Reconcile ≥99% of eligible source records in agreed windows. No silent discarded pages. Track recall per rule and customer. |

**Gate B.** Require a partner operator to run a shift without engineering support, including a broken connector, unresolved asset, denied review, reopened case and exported audit record. Obtain actual support and query bills. Pause connector expansion until the existing combinations pass.

### Phase 3 · Months 10–15 · Automate investigation under supervision

| Rank, priority, size and owner | Business value and expected outcome | Technical work and dependencies | Acceptance gate |
|---|---|---|---|
| **8 · P2 · L · AI lead and SOC** — Evidence-grounded investigation | Analysts get a reproducible first draft with explicit uncertainty. | One read-only assistant retrieves authorized case evidence, cites source IDs and abstains on missing data. Add redaction, model/version logging, cost caps, prompt-isolation tests and deterministic fallback. Depends on 3, 5–7 and labelled cases approved for evaluation. | On ≥300 held-out cases, ≥98% of factual claims supported by cited records, zero unauthorized disclosures or actions, ≥30% lower median handling time and no observed increase in critical misses versus baseline. Publish cost per completed case. |
| **9 · P2 · XL · CISO and reliability** — Verified recovery after customer changes | Evidence of actual risk reduction instead of a closed ticket alone. | Consume customer change receipts. Re-read posture independently, check customer-defined service health, record exceptions and escalate failed recovery. Exercise fencing, emergency stop and rollback only in isolated rehearsals. Depends on 4–7, independent data sources and a service owner. | In 100 controlled cases, no closure without both required proofs. All failed checks reopen or escalate. Repeat interruption and stale-revision rehearsals without duplicate effects. Production write authority requires a separate board decision. |

**Gate C.** Compare the assistant against the same workflow without AI. If it fails quality or unit-cost targets, retain deterministic correlation and customer-led closure. No recursive code activation.

### Phase 4 · Months 16–24 · Prove differentiation

| Rank, priority, size and owner | Business value and expected outcome | Technical work and dependencies | Acceptance gate |
|---|---|---|---|
| **10 · P2 · L · Product, finance and customer service owners** — Service-aware prioritization | Resolve the issues with the greatest verified business consequences first. | Import owner-approved service dependencies, recovery objectives and impact bands. Preserve unknown economics. Compare explainable service-aware ranking against severity-only ranking. Track recurrence and actual resolution. Depends on 3, 5, 7 and 9. | Across three partners, improve independently judged top-ten relevance by ≥20% relative to severity alone, reduce median time to verified closure by ≥25%, and secure two paid conversions at acceptable margin. |

**Gate D.** Expand only the vertical and integration combination with repeatable economics. P3 work stays unfunded until that evidence exists.

### Architecture decision

Keep React, FastAPI, the provider contracts, isolated fixture tests, user-facing approval history and production write restrictions. Separate ingestion workers from interactive reads. Persist observation versions and a transactional event outbox before acknowledging work. Scope every record and query to a customer deployment. Build bounded projections for investigations, graph neighborhoods and queues. Retain customer SIEM references for raw evidence. Keep immutable audit receipts in a separate administrative domain. The reasoning service gets a scoped evidence view without infrastructure credentials.

Migrate one connector at a time using shadow reads and replay comparisons. Reconcile counts, revisions, permissions and case links before cutover. Maintain one authoritative writer and a tested return to the previous application version. Keep standalone SQLite support for small isolated deployments until enterprise migration gates pass. A dedicated graph database or streaming cluster needs an observed bottleneck after bounded reads.

## 6. Formal board verdict

1. **Can we compete with CrowdStrike and Palo Alto Networks?** No credible suite-level challenge in 24 months. A credible complementary sale is possible where disconnected tools leave an expensive gap between alert, change owner and verified resolution.
2. **Where are we behind?** Managed sensors, prevention efficacy, long-term event search, identity depth, verified cloud coverage, mature incident operations, enterprise isolation, resilience, independent assurance and distribution.
3. **What is strongest?** Scoped correlation, navigable evidence, transactional review and restraint when evidence is incomplete. The potential advantage is the combined record of ownership, authorization and independently verified outcome. The last part remains unfinished.
4. **What are the ten priorities?** Collection integrity, enterprise access, canonical evidence, reliable deployment, unified cases, independent audit, certified integrations, evaluated AI assistance, verified recovery and service-aware ranking. Fund them in that order, with parallel work where dependencies permit.
5. **What should stop?** Freeze work on a proprietary endpoint agent, SIEM replacement, general SOAR builder, recursive specialist expansion, decorative compliance scoring, unsupported prediction claims, additional demo scenarios and shared MDR tenancy. Keep existing safety regressions and working integrations.
6. **What requires redesign?** Data ownership and lifecycles, background processing, bounded query projections, authorization boundaries, independent evidence retention and the distinction between approved, attempted, observed and verified states.
7. **What earns trust and purchase?** A customer-run install and restore, verified integrations, federated access, independent assessment, documented data flows and subprocessors, retention controls, signed updates, support commitments, attributable decisions and measured savings on the customer's own cases. No certification claim without the corresponding assessment.
8. **Where can we be in 12–24 months?** At month 12, aim for supervised investigations and ticket handoffs in three isolated partner environments. At month 24, aim for a repeatable paid product in one segment with independently evidenced closure. If customers prefer incumbent workflows or delivery stays services-heavy, narrow to an integration and assurance module.

**Resolution.** Approve gated engineering and partner discovery. Withhold broad enterprise launch, autonomous production changes and suite replacement claims. The first return to the board must include the failure matrix, named partner use cases, measured cost per investigation and restore evidence.

## 7. Execution plan and release evidence

**27 December 2026 · First implementation review · Gate A remains open.** The findings above describe the baseline at revision 073be38. This section supersedes the affected findings. The approved deployment remains one isolated workspace per customer, with observation and human review only. A decision never triggers a provider change.

### Assigned remediation and approvals · P0

**Release decision.** Allow isolated review of proposed fixes. Live enforcement remains off. Approval records a decision and leaves the finding open. No execution adapter, mission, provider write or permission change to the running customer's accounts was introduced.

**Administrator setup.** In **Settings → Resources**, select a person or group. Assign **Remediation** to operators and **Approvals** to independent reviewers for the same assets. Save each rule. Choose inventory, detection, graph and report visibility separately. Existing rules start with empty action columns. Unassigned operators and approvers retain their prior read visibility but cannot submit or decide fixes. Removing a rule may restore broad reads. Check inherited grants before removing an individual restriction.

| Gate | Behavior |
|---|---|
| Product and operations | Operators can preview open findings with fixes, load path and priority recommendations, submit notes and track their own requests. Assigned approvers see the proposal, change target, requester note, expiry and decision history. A local administrator retains workspace oversight. |
| Security | A grant cannot elevate a role. Assigned reviews require known assets, the actual target and all nodes on a reviewed path. An operator cannot approve their own request after switching roles. Non-fix decisions are unavailable to operators and approvers. Review access includes fix text, finding details and notes independently of inventory access. Avoid sensitive data in free text. |
| Engineering | Before a review write, SSO sessions recheck the provider. After acquiring the workspace write lock the handler checks session validity and the current assignments. A revoked reviewer cannot approve or reject a previously loaded item. Revocation does not cancel an existing submission. Another assigned reviewer may decide it until expiry. Approval rechecks the proposal revision. Audit entries and decisions commit together. |
| Rollout | Confirm asset IDs and group mappings with the customer's directory. Verify provider availability and revocation latency under load. Keep live execution disabled pending a separate release decision. |

**Validation.** The full suite passed 243 backend tests with an isolated PostgreSQL service. Workspace authorization used SQLite. Three deployment tests and the frontend build passed. The [browser workflow](frontend/scripts/check-fix-review.mjs) saved assignments in Settings, submitted a fix on a mobile viewport, approved it as another user, verified both audit actors and confirmed the finding remained open. A final run of 38 access and identity tests passed, including anonymous denial, credential revocation between authorization and commit, stale assignments, rejection, path scope, changed proposals, duplicate decisions and self-approval after an SSO role change. Tests used isolated identities and services.

**Local activation completed.** Restarted the production-mode workspace API on 127.0.0.1 port 8000 after checking for active missions and connection leases. The launcher keeps host writes, defence execution and GCP discovery disabled. Readiness returned ready. Settings loaded through port 5173. Anonymous requests to the review workspace, recommendations, approvals and resource settings returned HTTP 401. The 38 isolated access and identity tests passed again.

**Running workspace validation passed · 28 December 2026 UTC.** The signed-in administrator used Settings to create two temporary local accounts and assign separate Remediation and Approvals grants for NetBIOS (`svc-139`). SMB (`svc-445`) remained outside the operator's scope. Two independent HTTP clients used the running application on port 5173 for activation, authenticator enrollment, sign-out, password and backup-code sign-in, queue reads and decisions. The administrative steps used the browser. The role-specific actions used the application API.

| Check | Observed result |
|---|---|
| Assigned and unassigned assets | The operator saw only assigned findings. Preview of the real NetBIOS finding succeeded. SMB preview and submission returned 403. The approver could neither submit nor use the remediation queue. The operator could neither list approvals nor approve the request. |
| Revocation while pending | Moving the approver to SMB removed the NetBIOS request from the same session's queue. Direct approval and rejection returned 404 and the request stayed pending. |
| Independent decisions | Restoring the NetBIOS assignment allowed rejection of `FIX-45122d5b2f6207577266`. Resubmission created `FIX-9374cf4ea51538d6153c`, which the independent approver approved. Duplicate submissions returned the existing request. A second decision returned 409. Both reviews recorded the operator and reviewer separately. |
| Execution and cleanup | A temporary validation finding was inserted directly into the workspace database solely for the two decisions and removed afterward. Neither review created a mission. Both real findings remained open and the unrelated pending review on `svc-135` stayed pending. Both temporary accounts were disabled, their sessions ended and their grants removed. The initial run retained the disabled identities and completed reviews until the cleanup below. Readiness passed after cleanup. |

**Decision.** Close the local review-only workflow gate. Live enforcement remains off. These results do not authorize deployment of fixes or validate external directory behavior.

**Direct UI retest and cleanup · 28 December 2026 UTC.** Separate operator and approver accounts activated with MFA, signed out and signed back in with passwords and fresh authenticator codes. The operator saw NetBIOS and no SMB results. The approver assigned only SMB saw zero reviews while the NetBIOS request was pending. After the administrator moved Approvals to NetBIOS in Settings, the reviewer saw the matching ID and requester note, rejected `FIX-8d9a0a44481e8d8926a2` and approved the operator's new submission `FIX-d14a0a82f858471ae0b1`. Both decisions showed the reviewer and comment. Four submission and decision audit events were verified. Neither request created a mission. A host scan had closed the temporary validation finding, which was reopened directly for this check. No real finding was submitted.

Both accounts signed out and were disabled. Their rules were removed in Settings. Scoped database cleanup removed both test identities, their account-specific sign-in limits, the temporary finding and four validation reviews across the two runs. Audit history was preserved. Foreign keys and readiness passed. Four real findings remain open and the existing pending review on svc-135 is unchanged.

**Organization handoff · observation only.** Build with `python scripts/package_release.py`. The distribution excludes development seeds, scenario data, test suites, local state and internal reviews. A fresh extraction passed ZIP and digest checks, bootstrap generation, Compose configuration, clean npm install, production UI build, SQLite migration and application readiness using the configured origin. Startup had no workspace users, sessions, missions, approvals or direct connections. The collector observed the runtime environment. The initial check lacked Docker Engine. The following drill supersedes that limitation.

### ZIP deployment and recovery · 28 December 2026 UTC

**Decision.** Local single-host Docker installation passed for observation mode. Live enforcement stays off. The tested 161-file ZIP has SHA-256 `a91ed5b56e57f725da67060d11ebe06637a25726fc6830e137e26af6b06e6cb2`.

| Gate | Result |
| --- | --- |
| Clean install | Verified digest, extracted into a new directory, generated keys, supplied the first email, ran check and up. Docker Engine 28.3.2 and Compose 2.39.1 built and ran both services as non-root Linux containers. Port 8080 was occupied, so the isolated deployment used loopback port 18087. |
| Setup and authorization | API checks through nginx confirmed MFA activation for admin, operator and approver. Reusing the bootstrap code failed. Anonymous user management returned 401. Both restricted roles saw only their assigned asset, could open their assigned review workspace and received 403 for user management. Authenticated WebSocket greeting passed. Review decisions were tested separately in the earlier workspace. |
| Recovery | Restart preserved three users and two grants. Running backup was refused. A stopped-stack encrypted backup restored to a separate empty volume. The prior session was rejected and a fresh password plus MFA login confirmed users and grants. |
| Defects fixed | The proxy previously returned HTML at /readyz. It now checks backend readiness, refreshes backend DNS and bounds health timeouts. Stopping the backend returned HTTP 504 in 2.01 seconds, down from 60 seconds. Restart restored JSON ready status. Preflight now checks email format, local port consistency, origin, bootstrap token and distinct keys. Four deployment unit tests passed. |
| Handoff | Removed drill containers, volumes, archives and credentials. Verified a separate clean install at the browser activation screen with one pending administrator and zero workspace users, sessions, approvals, missions or direct connections. Legacy host writes, defence sandbox and GCP discovery were disabled. |

The following HTTPS drill extends this local result. External mail, identity and data providers, sustained load and cross-host disaster recovery require separate validation.

### Direct HTTPS and concurrent access · 28 December 2026 UTC

**Decision.** Approve the refreshed ZIP for single-host observation pilots. The incoming request assumed enforcement was already active. Production startup rejects host writes and the GCP writer supports rehearsals only. No enforcement target or rollback boundary was supplied. No customer infrastructure changes were made.

Tested archive SHA-256 `feb174aa6852f5a84caeafe92b8a4de73ae4ee7873b0242be8d05c0341be78c8`. All 163 entries matched their source files. The load generator, private keys, credentials, databases and test fixtures are excluded.

**Security.** Direct nginx TLS takes a customer certificate chain and key through a read-only mount. The launcher checks the key pair, HTTPS origin and port, and rejects non-loopback plaintext exposure. The isolated run used a temporary private CA with client-side trust and hostname verification, HSTS, secure HttpOnly host cookies, MFA enrollment, an authenticated WebSocket greeting and an anonymous access denial. A customer DNS name, certificate renewal and ingress remain site-specific checks. The existing local HTTP installation was kept separate.

**Performance.** Run `python scripts/load_release.py` with the backend dependencies, the ZIP and checksum in release/, a local Docker daemon and loopback port 18443 free. The harness created a separate Compose project, inserted 1,000 synthetic assets and 10,000 alerts in that temporary database, then activated 50 distinct MFA viewer sessions. The API and frontend used the shipped limits of two CPUs and half a CPU respectively. Times include client JSON decoding. The four-client mix used overview, inventory, alerts and session. Larger stages also read approvals, telemetry and vulnerabilities.

| Clients | Pause per request | Elapsed | HTTP 200 / requests | Requests/s | p50 | p95 | p99 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 4 | 250 ms | 12.17 s | 177 / 177 | 14.54 | 13 ms | 46 ms | 173 ms |
| 20 | 1 s | 25.98 s | 494 / 494 | 19.01 | 18 ms | 118 ms | 203 ms |
| 50 | 2 s | 41.56 s | 1,000 / 1,000 | 24.06 | 14 ms | 236 ms | 408 ms |

**Cross-platform fixes.** The Linux runner exposed missing default temporary-directory handling. Resolved directory boundaries now exclude similarly named siblings and traversal outside a configured root. The Restart page handles disabled workloads and missing baseline evidence. Browser checks follow the current investigation queue to the matching record and distinguish the brand link from the 16 workspace destinations.

The first four-client run returned 23 responses at p95 5,328 ms. SQL aggregates replaced full table materialization, and authorized unrestricted reads reuse serialized lists until SQLite reports a commit. Restricted views continue to use their own projections. Joining findings directly to their asset names reduced the 50-client vulnerability p95 from 7,172 ms to 231 ms. Regression checks covered post-commit refresh, changes of scope and aggregate counts. All 245 backend and four deployment tests passed locally. The three previously failing browser checks passed on rerun. A further test-only reset race was fixed by wrapping SQLite schema replacement in a transaction. An independent reader test passed during the drop. The reset module and tests are excluded from the archive. The browser harness now starts the full session-aware API on loopback. Separate requester, approver and operator checks, emergency stop and preauthorized workflows passed locally in both isolated exposure and recovery profiles. The load project, volume and test keys were removed.

**Browser regression.** The production frontend build and isolated browser suite passed. Scenarios covered OIDC, SCIM, permission changes, operator and approver separation, email recovery, scheduled connector sync and linked graph and detection views. External systems used local test services.

**Limits.** These short, paced reads on a single machine do not measure continuous high-rate ingestion, multiple tenants, full interactive browser journeys at scale, peak throughput or high availability. Treat the measurements as a baseline. Repeat with the customer workload before setting a service commitment.

### Resource permissions · P0

**Decision.** Approve the assigned workspace for isolated evaluation. Production enforcement remains off. The new boundary covers asset inventory, detections, dependency graph, incident reports and fix reviews. It does not establish shared-customer isolation. No rules were applied to customer accounts during development.

**Configuration.** A local administrator opens **Settings → Resources**. Select a local workspace user, a federated user, a mapped SSO group or a synchronized directory group. Select assets separately in each column. Filter the table before using **All shown**. **Clear** removes every selection in that column. Save the rule to apply it. An empty column denies the view. An entirely empty rule denies all six columns. Newly discovered assets have no implicit grant within a restricted view. Local administrators remain recovery accounts. Federated users appear after provisioning or while a grant is available.

| Decision | Behavior |
|---|---|
| No rule | Existing read permissions continue until restricted. Operators and approvers need explicit assignments for fix requests and decisions. The first group rule switches all SSO accounts to group-based access. Unassigned local users keep their role-based visibility. |
| Several matching groups | Allowed asset IDs combine separately for each view. An individual rule can only narrow a group grant. SSO users without a matching group receive no resources while any group rule exists. |
| Identity changes | Mapped SSO groups bind to issuer, client and group name. SCIM teams bind to directory IDs, independently of the role group. Deleting and recreating the same team name does not inherit a SCIM rule. Affected sessions must sign in again when membership changes. Existing SSO sessions predating the membership store also require sign-in. |
| Removal | Removing a rule can expand access. Removing the final group rule restores role access to SSO identities without direct restrictions. Save an empty rule when the intent is to deny. Changes require the current policy revision. The audit log records the actor, target, revision and previous and replacement grants. |
| Reports and alerts | Only records with at least one linked asset and no hidden linked assets are returned. Asset lists for reports and detections are independent. Report download requests a fresh filtered response. Raw evidence, unrestricted mission documents, global activity and execution are blocked. Titles and hostnames remain visible for permitted records. This control does not redact identifiers embedded in free text. |
| Graph and live events | Dependency and resolved cloud edges require both endpoints. Global topology metadata, raw connection details and paths are excluded. Restricted accounts cannot subscribe to the workspace event stream. A policy change triggers reauthorization before further delivery. The restricted UI polls for access changes every five seconds and refreshes records every 30 seconds. Already downloaded data cannot be recalled. |

**Validation.** The full run passed 241 backend tests with isolated PostgreSQL and no skips. Three deployment tests, the production build and the browser workflow passed. [Access tests](backend/tests/test_resource_access.py) exercise hidden asset URLs, cross-asset alerts, independent export scope, unauthorized writes, alternative APIs, WebSocket disconnection, stale policy edits, combined group and user restrictions, and SCIM team identity. The [browser test](frontend/scripts/check-fix-review.mjs) uses Settings to limit a federated group to the graph and a local operator to asset, detection and report access. It checks the exported incident IDs. Anonymous access to the permissions API and incident endpoint returned HTTP 401 on the running workspace. The authorization design follows the [OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) on checking requests and denying unassigned access within the protected boundary.

**Remaining gate.** Validate with the customer’s actual directory, asset identifiers, alert titles and export requirements. Test revocation during concurrent reads, large group sets and graph workloads. Independently review bypass resistance before onboarding sensitive data. Restricted users can participate in assigned reviews. They cannot run missions or download complete mission reports. Keep each customer on a separate installation.

### SCIM directory lifecycle · P0

**Release decision.** Accept for an isolated provider trial. The workspace implements inbound SCIM 2.0 for direct users and group memberships. The identity provider pushes assignments and changes to Emberwatch. Its provisioning schedule determines when updates arrive. No outbound directory writes, cloud changes or autonomous enforcement have been introduced. The local workspace remains unconfigured until an administrator connects an issuer and explicitly enables SCIM.

**Setup in Settings → Directory**

1. Keep a tested local administrator for recovery. Enable SSO and confirm the issuer, client, UserInfo groups and exact group-to-role mappings in Settings → SSO. Use an HTTPS workspace origin reachable from the directory service. The local loopback URL is for workstation validation only.
2. Choose **Enable SCIM**. This ends existing SSO sessions and requires synchronized membership for every future federated sign-in. Local accounts remain independent. Copy the generated bearer token immediately into the provisioning service, then hide it. Emberwatch retains only the token digest. Use the displayed base URL ending in <code>/api/scim/v2</code>.
3. Map the stable OIDC subject <code>sub</code> to SCIM user <code>externalId</code>. Do not use a mutable name or email for identity linking. Provide a unique <code>userName</code>, the account's active state and direct groups. Each group display name must match an SSO mapping. A tenant whose pairwise subject cannot be supplied by its provisioning service needs a verified identity mapping before adoption.
4. Assign a pilot group. Run the provider’s initial provisioning job, then enable automatic updates there. Check the user, group, mapped role, member count and most recent write in Directory. Test offboarding and return with the provider. Record the elapsed time from the directory change through session loss. A displayed role is the directory mapping only. Access also requires a valid OIDC session and an unambiguous matching role from UserInfo.
5. Rotate the token when required and update the provider immediately. **Pause provisioning** invalidates the token, ends federated sessions and blocks federated login. Resume generates another token and retains existing directory records. Reconcile missed changes before reopening access to users. Restore also clears sessions and pauses the restored directory. Disable SSO before permanently disconnecting and deleting the local mirror. Changing issuer or client requires disconnecting the old mirror first.

**Scope and evidence.** The [SCIM service](backend/app/scim.py) handles Users, Groups, resource discovery, equality filters, pagination, PUT, atomic PATCH and DELETE. It checks optional If-Match versions. Duplicate memberships are idempotent. Removing a member invalidates that subject’s sessions in the database transaction. Group deletion, deactivation, role changes and account deletion also invalidate affected grants. The next protected request or event delivery checks the session. A directory token has no console privileges. Provisioning cannot create local passwords or change local administrator accounts. The audit trail records operations, resource IDs, versions and counts of revoked sessions. Deprovision separate local identities independently.

**Local validation.** All 237 backend tests passed with isolated PostgreSQL, including [11 SCIM tests](backend/tests/test_scim.py). Three deployment tests passed, including restore with the provisioning credential invalidated. The production build and [browser workflow](frontend/scripts/check-fix-review.mjs) passed against an isolated identity provider and a separate provisioning client. The test used the token generated in Settings, checked user and group visibility, removed and restored membership, deactivated and reactivated the user, then deleted both records. Separate tests verified token rotation, stale versions, duplicate delivery, transactional rollback of an invalid group update, denial of conflicting roles, WebSocket disconnection and continued access for an unaffected user. Anonymous requests to both local directory endpoints returned HTTP 401. No partner connection, customer records or production enforcement were used.

**Limits.** One issuer and client per workspace. Requests are bounded to 1 MiB and 1,000 patch operations, with up to 200 resources per list page. Flat membership only. No bulk endpoint, arbitrary SCIM expressions, password sync or nested membership expansion. A provider outage can delay delivery. Validate the intended provider's attribute mappings, user rename behavior, group deletion, assignment removal, token rotation, resync and end-to-end revocation latency before customer rollout. The five-minute target remains unverified in a partner tenant.

### Enterprise identity increment · P0

**Decision.** Accept the OIDC implementation for isolated provider evaluation. Keep Gate A open for partner validation, resource authorization, directory lifecycle and independent assessment. Enforcement remains disabled. A workspace SSO role does not grant a GCP writer identity or permit infrastructure changes.

**Setup for a local administrator**

1. In **Settings → SSO**, copy the redirect URI. Register that exact URI on a confidential web application with the organization's identity provider. It is the configured workspace origin followed by \`/api/auth/oidc/callback\`. Use HTTPS outside loopback. Retain a tested local administrator and recovery method.
2. Enable the authorization code flow with S256 PKCE, RS256 signing and client secret basic authentication. Use one HTTPS issuer without a trailing slash, with discovery, authorization, token, JWKS, UserInfo and token introspection on the same origin. Require MFA at the identity provider. Allow the client to introspect its tokens. The issuer must support live token status and expose current group membership as an array of strings in UserInfo. Providers using only ID-token groups, mandatory cross-origin endpoints or different client authentication methods need a separate compatibility review.
3. Enter issuer URL, client ID and secret. Set scopes beginning with \`openid\` and the exact UserInfo claim name. Map case-sensitive group names or IDs to viewer, operator, approver or administrator. Assign a single effective role to each person. Several groups can map to the same role. Missing or conflicting matches deny sign-in.
4. **Test provider** checks discovery, advertised capabilities, RSA key availability and the response to an inactive-token introspection request. **Verify and enable SSO** repeats these checks, saves the encrypted secret and invalidates previous federated sessions. Test **Continue with SSO** in a separate browser session before inviting staff. The connection test alone cannot establish that a directory returns the right groups or enforces MFA.
5. Review active sessions, subjects, verification times and expirations in Settings. **End session** terminates one workspace session. Remove the directory entitlement to prevent another login. **Disable SSO** removes the saved client secret, invalidates outstanding login flows and revokes all federated sessions. Local accounts are independent and must be disabled separately if needed.

**Control boundaries.** The workspace uses an issuer-and-subject identity separate from local usernames. It validates state, nonce, PKCE, signature, issuer, audience, expiry and subject consistency. Access tokens and client secrets use the deployment integration encryption key. Restore clears browser sessions and federated grants. Only local administrators may configure federation. An administrator must review duplicate local and directory identities when assigning approval authority.

**Revocation.** Each authenticated request and push checks session validity. After 60 seconds, the next authorization requires successful introspection and a fresh UserInfo lookup. A background check also reviews idle sessions in batches of 50. An inactive token, lost group, different role, ambiguous mapping, identity mismatch or failed verification ends the session. Users sign in again after expiry or a role change. Provider caching and directory propagation affect actual end-to-end revocation time. Verify disablement, group removal and secret rotation in a partner directory under load before claiming the five-minute target. Directory provisioning is a separate opt-in SCIM control. OIDC sign-in does not use refresh tokens or initiate upstream global logout.

**Test evidence.** The full regression run passed 225 tests with isolated PostgreSQL and no skips. Three deployment tests, the production frontend build and browser workflow passed. The focused suite was then rerun with an additional independent-approval test. [Focused tests](backend/tests/test_oidc.py) passed 19 cases covering invalid signature and claims, state mismatch, inactive tokens, ambiguous and missing groups, provider outage, encrypted storage, settings conflicts, role changes and independent approval. A role switch by the requester cannot authorize their own review. A second subject can approve without changing the finding. The [browser workflow](frontend/scripts/check-fix-review.mjs) exercised local administrator setup, a temporary HTTPS issuer with signed tokens and PKCE, operator and approver sign-in, automatic revocation, manual session termination, conflicting roles and shutdown. The browser test shortened the check interval to one second. The focused tests used the production threshold with an aged session. No customer issuer or credentials were used. The running workspace has SSO off until configured.

### First 90 days

| Owner and sequence | Delivered in this change | Remaining acceptance work |
|---|---|---|
| Platform and SOC, days 1–30 | Host collection errors and missing observations no longer close alerts. Diagnostics shows attempt outcomes, successful collection time, failed runs, freshness, paused sources and scheduled retries. A first failed time window stays anchored. Rate limits back off with jitter and respect a provider delay up to one day. | Verify every provider’s paging, source count and late event contract. The last successful sync is a time checkpoint, not a durable per-page cursor. Resolve the 5,000-record and 60-page ceiling before high-volume onboarding. Measure end-to-end freshness including browser refresh. |
| Data engineering, days 1–30 | Detections retains normalized direct API alert revisions from the first sync after upgrade. Identical replays reuse the revision. Conflicting duplicates in one pull fail the sync. Cloud compute and resource inventories retire scoped matching keys after successful withdrawal or credential replacement. | Reconcile pre-upgrade inventory with one successful full sync. Review ambiguous aliases and event ordering against 1,000 independently labelled examples. Provide retention controls and independently retained receipts. |
| Identity and security, days 31–60 | Ingestion roles cannot subscribe to the workspace stream. Push delivery rechecks the session. Pending asset fix requests expire 24 hours after creation, including existing requests. Expiry is audited. Stale scopes and self-approval remain blocked. | Confirm the review window with the customer. Validate OIDC and group changes against the partner directory, independently assess restricted reads and exports, and measure stream reauthorization under load. |
| Operations, days 31–60 | SQLite rejects newer schema versions before WAL or table creation. Migration validates the target. Compose checks database readiness separately from process liveness. Two disposable PostgreSQL databases exercise ledger restart and pilot verification. | Readiness checks core database access only. Prove worker progress, outbox durability and migration of operational storage. Complete the independent key recovery drill. |
| CTO, CISO and partner owners, days 61–90 | Local validation below establishes the regression baseline. | Require the 1 GiB off-host restore, 10,000-asset concurrent load test, signed release, independent security review and named partner use cases before expanding access. No review or commercial evidence has been inferred. |

### Failure and verification record

**Pre-SSO baseline.** 207 backend tests passed in 91.73 seconds, including all three PostgreSQL tests, with no skips. The frontend production build and browser workflow passed. The browser exercised 19 scheduled HTTPS provider fixtures, mobile Diagnostics, finding revisions, graph links, local STARTTLS invitations and password recovery, operator submission, independent approval and audit events. External provider accounts and delivery to real customer mailboxes were outside this run.

| Check | Result and limits |
|---|---|
| Host disappears and returns | 100 absent and re-observed cycles preserve triage and original evidence. Denied socket collection raises an error. This covers one repeated interruption pattern. Other collectors and provider loss still need independent reconciliation. |
| Connector outage, interruption and throttling | Expired leases and missed schedules are visible. Tests verify failed-sync state, successful recovery, scoped alias withdrawal, unchanged retry window and delayed retry after a rate limit. A successful sync does not certify complete upstream coverage. |
| Evidence changes | A low, repeated low, high, then low sequence yields three ordered revisions. The detail panel retrieves up to 20 revisions per page. Local fingerprints support comparison only. |
| Access and decisions | Service identities are refused on the event channel. A revoked browser session receives no subsequent test alert. Expired reviews reject a decision and allow a fresh submission. Test approvals leave vulnerabilities unchanged. |
| Migration and restore | Three deployment tests passed, including a byte-identical newer database after rejection, repeated migration, wrong-key rejection and local encrypted restore. Customer recovery objectives remain unverified. |
| Local service | Readiness and the web interface returned HTTP 200. Anonymous Diagnostics access returned 401. Live enforcement stayed disabled. |

To repeat database tests, set \`PG_BIN\` to a PostgreSQL server binary directory with \`initdb\` and \`pg_ctl\`. Run \`python scripts/run_isolated_tests.py -q\` from the repository root using the backend environment. The runner creates a password-protected loopback cluster, runs the suite and stops and removes the temporary cluster. Run \`python scripts/test_deployment.py\` separately. For the browser workflow, build the frontend and run \`node scripts/check-fix-review.mjs\` from the frontend directory.

**Decision for the next review.** Keep Gates B through D dependent on the preceding acceptance criteria in section 5. Product and operations must supply customer-owned shift trials, cost per investigation and partner sign-off. Engineering must supply independent restore and scale evidence. Keep general availability and production writes withheld.

---

# Historical release record

## GCP sandbox change control · 28 December 2026 UTC

**Release decision.** The [dedicated pilot service](GCP_LIVE.md) now has an opt-in Google API transport. The evidence supports isolated testing only. The standard installation remains read-only. No real project was enrolled, no GCP mutation was attempted, and the production enforcement gate remains closed. Earlier rehearsal-only transport descriptions below record the previous build.

| Owner | Result and outstanding gate |
| --- | --- |
| CTO | A separate API binds the project ID and number, labeled sandbox, VM and NIC, exclusive target account, dedicated global network firewall policy, reviewed rule set, time window and service identities. Before deployment prove the live policy representation, operation receipts, fingerprint conflict handling and single-target inventory in an authorized project. |
| CISO | Two distinct Google subjects approve the same case and revision. A separate writer claims the operation and confirms the project. The operator can stop locally and fence the provider. Verify IAM separation, deny metric writes to the runner, and capture independent Cloud Audit Logs before accepting live enforcement. |
| COO | Verify the private fallback and out-of-band access before dispatch. Compensation requires failed primary health and a ready fallback, with a new claim against the owned revision. A stop cannot undo a previously accepted operation. Require a witnessed recovery and stop race. |
| CPO | The case API exposes the proposed rules, approval subjects, evidence challenges and results. This workflow is operated through the pilot API. Dashboard sign-in conveys no infrastructure authority. |
| CEO | No customer protection, availability or recovery outcome is claimed. Require the named sandbox owner, authorized window, evidence publishers and operator disposition before advancing. |

**Test evidence.** All 258 backend tests passed locally including PostgreSQL. The 165-entry archive matched source. A Linux container built from that ZIP with external networking disabled passed 35 pilot tests. Its two database-dependent tests ran in the full suite. Intercepted HTTP requests exercised the live routing code with test identities and simulated provider replies. Coverage included read-only preflight, denial on target or revision drift, two-role authorization, successful correction, verified private fallback, lost-response reconciliation and a stop concurrent with a conditional write. Google credential issuance, live API compatibility, independent metric publication and real packet reachability remain unverified.

**Candidate archive.** Emberwatch-observation.zip SHA-256 `4f92a4e0c3ff5585201c550df50cefcdac6ff315e84e479391b98781374a018d`. Enrollment, credentials, test fixtures and state are excluded.


## GCP pilot readiness and CXO review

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

Assigned operators and administrators can send an asset finding, predicted path recommendation or priority asset recommendation to the existing Approvals queue. A separate assigned approver or administrator records the decision. A single bootstrap administrator cannot complete both steps. Each request stores its reviewed fix, actual target, service context, requester and note. The decision and audit record commit together. The server rechecks the scope before approval. Connection counts are snapshots and do not predict downtime.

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
