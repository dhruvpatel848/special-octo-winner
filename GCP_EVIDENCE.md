# Independent observation and retention runbook

**Release gate remains closed for production.** The console has a working Google API implementation and isolated contract tests. Real identities, permissions, retention, private uptime measurements and firewall effects must be witnessed in the authorized disposable environment before live acceptance. Do not grant live access to an observation deployment.

## Trust boundaries

Use one workspace per dedicated archive bucket. Keep its host and the two observers on separate trusted runtimes with distinct attached identities. The readers and publishers must not be the writer, the delegator, the discovery identity or the VM account. Never give the application permission to impersonate a publisher. Use platform-provided Application Default Credentials, preferably a dedicated attached identity. A normal developer laptop or Docker container has no automatic Google access. Do not bake keys into an image, pass tokens on the command line, or mount a personal credential directory.

| Component | Required minimum access |
| --- | --- |
| Workspace archive identity | storage.buckets.get, storage.objects.create and storage.objects.get for a dedicated evidence bucket. No deletion, retention, lifecycle, IAM or project administration. |
| Independent policy observer | Read the dedicated bucket and its metadata. Read the assigned Compute instance, effective firewalls and global policy. Publish only into the policy monitoring project. |
| Independent health observer | Read the dedicated bucket and metadata. Read Cloud Monitoring uptime series for two approved checks. Publish only into the health monitoring project. |
| Delegated console policy reader | Compute readback in the target and monitoring.timeSeries.list in the policy monitoring project. |
| Delegated console health reader | monitoring.timeSeries.list in the health monitoring project. |
| Independent custodians | Manage archive retention, monitor access and maintain external Cloud Audit Logs. Administer uptime checks and metric descriptors separately from publishers. |

Provide only monitoring.timeSeries.create to each publisher in its own project after provisioning descriptors. Enable the relevant APIs. Restrict all other writers. Both observers can read the journal including case details. Use a dedicated bucket and restrict access accordingly. Neither worker needs Emberwatch credentials or the journal signing key.

## Prepare the destination

1. Have the records owner provision a separate private [Cloud Storage bucket with locked retention](https://cloud.google.com/storage/docs/bucket-lock) and enforced public access prevention. Obtain compliance approval for the retention period. Locking has permanent consequences. The console never locks a bucket or changes its policy. Keep object storage and audit logging under independent administration. Avoid lifecycle deletion for the entire required retention period and preserve older records separately before expiry.
2. In Settings → Enforcement → Independent evidence enter the bucket name, minimum retention in days (90–3650) and two separate monitoring project IDs. Confirm all three destinations before pinning. Pinning commits the destination locally and immediately attempts to send the full existing journal. If the write fails, repair permissions on that same bucket and choose Verify archive now. Do not repoint the installation or remove its database. Previous boundaries without this binding cannot dispatch.
3. Confirm Archive verified, a recent timestamp and zero pending entries. Inspect the dedicated prefix emberwatch/v1/events/ independently. Events are ordered, signed locally, uploaded using [create-only object preconditions](https://cloud.google.com/storage/docs/json_api/v1/objects/insert) and compared byte for byte. A collision with different content, missing checkpoint, unconfirmed retention or a divergent next event blocks new changes. Pre-dispatch checks include the reviewed snapshot and claim. The local worker retries every ten seconds and periodically rechecks idle destinations. The indicator reports the most recent check.
4. Stop and provider fencing always take priority over archival. Unsent events remain in the local journal during outages. A lost or compromised host can lose unsent entries. Retention protects successfully uploaded objects for the configured period. The host HMAC cannot establish trusted time or replace independently managed cloud logs. Keep a separate record of the latest sequence and signature for disaster recovery. Do not reuse an older backup without reconciling the cloud record through the latest event.

## Independent publishers

Use the same backend image digest as the release. Run the following long-lived processes on separate hosts or managed worker services with restart policies. The commands assume the backend working directory inside the image. Replace the uppercase identifiers with approved names and **numeric** VM and policy IDs where indicated. There is no need to edit source files. These are infrastructure bootstrap commands, separate from the Settings enrollment.

```sh
python -m app.gcp_observer policy --bucket BUCKET --scope SCOPE --project TARGET_PROJECT --instance VM_ID --policy POLICY_ID --policy-project POLICY_PROJECT --health-project HEALTH_PROJECT

python -m app.gcp_observer health --bucket BUCKET --scope SCOPE --project TARGET_PROJECT --instance VM_ID --policy POLICY_ID --policy-project POLICY_PROJECT --health-project HEALTH_PROJECT --uptime-project CHECK_PROJECT --primary-check PRIMARY_CHECK_ID --fallback-check FALLBACK_CHECK_ID
```

Provision separate private uptime checks for the exact primary service and independent fallback readiness. Confirm their source locations, verified service identity, selected routes and failure behavior. Use the resource project for CHECK_PROJECT. The health observer queries monitoring.googleapis.com/uptime_check/check_passed for the pinned check IDs, requires fresh unambiguous results from returned series and preserves the older sample time. It withholds observations when data is incomplete. A failed check must produce an explicit false sample. Missing telemetry cannot authorize rollback. After recovery the fallback check determines health. Ensure the polling intervals and ingestion delay fit within the 120-second proof lifetime.

Create the two [Cloud Monitoring](https://cloud.google.com/monitoring/api/ref_v3/rest/v3/projects.timeSeries/create) BOOL GAUGE descriptors from the [verification contract](GCP_LIVE.md#verification-contract) in their respective monitoring projects. The global resource project_id is the receiving project. The metric label project is the firewall target. Both publishers independently consume archived observation challenges, pin the assigned scope, project, VM and policy, and publish with the matching operation and fingerprint. Policy observations check the assigned interface, VM identity, association and exact managed rule against Compute. A private result describes the reviewed rule only. Independently verify that other ingress paths cannot expose the service. The publishers do not approve actions or write firewall configuration.

## Exercise and recovery acceptance

- Verify the two publishers report the same case and the console reads both sources. Deny cross-project metric writes. Confirm stale evidence, no fallback signal and a missing archive each prevent execution. Test rejection, role revocation and a second operator outside the boundary.
- Use the [approved exercise procedure](UPGRADE.md#restricted-google-cloud-exercise). Capture baseline and final policy fingerprints, cloud operation IDs, independent health results, journal offsets and external audit event IDs. Compare outcomes to the ticket. Never open public ingress to manufacture a test.
- If archive readback fails after a claim but before reservation, repair the destination and verify it. Only the assigned operator may explicitly confirm a still-valid retry. A reserved operation with a lost reply permits readback only. Never resend the write. Confirm exactly one provider operation and hold unexplained differences for manual review.
- In a separately approved exercise, stop during dispatch. Verify the stopped state after restart, inspect every in-flight operation and the provider fence, and confirm no unapproved rule change. Inspect independent cloud evidence even if the UI reports success. Stop cannot undo an accepted operation. Use the separate private recovery plan only when explicitly authorized. A frozen console must remain frozen.
- Validate retained copies using custodian read access, compare archived signatures and offsets with the console, then verify a stale restore cannot dispatch. Do not delete, unlock or shorten retention as a test. Keep the evidence outside this repository.
