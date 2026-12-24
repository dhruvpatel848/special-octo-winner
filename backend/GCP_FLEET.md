# GCP Compute fleet monitoring

The separate [GCP pilot rehearsal and CXO review](../GCP_PILOT_CXO_REVIEW.md) documents scoped change approval, verification and rollback. Fleet continues to collect evidence with read-only permissions.

Run this backend entry point alone. The standard app, demo launcher and host monitor are separate. Use one process and a private persistent local data directory. This worker reads Compute inventory only. It never modifies cloud resources.

Configure Application Default Credentials for a dedicated identity with permission to list instances, networks, subnetworks and firewalls in the selected test projects. Enable the Compute API there. From backend in PowerShell run

```powershell
$env:GCP_PROJECT_IDS = "your-test-project"
$env:FLEET_TOKEN = .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
.\.venv\Scripts\python.exe -m uvicorn app.gcp_fleet:app --host 127.0.0.1 --port 8091 --workers 1
```

Use a secret manager for persistent tokens. Keep the listener local. All token holders can read every selected project. Restrict filesystem access to the service account because the SQLite file contains inventory, labels and IP addresses.

Send the token as an Authorization Bearer header. GET /coverage shows the collection start time for each last complete snapshot, inventory counts and project errors. Alert on stale results, unavailable endpoints or missing projects. GET /projects/{project}/assets and /findings accept limit up to 500 and after set to the previous next value. Restart pagination if snapshot changes.

The worker scans one project at a time. Each project is due for periodic collection five minutes after its last attempt completes. A failed scan retains the last complete snapshot and marks it stale. Results from collections started more than fifteen minutes ago also count as stale. Successful refreshes replace inventory snapshots and retain exposure observation history. Removing a project from configuration removes its Fleet data on restart.

Ingress matches flag potential exposure. They do not evaluate effective firewall priorities, hierarchical policies or actual packet delivery. Governance gaps are heuristics. Validate findings before acting. No automatic remediation, live flow ingestion, notification delivery or high availability is included.

The Exposures tab tracks one cohort of configuration matches. It covers running VMs with a public IPv4 address on the affected interface and a project VPC ingress allow rule for TCP 22 or 3389 from public IPv4 sources. It excludes IPv6, Shared VPC host rules, rules with destination-specific restrictions, and other ports. Effective access stays unknown. A complete snapshot without a prior match changes its state to `no_longer_observed`, which leaves remediation unverified. A recurring match keeps its identity and creates a new history event. Failed and partial polls leave prior observations intact and mark coverage stale.

Use GET `/projects/{project}/exposures` to read the observation inventory and GET `/projects/{project}/exposures/{id}/history` for its history. Both accept `limit`, `after`, and the response's `snapshot` for consistent pagination. Start from the first page on HTTP 409. Changes between workspace assignments clear the stored exposure history for the moved project. Polls before the first complete exposure snapshot return stale coverage with an empty list.

Exposure counts cover all recorded VM and firewall rule pairs in the selected project, across every page. One VM may produce several matches. These counts measure observations and their disappearance. They cannot establish attack prevention, remediation rate or the fraction of VMs protected.

## Optional Cloud Asset Inventory refresh hints

Set `FLEET_ASSET_PUSH` to a JSON object to enable POST `/cloud-asset/push`. Configure a dedicated [authenticated wrapped Pub/Sub push subscription](https://docs.cloud.google.com/pubsub/docs/authenticate-push-subscriptions) whose topic receives [Cloud Asset Inventory RESOURCE events](https://docs.cloud.google.com/asset-inventory/docs/monitor-asset-changes) for Compute instances, firewalls, networks and subnetworks. Restrict gateway access to the push route and apply ingress rate and body limits. Serve workspace inventory through the existing private Fleet listener. Keep the publishing topic and push service account dedicated to this feed.

```json
{
  "audience": "https://fleet.example/cloud-asset/push",
  "subject": "113774264463038321964",
  "email": "asset-push@demo-project.iam.gserviceaccount.com",
  "subscription": "projects/demo-project/subscriptions/fleet-push",
  "projects": {
    "1234567890": "demo-project"
  }
}
```

Use the configured push audience, service account unique ID and verified email. The project map uses project numbers and the project IDs already assigned to the Fleet workspace. The canonical Compute resource name must agree with the asset's project ancestry. The receiver accepts up to 256 KiB of wrapped JSON and uses Google Auth with Google's public certificates to verify the push token. Irrelevant authenticated messages are acknowledged. Duplicate message IDs are suppressed within the most recent 4,096 accepted hints. A burst queues at most one hint per project and starts hinted scans at least 30 seconds apart per project. Polling remains active, including after restart or missed notification. Hint payloads never change evidence or invoke any write operation.

## Fleet console

From frontend install the UI dependencies and build before starting the backend.

```powershell
npm ci
npm install --prefix fleet --ignore-scripts
npm run build:fleet
node fleet/check.mjs
```

The second install supplies pinned GSAP and ScrollTrigger. Offline builds with existing root dependencies use native scroll transforms when GSAP is absent. Browser checks require Playwright Chromium and use intercepted fixture responses. Open http://127.0.0.1:8091/ after starting the service. Use your workspace token to sign in. Refresh fetches stored snapshots. It does not trigger a cloud scan.

## Multiple workspaces

Set FLEET_WORKSPACES before startup to override the single-workspace variables. This PowerShell example reads two independent random secrets from the environment.

```powershell
$env:FLEET_WORKSPACES = @{
  Operations = @{ projects = @("ops-test-one","ops-test-two"); tokens = @($env:OPS_FLEET_KEY) }
  Research = @{ projects = @("research-test-one"); tokens = @($env:RESEARCH_FLEET_KEY) }
} | ConvertTo-Json -Depth 4 -Compress
```

Each token grants read access to every project in its workspace. Issue a separate random token of at least 32 characters per reader. Restart to apply membership changes or revoke tokens. Keep project assignments stable. Reassigning a project transfers its stored snapshot to the new workspace. All workspaces share a database and collector identity. Use separate service deployments and volumes for independent trust boundaries. Avoid logging request URLs as they can contain search terms.

For a combined container build run `docker build -f backend/Dockerfile.fleet -t aegis-fleet .` from the repository root. Mount persistent storage writable by UID 10001 at /data. Provide credentials at runtime and restrict the listener to a trusted TLS gateway. Keep a single replica per volume.
