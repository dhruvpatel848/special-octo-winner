# GCP Compute fleet monitoring

Run this backend entry point alone. The standard app, demo launcher and host monitor are separate. Use one process and a private persistent local data directory. This worker reads Compute inventory only. It never modifies cloud resources.

Configure Application Default Credentials for a dedicated identity with permission to list instances, networks, subnetworks and firewalls in the selected test projects. Enable the Compute API there. From backend in PowerShell run

```powershell
$env:GCP_PROJECT_IDS = "your-test-project"
$env:FLEET_TOKEN = .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
.\.venv\Scripts\python.exe -m uvicorn app.gcp_fleet:app --host 127.0.0.1 --port 8091 --workers 1
```

Use a secret manager for persistent tokens. Keep the listener local. All token holders can read every selected project. Restrict filesystem access to the service account because the SQLite file contains inventory, labels and IP addresses.

Send the token as an Authorization Bearer header. GET /coverage shows last successful Unix timestamps, counts and errors by project. Alert on stale results, unavailable endpoints or missing projects. GET /projects/{project}/assets and /findings accept limit up to 500 and after set to the previous next value. Restart pagination if snapshot changes.

The worker scans projects sequentially and waits five minutes between rounds. A failed scan retains the last complete snapshot with stale set. Results older than fifteen minutes also count as stale. Successful refreshes replace the previous project data. Removing a project from configuration removes its snapshot on restart. There is no historical archive.

Ingress matches flag potential exposure. They do not evaluate effective firewall priorities, hierarchical policies or actual packet delivery. Governance gaps are heuristics. Validate findings before acting. No automatic remediation, live flow ingestion, notification delivery or high availability is included.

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
