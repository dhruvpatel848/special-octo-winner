# Deploy Emberwatch in observation mode

The workspace requires [independent publishers and verified retention](GCP_EVIDENCE.md) before live dispatch. Follow that guide before enrollment.

## Supported footprint

Use one trusted host with Linux containers, a running Docker Engine, Compose v2 with `--wait`, local encrypted storage and Python 3.10+ for the launcher. Allow registry, npm and PyPI access during the build. The host launcher uses the standard library only. One backend owns one SQLite volume. Do not scale replicas or share a volume across hosts. The collector sees the container and its network namespace. It does not inventory the underlying host, other clusters or an entire customer network. Host and cloud enforcement, the legacy workload and synthetic sandbox are disabled.

## Installation

From the repository root, run

```sh
python scripts/deploy.py init
# Set EMBER_ADMIN_EMAIL in .env before continuing.
python scripts/deploy.py check
python scripts/deploy.py up
```

The first command creates a private root `.env` from `.env.example` with unique random keys and a bootstrap administrator token. It preserves an existing file. On Windows, restrict its ACL to the deployment operator. Back up secrets separately in a secret manager. Anyone with Docker administrative access can inspect container environment variables. Never attach the output of unredacted Compose configuration or Docker inspect to tickets.

Open [Emberwatch](http://127.0.0.1:8080) on that host and choose **Activate account**. Enter the configured email and generated `AEGIS_ADMIN_TOKEN` as the one-time activation code. Choose a password of at least 15 characters, pair an authenticator within ten minutes and save all eight backup codes privately. Leave the bootstrap configuration in place. After activation the original code cannot be used again in this database. Review the scope and use Settings to configure available integrations. No cloud project or model credentials are provisioned by default. Set `OLLAMA_URL` to a trusted model server reachable by the backend before choosing that provider. Loopback inside the container is the container itself.

For shared use, put a trusted HTTPS ingress on the same host in front of the loopback listener. Forward the original browser Origin, cookies and WebSocket upgrade headers. Set `AEGIS_ORIGIN` to the exact HTTPS browser origin without a trailing slash and rerun `up`. Use `AEGIS_PORT` to change the local port. Never expose plain HTTP to a network. Restrict ingress by identity and network and enforce authentication rate limits at the ingress. Keep the Docker host, logs, storage and destination allowlists under customer control.

## Startup and support diagnostics

Use `python scripts/deploy.py up` for first installation and upgrades. The launcher builds both images before timing readiness. It starts the backend alone and checks Docker health, then starts nginx and checks readiness through the proxy. It checks both services again before declaring success. A second start reuses the same project and volume. Stop the old release and back up before upgrading.

Each service has a separate 240-second readiness window. For slow migrations set an explicit window, for example `python scripts/deploy.py up --wait-seconds 600` (15 to 1800 seconds). Builds, Docker command startup and final inspection are separate. A health check continues to test the real readiness endpoint. A slow poll may extend the wall-clock wait by a probe. The launcher never resets a volume or repeatedly restarts a failing service.

Run `python scripts/deploy.py diagnose` in the same directory and Compose project. Exit code zero requires two healthy running services. The report contains service states, consecutive probe failures, restart counts, memory termination flags and exit codes. It excludes Docker logs, probe bodies, environment variables, host paths and customer identifiers. Review it before sharing. No support access is granted. Keep logs and credentials local.

- **Unavailable or absent** — check Docker Desktop or Engine, project selection and the original configuration.
- **Starting or unhealthy** — inspect local migration progress, free disk space, volume ownership and the backend readiness endpoint. For nginx, verify TLS permissions and backend health. Do not bypass health checks.
- **Restarting, exited or memory termination** — check host memory, incompatible database versions and competing volume writers. Correct the cause before running the launcher again. If a failed start left a backend running, use `docker compose stop` before storage maintenance.

## Production HTTPS

Use direct TLS or an existing trusted ingress. Configure the final origin **before** activating accounts and registering OIDC or SCIM endpoints. Use a dedicated DNS name, restrict the firewall to approved networks and apply sign-in rate limits at the edge.

For direct TLS, create the DNS record for the deployment host. After `init`, install the certificate for that name at `tls/fullchain.pem` with the leaf first, followed by intermediates. Put its matching unencrypted PEM key at `tls/privkey.pem`. Keep the directory outside version control and archives. The operator and nginx container user need read access. On Linux check the image group with `docker compose run --rm --no-deps --entrypoint id frontend` after building. Give that mapped group directory traversal and file read access only, for example directory mode 0750 and file mode 0640 with the deployment operator as owner. Protect the original key in the organization's secret manager.

Set these values in .env, replacing the example name and private host address.

```dotenv
AEGIS_TLS=on
AEGIS_ORIGIN=https://soc.example.org
AEGIS_BIND=10.0.0.10
AEGIS_PORT=443
```

Run `python scripts/deploy.py check`, then `python scripts/deploy.py up`. Direct TLS accepts TLS 1.2 and 1.3 and sends a one-year HSTS policy. There is no HTTP redirect listener. The internal container readiness probe uses a separate loopback socket. Monitor the actual HTTPS endpoint from a trusted client with `curl --fail --show-error https://soc.example.org/readyz`. Expect JSON status `ready`. Use `--cacert` with your private CA bundle when appropriate. The launcher checks key matching. The external probe checks trust, validity and hostname. Verify the sign-in page and authenticated WebSocket through the same origin before opening access.

Monitor certificate expiry. For renewal, replace both files, run `python scripts/deploy.py check`, then `docker compose exec -T frontend nginx -t` and `docker compose exec -T frontend nginx -s reload`. Verify the new certificate from a client. Restore the previous valid pair if verification fails.

For an existing HTTPS ingress, leave `AEGIS_TLS=off` and `AEGIS_BIND=127.0.0.1`. Set AEGIS_ORIGIN to the public HTTPS origin and forward to the local AEGIS_PORT as described above. Never publish the backend port.

## Password recovery and migration

Sign in with email, password and a fresh authenticator code. A single-use backup code can replace the authenticator at sign-in. For **Forgot password**, enter either a saved backup code or a 15-minute email code plus a fresh authenticator code. Reset revokes existing sessions. Wait for the next authenticator code to sign in. Keep device and server clocks synchronized. Store administrator MFA recovery material separately. Losing both password and authenticator access for the sole administrator requires an offline recovery plan.

Open **Settings → Email → Configure SMTP** as administrator. Enter the sender, relay hostname, port, TLS mode and credentials. STARTTLS commonly uses port 587 and implicit TLS uses 465. Use a trusted certificate and restrict relay access to approved destinations. Choose **Send test & save** and verify the administrator inbox. Relay acceptance alone cannot confirm inbox delivery. No application restart is required. The database stores relay settings encrypted with `AEGIS_INTEGRATION_KEY`. A blank password retains the existing secret only for the same endpoint, transport and username.

Optional bootstrap variables are `EMBER_SMTP_HOST`, `EMBER_SMTP_PORT`, `EMBER_SMTP_FROM`, `EMBER_SMTP_USER` and `EMBER_SMTP_PASSWORD` for STARTTLS. UI settings take precedence. Disconnect deletes the saved configuration and suppresses bootstrap mail until a new relay is verified. Check access audit events for delivery failures. Test password recovery with an enrolled test account, a fresh authenticator code and the delivered email code.

Before upgrading a token installation, back up the volume and original keys. Set `EMBER_ADMIN_EMAIL`, supply a private random URL-safe `AEGIS_ADMIN_TOKEN` of at least 32 characters and remove `AEGIS_USERS`. Retain `AEGIS_INTEGRATION_KEY` to decrypt authenticator secrets. Password mode rejects former user tokens and sessions. Reissue enrollment for email accounts and recreate legacy usernames as separate email accounts. Keep the original administrator email across restarts.

## Operations

For the standard Linux ZIP installation use the [one-command upgrade](UPGRADE.md#one-command-linux-upgrade). After an automated upgrade retain the generated Compose volume selection.

- `docker compose ps` shows container health. `curl -f http://127.0.0.1:8080/healthz` checks proxy-to-API liveness. A healthy endpoint does not prove discovery, credential validity or data freshness.
- Review `docker compose logs --tail=100` locally. Docker rotates service logs. Retain audit events separately according to site policy. Monitor free disk space and failed probes.
- Keep the same Compose project name across upgrades. Before a change, drain users, stop writers, take a verified backup and retain the previous image versions. The launcher creates missing SQLite tables and applies schema version 1 indexes at startup. Newer schema versions are rejected.
- Rebuild using `python scripts/deploy.py up`. Check the login, scope, audit records and integration health. If a release fails, restore the previous data and release together to a fresh project. Do not remove the original volume.

## Cold backup and recovery drill

Perform operations serially with exclusive volume access. The encrypted archive helper now streams ordered, authenticated frames. Restore also accepts the original single-token format. Provide working space on the destination volume for the compressed archive and extracted files. Benchmark at your own data size before deployment. The helper refuses to overwrite archives or restore into populated volumes.

```sh
docker compose stop
python scripts/deploy.py backup /secure/aegis-release.aegis
python scripts/deploy.py up
```

Recover into a **different**, empty Compose project at the matching release. Keep the original `AEGIS_BACKUP_KEY` and `AEGIS_INTEGRATION_KEY`, select a fresh administrator credential, restrict egress and bind an unused local port with a matching origin. On a POSIX shell

```sh
export COMPOSE_PROJECT_NAME=aegis-recovery
docker compose build backend
python scripts/deploy.py restore /secure/aegis-release.aegis
python scripts/deploy.py up
```

The Linux image holds an exclusive directory lock for the life of the server and maintenance operations. Use one local Docker volume on one host. This does not coordinate separate copies, network filesystems or external writers. The helper authenticates before extraction, freezes restored enforcement scopes, verifies SQLite integrity and deletes restored browser sessions. Confirm record counts and integration decryption before cutover. Rotate any provider credentials restored from an old snapshot. A backup without the corresponding keys cannot recover encrypted integration data. Do not regenerate keys on an existing deployment.

## Release boundary

Run the Compose smoke job on the target Docker platform and complete a recovery drill before admitting users. The default stack is single-node. The [HA overlay](HA.md) provides automatic process failover on that host. See [host operations](HOST_HEALTH.md) for webhooks and verified cold backups. Test node loss, restoration and each [discovery integration](DISCOVERY.md) in the intended environment before relying on it.


## Direct inventory and alert connections

Sign in as an administrator and open **Settings → Connections → Add connection**. Choose a provider and enter a unique name, HTTPS base URL and read-only credentials. Use **Test connection** to validate a sample without writing observations. **Save connection** verifies access again and stores the credential encrypted using the deployment integration key. A successful test with zero records confirms only access to an empty result. Check the provider's source scope if records are expected.

- [Inventory setup](INVENTORY_CONNECTIONS.md) covers AWS Config, Azure Resource Graph, Google Cloud Asset Inventory, AWS EC2, Azure Virtual Machines, Google Cloud Compute, ServiceNow, NetBox and Microsoft Intune.
- [Alert setup](ALERT_SOURCES.md) covers AWS Security Hub, GuardDuty, Microsoft Defender for Cloud, Google Security Command Center, Splunk, Microsoft Sentinel, CrowdStrike Falcon, Wazuh, Elastic Security, Cortex XSOAR 6 and Microsoft Defender.

Enable automatic sync and choose 1–1,440 minutes. The production backend starts the first run shortly after saving or resuming. The schedule survives restarts. A failed run records an error and retries at the configured interval. **Sync now** performs a manual read even when automatic sync is paused. **Pause** prevents pending results from being committed. **Delete** removes the saved credential and schedule, retaining historical data and audit events. Use a separate connection for each tenant.

Allow outbound HTTPS only to approved endpoints. The backend must trust their TLS certificates. Install private CA certificates in the backend trust store where needed. Localhost, link-local destinations and redirects are blocked. Allow login.microsoftonline.com and the selected Microsoft service (management.azure.com or graph.microsoft.com). Google Cloud needs oauth2.googleapis.com, compute.googleapis.com, cloudasset.googleapis.com and securitycenter.googleapis.com. Allow the selected AWS Config, EC2, Security Hub, GuardDuty and Falcon regional hosts for those sources. Protect and back up AEGIS_INTEGRATION_KEY together with the other deployment secrets. Each sync is bounded to 5,000 records and 60 pages. A failed or incomplete run leaves previous results in place. These integrations make no changes to the upstream systems.

## Cloud access diagnostics

In **Settings → Connections**, select a provider in **Cloud access** and set up read-only credentials. Test, save, then check **Diagnostics → Cloud access** after the first sync. Each test and sync queries the preceding hour. Choose an interval of 60 minutes or less for regular coverage. Upstream log delays can leave gaps.

| Provider | Scope and access | Recorded evidence |
|---|---|---|
| AWS CloudWatch Logs | One commercial region and log group per connection. Grant logs:FilterLogEvents. Allow the regional CloudWatch Logs endpoint. | [Log events](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_FilterLogEvents.html) with individual CloudTrail API calls or default version 2 VPC Flow Logs. Add separate connections for separate groups. |
| Azure Monitor Logs | Workspace GUID, Microsoft OAuth or bearer token with workspace query access. Allow api.loganalytics.azure.com and the Microsoft OAuth host. | [Workspace query](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/request-format) covering AzureActivity and [firewall network rules](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azfwnetworkrule) where available. Check diagnostic settings for table coverage. |
| Google Cloud Logging | Project ID and service account or bearer with logging.logEntries.list plus access to required private logs. Allow logging.googleapis.com and oauth2.googleapis.com. | [Log entries](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list) containing audit authorization outcomes or firewall dispositions. Firewall rule logging must be enabled upstream to observe its events. |

These connectors replace one aggregate snapshot per connection. They never persist raw log bodies. AWS and Google log reads have a 60-page limit. Azure aggregates at the workspace. An incomplete read leaves the last successful snapshot visible with its timestamp and failed state. Pausing retains the snapshot. Deleting the connection removes it. Missing evidence is unknown. Counts describe past events, without establishing current effective permissions or network reachability.

## Users and roles

In Settings → Users & roles create a separate email account for each operator and approver. Check the recipient first. A connected relay automatically receives the 24-hour activation invitation. When email is disabled or fails, transfer the displayed code privately. Use Reset enrollment to invalidate an invitation and send a replacement. Each person enrolls a password and authenticator. Viewers have read-only access. Only administrators manage accounts and integrations.

Role changes invalidate sessions. Disabling an account preserves audit history. Resetting enrollment or reactivating a user issues a new activation code and requires a new password and MFA setup. After a restore verify assignments and reissue any credentials or single-use codes that may have been restored from the snapshot before reopening access.

## Asset fix reviews

In an authenticated production workspace, open Graph → choose an asset → Actions → Review fix & impact. Confirm the change target, associated services, patch information and uncertainty before submitting. An operator or administrator can submit. A different approver or administrator must decide in Approvals. Use Settings → Users & roles to add separate accounts. A bootstrap administrator alone cannot approve their own submissions.

The request records a snapshot of the proposal. The server rechecks the scope at submission and approval. If a proposal has changed, reject the old request and review the updated one. Peer counts are informational and can change between observations. Open Approval history on the asset to inspect the reviewed impact and audit entries. Approval records a decision only. It never applies a patch, changes a firewall, starts a mission or closes the finding.

After building the frontend, run `node scripts/check-fix-review.mjs` from the frontend directory with Playwright Chromium installed. The test uses a temporary database and separate operator and reviewer sessions. Set TEST_PYTHON to the absolute backend Python interpreter path if it is outside backend/.venv.

## Optional GCP change control

See [integration setup and controlled GCP testing](UPGRADE.md). The workspace starts without enrolled policies. Settings → Enforcement can change an eligible Google Cloud firewall after enrollment and approval independently of host write settings. Keep delegation unconfigured outside an authorized disposable project. Live validation remains outstanding.

## Linux release checks

Direct HTTPS startup checks the certificate and key from inside the unprivileged frontend image before starting the API. If the check fails, verify the container's mapped group and directory access. Keep the private key inaccessible to other users. Upgrades add time and source indexes to telemetry. Reserve disk space and a maintenance window for the first migration on a large database. For encrypted secondary copies and failure alerts, follow [secondary storage](HOST_HEALTH.md#secondary-storage-on-linux).
