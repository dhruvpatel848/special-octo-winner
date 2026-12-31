# Emberwatch | Organization setup

New in this release: [continuous discovery and endpoint enrollment](DISCOVERY.md), [optional active/passive deployment](HA.md) and [external alerts and verified backup](HOST_HEALTH.md). Start with the standard stack and verify HTTPS and recovery before enabling the optional overlay.

The workspace requires [independent publishers and verified retention](GCP_EVIDENCE.md) before live dispatch. Follow that guide before enrollment.

This source distribution runs on one Docker host in observation mode. Your team owns the administrator account, encryption keys and data volume. No accounts, existing records or connection secrets are included.

1. Verify the ZIP against the independently supplied SHA-256 digest. Extract it into a new directory on a dedicated host with Python 3.10+, Docker Engine running Linux containers and Docker Compose v2 with `--wait`. Allow build access to image registries, npm and PyPI. Use a new Compose project name and a fresh volume. Reusing a project name can reconnect an old database.
2. Run `python scripts/deploy.py init` in the extracted directory. Protect the generated .env and save its keys in your organization's secret manager. Set EMBER_ADMIN_EMAIL to the first administrator's address.
3. For a shared installation, configure [production HTTPS](DEPLOYMENT.md#production-https) before activation. For a local trial, if port 8080 is occupied change both AEGIS_PORT and the port in AEGIS_ORIGIN. Run `python scripts/deploy.py check` and then `python scripts/deploy.py up`. Verify both services are healthy with `docker compose ps`. At your browser origin, `/readyz` should return JSON with status `ready`.
4. Open the configured AEGIS_ORIGIN in your browser. The local default is [Emberwatch](http://127.0.0.1:8080). Choose **Activate account**, use the administrator email and AEGIS_ADMIN_TOKEN, set a password, enroll MFA and save the backup codes privately.
5. In **Settings**, verify host writes are disabled. Configure Email and test delivery. Add a read-only source under Connections and verify the first sync against your inventory. Initial observations describe the backend container. Customer systems appear through configured sources.
6. Under Access create distinct operator and approver identities. Use Resources to assign remediation and approvals separately. Check that each account sees only the intended assets. Decisions record reviews without executing fixes.
7. Before onboarding production data, rehearse [backup and recovery](DEPLOYMENT.md) on a separate host. Keep the original keys and volume together during upgrades.

See [inventory connections](INVENTORY_CONNECTIONS.md) and [alert sources](ALERT_SOURCES.md). Do not distribute a configured installation, a database copy or the generated .env.

## Optional GCP change control

See [integration setup and controlled GCP testing](UPGRADE.md). The workspace starts without enrolled policies. Settings → Enforcement can change an eligible Google Cloud firewall after enrollment and approval independently of host write settings. Keep delegation unconfigured outside an authorized disposable project. Live validation remains outstanding.
