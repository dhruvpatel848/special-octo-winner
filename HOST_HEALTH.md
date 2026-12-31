# Host monitoring and recovery

Run from the trusted installation as the same Linux account that deploys the stack, with the same Compose project and Docker context. Use Python 3.10 or later and Docker Compose v2. At installation set `EMBER_ADMIN_EMAIL` to a valid, routable mailbox controlled by your administrator. A reserved domain such as `.invalid` can prevent backend startup even when Compose configuration passes. The checker makes no cloud requests, changes no settings and starts no services. Keep Docker access on the host. Never grant the web application a Docker socket.

    python3 scripts/host_health.py --backup-dir /secure/ember-backups --require-manager

Expect one JSON object on standard output. Route its fixed check names and numeric readings to your monitoring system. Exit 0 means the applicable probes passed. Exit 1 means one or more probes failed. Treat a timeout, another exit code, invalid output or a missing heartbeat as a monitoring failure. No secrets, raw command errors, log excerpts, backup names or probe bodies are needed.

## Configure the probes

* **Backup age.** Provide a dedicated, access-controlled directory for this installation's completed version 2 cold backups. Place only its regular `.aegis` files there. Follow the [cold backup procedure](DEPLOYMENT.md#cold-backup-and-recovery-drill) during a maintenance window. Write to a unique `.partial` name and rename on the same filesystem after the backup succeeds. Preserve original modification times when replicating. The newest file must have recognizable framing, a nonfuture timestamp and an age within `--max-backup-hours` (default 24). This is a freshness check. Only an isolated restore can authenticate the archive and demonstrate recovery. Retain independent off-host copies and separately protected keys.
* **Space.** `--min-free-mib 2048 --min-free-percent 10` are the defaults. Both minimums must hold on the installation, backup destination and backend data filesystem. Set a higher floor to cover the largest planned backup, restore, new images and normal growth. Monitor Docker image storage separately if it lives elsewhere.
* **Availability.** The backend and frontend each require one running, healthy Compose container. The backend also reports free bytes on its data mount via a fixed Python query. Add an independent external HTTPS check for DNS, certificate validity and user reachability. Check source freshness and credentials in Settings separately.
* **Update manager.** Use `--require-manager` wherever Settings manages upgrades. Otherwise the check activates after the host manager directory exists. It verifies the matching systemd unit is enabled, active and running, and its Unix socket exists. It does not exercise a privileged action or prove the socket responds. Confirm Settings shows a connected host, especially after logout and reboot.

## Run every five minutes

For a non-root deployment, install the following units in the deployment account's `~/.config/systemd/user/`. Replace both absolute paths and provide the project's `COMPOSE_PROJECT_NAME` in the service environment if deployment used an override. Check that the account can access Docker from this context. Omit `--require-manager` if the manager is optional.

`emberwatch-health.service`

    [Unit]
    Description=Check Emberwatch availability and recovery prerequisites
    [Service]
    Type=oneshot
    WorkingDirectory=/opt/emberwatch
    ExecStart=/usr/bin/python3 scripts/host_health.py --backup-dir /secure/ember-backups --require-manager
    TimeoutStartSec=90
    UMask=0077

`emberwatch-health.timer`

    [Unit]
    Description=Check Emberwatch every five minutes
    [Timer]
    OnStartupSec=1min
    OnUnitActiveSec=5min
    [Install]
    WantedBy=timers.target

Run these commands as the operator. For a root deployment use system units under `/etc/systemd/system/` and omit `--user`.

    systemctl --user daemon-reload
    systemctl --user enable --now emberwatch-health.timer
    systemctl --user start emberwatch-health.service
    journalctl --user -u emberwatch-health.service -n 5

Arrange continued user-manager availability after logout with your host administrator. Forward the service journal to an independent collector. Page the infrastructure owner on alert or two missed intervals outside declared maintenance. Test the alert route with a temporary high threshold. A local timer alone cannot notify anyone when the host is offline.

## Response and recovery

1. **Low disk or unavailable service.** Pause scheduled upgrades. Confirm the project and account, inspect `python3 scripts/deploy.py diagnose` and review host resource limits. Expand storage before migrations. Protect active volumes, retained images, rollback records and keys. Never prune them as an automatic response.
2. **Backup warning.** Escalate to the backup owner. Check the mount, clock, retention and last successful job. Keep the last known good copy. Take a new cold backup with exclusive access and prove it restores on a separate host.
3. **Manager warning.** Check system versus user scope, logout persistence, unit status and the last maintenance record. Resolve interrupted updates using [the upgrade guide](UPGRADE.md). Do not manually clear a gate or launch competing writers.
4. **Recovery exercise.** Record the most recent committed record restored, elapsed downtime, lost changes and recovery steps at representative data size. Verify sign-in, separation of roles, decrypted integrations, counts, evidence history and disabled dispatch before cutover. Require sign-off against the organization's recovery time and data loss limits.

The [optional HA overlay](HA.md) handles process failure on one Linux host. Fence the old writer before replacing a host, validate an isolated restore and switch traffic once. Never run two active writers or independent restored copies. Continuous availability and cross-site consistency require separate validation.

## External alerts

Provide a private JSON configuration outside the workspace. Its required fields are site (a short slug) and url (the HTTPS receiver). Optional token supplies bearer authentication and ca_file selects a trusted CA. Use owner-only mode 0700 for its directory and 0600 for the file. Keep state and configuration out of the release. The receiver must accept JSON POST with an Idempotency-Key, deduplicate by id and return 2xx. Verify you receive the initial healthy or alert event, then a recovered event after resolving a deliberate test warning.

    python3 scripts/host_health.py --backup-dir "$BACKUPS" --webhook-config "$WEBHOOK_CONFIG"

Run every minute with an external scheduler. Include --ha on the overlay to monitor both APIs. Events carry site, id, observed_at in epoch seconds, event, checks and alerts. Identical alert sets are suppressed. Transport errors, throttling and server failures retry up to three total attempts. Failed delivery persists for replay on the next invocation. Exit 2 signals delivery failure. Monitor missed runs and missing HTTPS readiness separately from outside the host. A local monitor cannot emit while its host is down.

## Scheduled backup with restore verification

The local collector bounds its own rolling history to 6,000 recognized host events. Cloud and external telemetry are outside this window. Plan storage, archival and retention for the full incoming volume, monitor free space and size the recovery host for the restored database plus temporary files and indexes. A new release cannot reconstruct evidence already removed by earlier versions. Reconcile older records against preserved backups and provider history.

Create a dedicated owner-only directory outside the installation and protect its storage. For unattended operation schedule the following through the deployment account's Linux scheduler during an approved maintenance window. This interrupts service and must not overlap upgrades. Supply --ha on the overlay. The job rejects unexpected volume users.

    python3 scripts/verified_backup.py --backup-dir "$BACKUPS" --keep 14 --allow-downtime

### Secondary storage on Linux

Mount a separately administered recovery filesystem using an authenticated, encrypted transport managed by your infrastructure team. Create an absolute owner-only directory (0700) on that mount for each deployment. Set REPLICA to that directory. Keep BACKUPS on a different filesystem and reserve space for at least one additional complete archive. Test support for exclusive files, hard links and directory fsync before scheduling. Run these commands from the installation root, adding --ha for the paired deployment.

    python3 scripts/verified_backup.py --backup-dir "$BACKUPS" --replica-dir "$REPLICA" --keep 14 --allow-downtime
    python3 scripts/host_health.py --backup-dir "$BACKUPS" --replica-dir "$REPLICA" --max-backup-hours 26

The job checks the destination before downtime, rejects the installation and backup filesystems, and holds an open directory handle to avoid silently switching to a local path if a mount disappears. After local restore verification it copies the ciphertext, flushes and rereads it, compares SHA-256, then publishes without replacing an existing file. Keep the returned archive name and digest in a separate protected log. A replication failure returns nonzero, preserves the local archive and skips pruning on that run. Confirm the mount, repair permissions or capacity, then schedule a new backup. Investigate gaps before the next local retention cycle.

The monitor checks free capacity and the latest local archive's presence and size on the replica. Use the same webhook configuration as the normal health job. A matching size cannot prove content integrity. Verify the independently recorded digest and restore periodically. The script never prunes remote copies. Configure retention and immutability separately at the recovery site. Device identity cannot establish physical location, retention or durability. Monitor missing jobs and mount outages externally.

### Scheduling

Example crontab for the standard stack after setting the absolute installation and backup paths as cron environment variables

    15 2 * * * cd "$INSTALL" && /usr/bin/python3 scripts/verified_backup.py --backup-dir "$BACKUPS" --keep 14 --allow-downtime

Only after a successful isolated restore does the job publish the archive and prune older project-owned copies. A failed job exits nonzero. Page the operator on failure and check actual service state after any interruption. Keep the backup key and original integration key in separate custody. Replicate completed archives off-host, maintain independent retention, and rehearse [recovery](DEPLOYMENT.md#cold-backup-and-recovery-drill) on a separate machine. The restore test validates archive recovery, not application-level business continuity or off-site replication.
