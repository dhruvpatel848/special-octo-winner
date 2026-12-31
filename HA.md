# Availability and disaster recovery

## Docker on a Linux host

The standard ZIP uses a single writer. The optional overlay runs two API containers against one local Linux volume. One holds the exclusive kernel directory lock through migration and the lifetime of the server. The second waits on that same lock. When the active process dies the kernel releases it. The waiting process takes over, migrates and publishes its identity for nginx. Requests can fail during startup. The proxy never replays requests. Check the outcome of interrupted changes before retrying.

Use a dedicated deployment account with the same project name and data volume. Complete [initial setup](README.md) and [HTTPS configuration](DEPLOYMENT.md). Take a verified backup. Disable any scheduled upgrades, stop the host update service and reserve downtime. Check for other writers. Use a local Docker volume with working Linux flock. Never use independent replicas of the data, network shares with uncertain locking or a concurrent standard stack.

From the installation root, prepare the proxy and switch the existing project without deleting volumes.

    python3 scripts/ha/kubernetes.py compose
    docker compose stop frontend backend
    docker compose -f docker-compose.yml -f scripts/ha/docker-compose.ha.yml up -d --build --wait --wait-timeout 300
    curl -fsS "$AEGIS_ORIGIN/readyz"

Set the shell variable AEGIS_ORIGIN to the HTTPS installation origin before the curl check. Confirm both container states, authenticated access, counts and the dispatch indicator. Standby health indicates a waiting container, not a second serving writer. Use --ha for both the host monitor and the verified cold backup. The standard updater refuses an HA writer. For maintenance, stop and remove the overlay containers with the following command. Never add a volume deletion flag.

    docker compose -f docker-compose.yml -f scripts/ha/docker-compose.ha.yml down
    python3 scripts/deploy.py up

Check that the original project and observation volume are attached before upgrading. Rebuild the overlay configuration after an upgrade. Leave the update scheduler disabled while HA is active. Test crash recovery on disposable data with python scripts/test_failover.py from the repository after building the ZIP.

### Failure boundaries

- API process exit releases the lock automatically. A hung writer retaining the lock requires operator intervention. Confirm its status and fence it before recovery. A container restart alone does not repair data corruption.
- One host, one frontend, one data volume and the Docker daemon remain shared dependencies. Use independent external uptime and missed-heartbeat monitoring. A host or storage failure requires recovery on another machine.
- Backups interrupt writes. The verified job stops all participating services, captures encrypted data, restarts the stack and performs an isolated restore before publishing the backup. For host loss preserve an off-host copy and original bootstrap and encryption keys. Isolate the old writer, then follow [cold restore](DEPLOYMENT.md#cold-backup-and-recovery-drill) into an empty destination. Check sign-in, asset totals, permissions, settings, journal continuity and disabled dispatch before switching traffic. Reconfigure external tickets and reconcile pending actions manually. Restore drills do not reverse upstream activity.

~~~mermaid
flowchart TD
  U[Users] --> N[nginx]
  N -->|leader marker| A[Active API]
  A -->|exclusive lock| V[(Local observation volume)]
  B[Standby API] -. waits for lock .-> V
  B -. after takeover .-> N
  V -->|cold backup| C[Encrypted archive]
  C --> T[Disposable restore]
  T -->|only on success| O[Protected backup directory]
  O -->|optional verified ciphertext copy| D[Mounted recovery storage]
  D -->|separate recovery host| R[Restore and validate with dispatch off]
  H[Host monitor] -->|status changes| W[External HTTPS webhook]
~~~

## Separate Kubernetes deployment option

Health probes send the trusted internal Host header while connecting to the pod IP. If probes return 400, render a fresh manifest and compare the three writer probes. Preserve application host validation. With only two workers a lost node leaves one gateway until another worker becomes available. An unavailable writer also causes gateway readiness to fail. Plan for a service interruption and client retries with operation reconciliation.

The generator produces a Kubernetes List for platform review. It has not been deployed to a customer cluster. Use a dedicated namespace, a network policy implementation, a CSI driver supporting ReadWriteOncePod with storage-level fencing and durable POSIX volume semantics, a restricted load balancer and two schedulable web nodes. Verify the cluster honors source ranges. Select images built from this ZIP and pin both by digest. Review resource limits and permit only required provider egress. Use a secret manager to create ember-bootstrap with AEGIS_INTEGRATION_KEY, AEGIS_ADMIN_TOKEN and EMBER_ADMIN_EMAIL and ember-tls with tls.crt and tls.key. Protect and back up these secrets independently. Neither secrets nor an active cloud identity are generated.

    python3 scripts/ha/kubernetes.py cluster --namespace "$NS" --domain "$FQDN" --storage "$CSI_CLASS" --size "$SIZE_GIB" --api "$API_IMAGE" --web "$WEB_IMAGE" --cidr "$CLIENT_NETWORK" > ember-list.json
    kubectl apply --dry-run=server -f ember-list.json

Review before deployment. Kubernetes manages two frontend pods and one writer StatefulSet. Writer relocation requires safe detachment and reattachment of the original claim. Never force-delete a partitioned writer. Storage fencing and node loss handling must be witnessed in your cluster. Compose monitoring, backup and upgrade utilities do not operate Kubernetes. Approve a platform-specific quiesce, encrypted CSI snapshot, isolated restore and rollback plan before admitting data. Verify replica spreading, denied network access, certificate rotation, pod eviction, node loss, writer recovery and recovery objectives separately. No multi-site failover or continuous availability guarantee is provided.
