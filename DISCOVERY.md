# Continuous discovery and asset identity

## Start in Settings

Sign in as an unrestricted administrator. Open Settings → Marketplace. Choose Marketplace for the catalog, API connections for current sources and Agent feeds for publish-only keys. The catalog includes 28 general profiles and 139 per-service AWS Config profiles. They share transports and credentials are configured per connection. Profile count does not represent distinct vendors or a live compatibility certification.

Give each source an identifiable name, a dedicated least-privilege credential and an interval from 1 to 1,440 minutes. Test a connection before saving. Saving repeats validation. With automatic sync selected the first run is due immediately. The scheduler claims up to four due connections per poll. A test may only read a sample. Confirm a successful full run, check counts against upstream and inspect Assets and Graph. Review stale, overdue, failed or interrupted sources. Rate limiting delays retries. Pause stops future refreshes and invalidates in-flight commits. Deleting a connection does not erase historical evidence.

API credentials use the existing encrypted connector vault. Protect its key separately from database copies. Use HTTPS, outbound firewall allowlists and trusted DNS. Administrators can target routable internal APIs. Never put a secret in a URL, label or field mapping. Limit read access at the upstream tenant. Revoke unused credentials there too.

## Sources and evidence

- See [inventory](INVENTORY_CONNECTIONS.md) and [alerts](ALERT_SOURCES.md) for existing vendor APIs. AWS service profiles filter regional SelectResourceConfig requests using 472 identifiers from the [pinned AWS schema](https://github.com/awslabs/aws-config-resource-schema/tree/046fcc295bbb0e88a6f15cba249de4a207191f6c/config/properties/resource-types). Each request projects identifiers and relationships. Enable the recorder for required types first. Availability varies by region, recorder and [advanced query support](https://docs.aws.amazon.com/config/latest/developerguide/querying-AWS-resources.html). Empty results do not establish coverage. Avoid overlapping the general AWS Config source with service profiles for the same resources. These are separate inventory namespaces. Overlap may make finding associations ambiguous.
- SCIM 2.0 users and groups use the directory service root and separate read-only Bearer tokens. They query /Users or /Groups with indexed pagination and limited attributes. These inventory records grant no workspace access. Inbound SCIM provisioning remains a separate setting. See [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644).
- For passive monitoring, point the Prometheus profiles to the monitoring server root. The [instant query API](https://prometheus.io/docs/prometheus/latest/querying/api/) reads node_uname_info or kube_node_info metrics already collected by the organization. Keep a distinguishing cluster label for shared monitoring. These observations reflect the latest metric vector, without packet capture or active probes.
- Custom inventory API takes the full collection URL and a Bearer or X-API-Key. Point Records path at the list, or clear it for a root list. Use dotted field paths inside each entry for stable ID, asset name, type, IP, OS and owner. Leave unused optional fields empty. Dependency IDs must be a list of stable IDs in the same snapshot. The connector consumes one complete JSON response, up to 8 MiB, 5,000 records and 20,000 relationships. Use a separate scope for larger exports. Do not map a paginated or partial endpoint. A successful empty snapshot removes active relationships and marks previously discovered assets without another source stale.
- A customer-managed inventory platform may supply its existing authorized assessment results using that mapping. Emberwatch does not start network scans, interrogate arbitrary hosts or infer unreported software or effective permissions.

## Endpoint publisher

Register an Agent feed and store the one-time bearer key in a file readable only by the local service account. Copy scripts/endpoint_report.py to the enrolled machine with Python 3.10+. Use a unique stable organization identifier per device and a separate key per publisher. Example for a service manager with trusted environment variables

    python3 scripts/endpoint_report.py --origin "$EMBER_ORIGIN" --key-file "$PUBLISHER_KEY_FILE" --device-id "$ASSET_ID" --interval 900

Omit the interval for a single report. Supply --ca with an internal CA file when required. Use an unprivileged service account and enable restart on failure. The process reports only its own node name, operating system release, machine architecture and a digest of the supplied ID. It never accepts commands. Rotation invalidates old credentials immediately. Verify Last received after rotation. The token authenticates a feed, not the physical device. A compromised publisher can supply false observations within its own feed. Protect device credentials and validate inventory against the authoritative register.

## Identity and failure semantics

New connectors derive a stable fingerprint from the upstream identifier and source domain. Metrics use stable label combinations. Only trusted mapped sources should share an explicit namespace. Equivalent IDs within that namespace refer to the same workspace asset and inherit its access assignments. A conflicting name from another active member rejects the sync. Other mapped fields use the latest supplied value. Source-scoped edges are refreshed transactionally. Ambiguous or missing keys, duplicates in a snapshot, invalid IP addresses or dangling dependencies fail the entire custom snapshot. Repeated agent reports refresh an existing feed-local record. Different publisher keys from different feeds have distinct identity domains. Hostname and IP similarity alone never trigger an inventory merge.

Reported types select asset classes. Unknown classes default to a general device or server. This classification is observational. Validate criticality and coverage with the owner. Disappeared, renamed and retired objects need review. A relationship does not establish network reachability or authorization.

## Architecture

~~~mermaid
flowchart LR
  M[Administrator] --> S[Settings marketplace]
  S --> V[Encrypted connection vault]
  V --> W[Leased scheduler]
  W --> C[Read-only vendor and cloud APIs]
  W --> P[Prometheus and custom snapshots]
  P --> N[Validate and normalize]
  C --> N
  E[Enrolled agent] --> F[Scoped inventory feed]
  F --> I[Asset inventory]
  N --> D[Identity and snapshot reconciliation]
  D --> I
  D --> R[Observed dependencies]
  I --> G[Resource-scoped graph]
  R --> G
  I --> A[Detection correlation]
  A --> H[Human review]
  W --> Q[Sync status and coverage]
~~~

## Extension and verification

For a different field layout configure another mapping. Protocol extensions require a reviewed adapter. Register its authentication and metadata, validate destinations and pagination, emit normalized inventory, test scope, encrypted credential reuse, partial replies and revoked access. The repository suite includes backend/tests/test_discovery.py and frontend/scripts/check-fix-review.mjs. The release ZIP excludes test fixtures. Before rollout compare provider counts, sample links, revoke a test key and record the actual sync duration and error behavior.
