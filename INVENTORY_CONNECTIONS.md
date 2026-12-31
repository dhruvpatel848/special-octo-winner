# Direct inventory connections

See [continuous discovery](DISCOVERY.md) for the marketplace, AWS service-specific profiles, endpoint enrollment, passive telemetry, SCIM directory reads, field mapping, identity domains, snapshot reconciliation and limits.

Use [Settings → Connections](DEPLOYMENT.md#direct-inventory-and-alert-connections) with a separate account for each source. Use the service base URL, leaving the collection path to Emberwatch.

| Source | Account and read scope | Collection |
| --- | --- | --- |
| AWS Config | Commercial region and IAM key with config:SelectResourceConfig | [Recorded resources](https://docs.aws.amazon.com/config/latest/APIReference/API_SelectResourceConfig.html) including S3 buckets, RDS instances and clusters, DynamoDB tables, IAM users, groups, roles and policies, security groups, Network Firewall and classic/v2 load balancers |
| Azure Resource Graph | Subscription and Microsoft OAuth or ARM bearer with Reader access | [Visible resources](https://learn.microsoft.com/en-us/rest/api/azureresourcegraph/resourcegraph/resources/resources?view=rest-azureresourcegraph-resourcegraph-2022-10-01) including storage accounts, indexed blob containers, SQL databases, Cosmos DB accounts, flexible MySQL/PostgreSQL servers, managed identities, role assignments, network security groups, firewalls, load balancers and application gateways |
| Google Cloud Asset Inventory | Project ID, service account or bearer with cloudasset.assets.searchAllResources | [Searchable resources](https://docs.cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllResources) including buckets, Cloud SQL, Firestore, service accounts, custom roles, firewalls, forwarding rules and backend services |
| AWS EC2 | Region, dedicated IAM access key ID and secret access key with ec2:DescribeInstances | [EC2 instances](https://docs.aws.amazon.com/boto3/latest/reference/services/ec2/paginator/DescribeInstances.html) in a commercial region |
| Azure Virtual Machines | Subscription ID and Microsoft OAuth or bearer with Microsoft.Compute/virtualMachines/read | [Virtual machines](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/list-all?view=rest-compute-2025-11-01) in the subscription |
| Google Cloud Compute | Project ID and service account with compute.instances.list, or read-only bearer | [Compute Engine instances](https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/aggregatedList) across zones |
| ServiceNow | Bearer token or Basic username and password with Table API access to named configuration items | /api/now/table/cmdb_ci |
| NetBox | Bearer or Token with device read access | /api/dcim/devices/ |
| Microsoft Intune | Microsoft Graph application permission DeviceManagementManagedDevices.Read.All | /v1.0/deviceManagement/managedDevices |

AWS uses signed requests with a dedicated long-term IAM access key. Session tokens and role assumption are not supported. Rotate the key through Edit. Google Cloud accepts the service account email and PEM private key directly without a file upload. Use a dedicated read-only service account. The Compute connector requests a Compute read-only access token for each run. Enable the Compute Engine API on the selected project.

For Azure the app constructs the Resource Manager URL from the subscription ID. For Intune use https://graph.microsoft.com. For Microsoft OAuth enter the tenant GUID, a slash and the client GUID in the combined account field. Enter the client secret in Credential. The connector requests a fresh access token for each run. A manually supplied bearer token requires rotation before it expires.

Review the last successful sync and record count, then open Assets. Inventory refreshes match upstream identifiers within the connection, preserve local incident status and leave missing devices in history. An endpoint change should represent the same tenant. Use a new connection for a different tenant. Existing authenticated machine senders can continue posting to /api/ingest/assets. Manual file uploads are disabled.

## Non-compute discovery

In Settings → Connections, add the inventory connection separately from the VM and finding connections. Match the region, subscription or project, test, set the interval and save with scheduling enabled. Confirm the asset count and compare representative IDs against the provider inventory. A successful empty query confirms API access only.

AWS Config must already record the desired types. Include the recording region for global IAM resources. Azure returns only indexed resources within the principal's read scope. Enable the Cloud Asset API on Google Cloud. Its OAuth scope is cloud-platform, so restrict permissions through IAM. Forwarding rules and backend services appear individually and can also serve other network functions. These queries do not enumerate storage contents, database rows or directory memberships.

## Cloud relationships and access review

Use the existing AWS Config, Azure Resource Graph and Google Cloud Asset Inventory connections. Choose **Sync now** or wait for the next scheduled inventory. Open **Graph → Cloud** to filter by asset, source, role or rule. Select an asset to inspect its connections and timestamp. **Graph → Attack paths** shows potential cloud paths separately from the existing ranked paths.

| Source | Configuration used for the graph | Coverage limits |
|---|---|---|
| AWS Config | Recorded resource relationships, security group attachments, unrestricted ingress rules, internet-facing load balancers, public DB flags, managed policy attachments and explicit Allow entries from recorded inline and default policy documents | Missing policy documents remain unknown. Exact resource ARNs can link. Wildcards are displayed without expanding their scope. Generic associations do not establish traffic direction. |
| Azure Resource Graph | User-assigned identities, role assignment principal IDs and resource scopes, network security group references, inbound Internet allow rules, public frontend IP references and the account setting permitting blob public access | Role definition identifiers represent assignments. Subscription and resource group inheritance is not expanded. Account settings alone cannot establish anonymous access to a blob. |
| Google Cloud Asset Inventory | [Versioned resource data](https://docs.cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllResources), external forwarding rules, proxy targets, URL maps, default backend services, unrestricted ingress rules and [direct IAM bindings](https://docs.cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllIamPolicies) | Grant cloudasset.assets.searchAllIamPolicies in addition to inventory access. A denied IAM query leaves inventory available with a visibility warning. Only directly indexed resources and unique same-project service account references link. |

Cloud relationships use the last successful inventory snapshot. Pausing preserves it. A successful refresh retires missing references and deleting a connection clears these observations. Duplicate or unavailable targets stay unresolved. The app keeps selected evidence, including principal identifiers and role names, without storing full configuration responses in the graph.

An exposure indicator with linked assets can produce a potential path of up to three relationships, with at most 20 trails per entry. These paths help prioritize a configuration review. Verify routing, rule priorities, IAM conditions, inheritance and deny policies in the provider before drawing conclusions about access. This view performs no active probes, calculates no effective authorization decisions and cannot trigger enforcement or change recovery ordering.
