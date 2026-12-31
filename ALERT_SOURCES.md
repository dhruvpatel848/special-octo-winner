# Direct alert connections

For inbound asset correlation see [discovery coverage](DISCOVERY.md). For outbound operational webhooks see [host monitoring](HOST_HEALTH.md). Outbound health events contain infrastructure check results and no incident payloads.

Use [Settings → Connections](DEPLOYMENT.md#direct-inventory-and-alert-connections). Choose a service and provide a read-only account. Test the service base URL before saving.

| Source | Credential | Observations |
| --- | --- | --- |
| Splunk | Management API bearer token or Basic credentials | [Unexpired fired alerts](https://help.splunk.com/en/splunk-enterprise/rest-api-reference/10.2/search-endpoints/search-endpoint-descriptions) via /services/alerts/fired_alerts/- |
| Microsoft Sentinel | Microsoft OAuth or bearer with Sentinel Reader | [Incidents](https://learn.microsoft.com/rest/api/securityinsights/preview/incidents/list) in the specified Log Analytics workspace |
| CrowdStrike Falcon | OAuth client with Alerts read permission | [Combined alerts](https://developer.crowdstrike.com/api-reference/collections/alerts) for US-1, US-2 or EU-1 |
| Wazuh | Indexer Basic credentials or supported bearer token | [Indexer search](https://documentation.wazuh.com/current/user-manual/indexer-api/reference.html) across wazuh-alerts-* |
| Elastic Security | Encoded Elasticsearch API key or Basic credentials | Searches the default security alerts index through /.alerts-security.alerts-default/_search |
| Cortex XSOAR 6 | Raw API key with permission to search incidents | Reads incidents through /incidents/search |
| Microsoft Defender | Microsoft Graph application permission SecurityAlert.Read.All | Reads /v1.0/security/alerts_v2 |

For Sentinel enter the Azure subscription ID, resource group and workspace name. The app builds the public Azure Resource Manager endpoint. Defender uses https://graph.microsoft.com. For either Microsoft OAuth flow enter tenant GUID/client GUID plus a client secret. The backend obtains a fresh token for each run. A manually supplied bearer token expires and must be replaced.

Use the Splunk management endpoint (typically port 8089), not an ingestion token. Splunk reads the currently retained fired alerts each run. Configure retention longer than the polling interval. For Wazuh use the HTTPS indexer (typically port 9200) with read access to the alert indexes. For Falcon select the client's region and enter its client ID and secret. Token requests run before each read.

For time-filtered sources initial sync requests the previous 24 hours. Later runs overlap the last successful start by five minutes. Each event ID is scoped to the connection. Repeated results refresh evidence while preserving local triage status. The count is the number of unique results in the last sync. In Detections, search by hostname or rule to inspect evidence. An exact, unique hostname match links an event to inventory when the event is processed. A missing or ambiguous hostname stays unassigned.

These are read-only searches. No playbooks or response actions run. Existing authenticated alert senders can continue posting to /api/ingest/alerts.

## Cloud security findings

Use **Settings → Connections → Add connection** and choose the provider. Set up the corresponding [inventory connection](INVENTORY_CONNECTIONS.md) and run it once to populate provider IDs on older inventory. Each connection tests a read before saving. Enable automatic sync or run **Sync now**. The backend never requests firewall changes, alert dismissal or resource remediation.

| Source | Scope and credentials | Reads and matching |
| --- | --- | --- |
| AWS Security Hub | Commercial region and IAM key with securityhub:GetFindings | [ASFF findings](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_GetFindings.html) by update time. EC2 identifiers and exact AWS Config ARNs scoped by account. |
| Amazon GuardDuty | Commercial region, detector ID, IAM key with guardduty:ListFindings and guardduty:GetFindings | [List findings](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_ListFindings.html) by update time and [read details](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetFindings.html). EC2 instance IDs, S3 bucket ARNs and regional RDS instance identifiers within the account. |
| Microsoft Defender for Cloud | Public Azure subscription with Microsoft.Security/alerts/read. Use Microsoft OAuth with tenant GUID/client GUID and client secret or an ARM bearer token. | [Subscription security alerts](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/alerts/list?view=rest-defenderforcloud-2022-01-01) on each run. Matches full ARM resource IDs within the subscription. |
| Google Security Command Center | Project ID with securitycenter.findings.list. Use service account email and PEM key or a bearer token. | [Global project findings](https://docs.cloud.google.com/security-command-center/docs/reference/rest/v2/projects.sources.locations.findings/list) by event time. Matches Compute Engine project, zone and VM name or numeric ID, plus project-scoped Cloud Asset Inventory resource names. |

AWS and Google time filters initially cover 24 hours and subsequently overlap the last successful start by five minutes. The first sync is not a historical backfill. AWS uses dedicated long-term access keys. Grant the Google service account read-only IAM permissions since SCC requires the cloud-platform OAuth scope. Permit outbound TLS to the regional AWS endpoints, management.azure.com, securitycenter.googleapis.com and relevant OAuth hosts.

Open **Graph** and select an asset with a cloud alert count. Choose a finding in **Cloud alerts** to inspect its evidence in **Detections**. Multi-resource findings retain one alert and can link to multiple assets. Counts represent local open triage status. Provider status appears separately in evidence, and a remote status change does not close local investigations. Missing IDs, unsupported resources and duplicate inventory matches remain unassigned. Inventory sync rechecks older findings without guessing by hostname. Avoid duplicate inventory sources for the same resource.
