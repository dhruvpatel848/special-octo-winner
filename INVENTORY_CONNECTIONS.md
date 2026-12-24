# Connecting inventory sources

Open Settings → Asset discovery as an administrator. Add a distinct source for each inventory scope, such as one CMDB instance or one AWS account and region. Select the format used by its export. The workspace accepts inbound data without initiating scans or taking action on devices.

## First delivery

1. Copy the source token into the sender's secret manager. The token appears once for two minutes. Test receiver checks authentication without adding assets. Choose Done.
2. For a manual transfer select Import JSON beside the source and confirm the filename. For continuous updates, configure the source's export job or an integration broker to POST to the displayed HTTPS endpoint. A local loopback address only works on the same host.
3. For push delivery, set the Authorization header to `Bearer <inventory-token>` and the Content-Type header to `application/json`. The path is `/api/ingest/assets`. Send `{"ping":true}` for a receiver check, then send inventory data. A ping changes the sender contact time only. Confirm the last import time and inspect the new records in Assets.
4. To rotate a key, pause the sender, rotate the token in Settings, replace the stored key and test before resuming. Disabling a source immediately rejects future uploads and preserves previous observations.

## Accepted JSON

Send a single record, an array of records or a page with the wrapper in the table. Use UTF-8 and send 1–250 records per request, up to 1 MiB. Export each page separately. The receiver does not fetch pagination URLs.

| Format | Wrapper | Required fields | Other mapped fields |
| --- | --- | --- | --- |
| ServiceNow | result | sys_id and name or host_name | ip_address, owned_by, os, manufacturer, model_id, sys_class_name |
| NetBox | results | id, name | primary_ip, primary_ip4, primary_ip6, role, platform, device_type, site |
| Intune | value | id, deviceName | manufacturer, model, operatingSystem, userPrincipalName |
| EC2 | Reservations containing Instances or Instances | InstanceId | Name tag, PrivateDnsName, PrivateIpAddress, PlatformDetails, InstanceType, Placement.AvailabilityZone |
| Generic | assets | external_id, hostname | ip, category, asset_type, os, model, vendor, owner, zone, criticality |

Generic fields are strings up to 255 characters. Use a stable external_id per asset. Categories are server, network, cloud, ot or identity. Criticality may be low, medium, high or critical. Unknown generic fields cause a validation error. A partial update leaves omitted attributes unchanged. Source-specific formats map only the listed fields. Do not include credentials in inventory records.

## Delivery behavior

A successful push returns created and refreshed counts plus an ids object mapping each external identifier to the workspace asset ID. Use this workspace ID as asset_id when posting a related normalized alert. Records from different sources remain distinct even if their names or addresses match. New inventory has discovered status and is unmanaged. Updates preserve incident state. Omitting an asset never removes it.

An invalid row or duplicate identifier rejects the entire batch. Check the response before retrying. For HTTP 401 verify the source token and enabled state. For 413 split the file. For 422 check the selected format and required fields. Retry transient delivery failures with the same identifiers and send updates in order, since the last accepted values win. The integration audit records each successful batch and the responsible principal.
