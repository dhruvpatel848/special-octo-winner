# Connect external alerts

In Settings → Incoming alerts, choose a source format and enter a unique sender name. Use **Preview an event** with one redacted object to verify mapping without creating a detection. Register the source and store the credential in your sender's secret store. Use **Test receiver** to check the local credential. A successful receiver test does not verify external connectivity.

Configure the sender to POST one JSON object per event to the displayed HTTPS endpoint with a bearer authorization header. If the sender cannot set headers, use its automation workflow or a trusted forwarding service. Split arrays upstream. The connector does not poll vendors, synchronize changes to existing incidents, or authorize response actions.

## Input contracts

- Normalized SIEM, SOAR, EDR and Webhook sources accept up to 8 KiB. Supply event_id, title, rule, severity and numeric confidence from zero to one. Optional fields are asset_id, tactic and technique.
- Vendor sources accept up to 256 KiB per object. Settings shows the fields accepted by each adapter. For Splunk per-result alerts include a stable result.event_id. Otherwise each search ID represents one alert. Elastic Security expects flat dotted keys. Wazuh expects one alerts.json entry. Sentinel accepts an incident resource or its object wrapper. Defender accepts one Graph security alert v2. Cortex XSOAR accepts one incident. AWS Security Hub accepts one ASFF finding.
- Only explicitly supplied asset_id values in Splunk results or normalized events link to inventory. Host names remain evidence. Vendor events without confidence are tagged as unreported. Wazuh rule level bands are local mapping policy and are listed in Settings.
- Event identity is scoped to one source. Deliver a stable unique identifier. A retry with the same mapped content is idempotent. A changed event using the same identifier receives HTTP 409. For incident history, have the sender include a unique revision in the event identifier, or forward normalized events. Treat 401 as a credential issue, 413 as a size issue and 422 as an invalid object. Only retry transient failures, using backoff and the original event ID.

## Confirmation

Send a ping object with the sole property ping set to true from the sender. Verify last contact, then confirm the first actual delivery by checking the counter and matching source in Detections. Rotate credentials by updating the sender immediately after rotation. Disabling the source revokes its credential and preserves existing records.
