"""Read-only vendor adapters. Transport owns TLS, base URL and credentials."""
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from . import cloud_sources

PROVIDERS = [
    *cloud_sources.PROVIDERS,
    dict(id="servicenow", category="CMDB", label="ServiceNow", auth=["Bearer", "Basic"],
         hint="Instance URL. Grant Table API read access to named cmdb_ci records."),
    dict(id="netbox", category="CMDB", label="NetBox", auth=["Bearer", "Token"],
         hint="NetBox base URL. Use Bearer for v2 tokens or Token for legacy device read access."),
    dict(id="intune", category="EDR", label="Microsoft Intune", auth=["Microsoft OAuth", "Bearer"],
         hint="https://graph.microsoft.com · DeviceManagementManagedDevices.Read.All for device inventory."),
    dict(id="elastic", category="SIEM", label="Elastic Security", auth=["ApiKey", "Basic"],
         hint="Elasticsearch URL. Allow read access to .alerts-security.alerts-default. Use the encoded key."),
    dict(id="xsoar", category="SOAR", label="Cortex XSOAR 6", auth=["Raw API key"],
         hint="XSOAR 6 server URL. Grant incident search access only."),
    dict(id="defender", category="EDR", label="Microsoft Defender", auth=["Microsoft OAuth", "Bearer"],
         hint="https://graph.microsoft.com · SecurityAlert.Read.All for Defender alerts."),
]

_KINDS = {**cloud_sources.KINDS,"servicenow": "ServiceNow", "netbox": "NetBox", "intune": "Intune",
          "elastic": "Elastic Security", "xsoar": "Cortex XSOAR", "defender": "Microsoft Defender"}
_MAX_ROWS = 5000
_MAX_PAGES = 60
_PAGE = 100


def _elastic(row):
    # Elasticsearch's fields API returns arrays even for scalar values.
    source = row.get("fields") or row["_source"]
    item = {}
    for key in ("kibana.alert.uuid", "kibana.alert.rule.name", "kibana.alert.rule.uuid",
                "kibana.alert.severity", "host.name", "@timestamp"):
        if key in source:
            value = source[key]
        else:
            value = source
            for part in key.split("."):
                if not isinstance(value, dict):
                    value = None
                    break
                value = value.get(part)
        if isinstance(value, list):
            value = value[0] if value else None
        if value is not None:
            item[key] = value
    return {**item, "_occurred_at": item.get("@timestamp"), "_host": item.get("host.name")}


def _graph_next(url, endpoint):
    # Only replay opaque paging parameters on the original collection.
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.netloc.lower() != "graph.microsoft.com"
            or parsed.path.lower() != endpoint.lower() or not parsed.query or parsed.fragment):
        raise ValueError("Unexpected Microsoft Graph pagination link.")
    return endpoint + "?" + parsed.query


def _page(provider, request, size, offset, index, cursor, since):
    if provider in cloud_sources.KINDS:
        return cloud_sources.page(provider,request,size,offset,cursor,since)
    if provider == "servicenow":
        rows = request("GET", "/api/now/table/cmdb_ci", params={
            "sysparm_fields": "sys_id,name,sys_class_name,ip_address,owned_by,os,manufacturer,model_id",
            "sysparm_query": "nameISNOTEMPTY^ORDERBYsys_id",
            "sysparm_display_value": "all", "sysparm_exclude_reference_link": "true",
            "sysparm_limit": size, "sysparm_offset": offset,
        })["result"]
        return rows, len(rows) == size, None
    if provider == "netbox":
        data = request("GET", "/api/dcim/devices/", params={"limit": size, "offset": offset, "ordering": "id"})
        rows = data["results"]
        # NetBox may return unnamed devices. The inventory ID stays stable after naming.
        for row in rows:
            if not row.get("name") and row.get("id") is not None:
                row["name"] = row.get("display") or str(row["id"])
        return rows, bool(data.get("next")) or offset + len(rows) < data.get("count", 0), None
    if provider in ("intune", "defender"):
        if provider == "intune":
            path = "/v1.0/deviceManagement/managedDevices"
            params = {"$select": "id,deviceName,operatingSystem,manufacturer,model,userPrincipalName"}
        else:
            path = "/v1.0/security/alerts_v2"
            params = {"$filter": "createdDateTime ge " + since}
        result = request("GET", cursor or path, params=None if cursor else {**params, "$top": size})
        link = result.get("@odata.nextLink")
        rows = result["value"]
        if provider == "defender":
            for row in rows:
                row["_occurred_at"] = row.get("createdDateTime")
                row["_host"] = next((entry["deviceDnsName"] for entry in row.get("evidence") or []
                                     if entry.get("deviceDnsName")), None)
        return rows, bool(link), _graph_next(link, path) if link else None
    if provider == "elastic":
        result = request("POST", "/.alerts-security.alerts-default/_search", json={
            "size": size, "from": offset, "track_total_hits": True, "_source": False,
            "fields": ["kibana.alert.uuid", "kibana.alert.rule.name", "kibana.alert.rule.uuid",
                       "kibana.alert.severity", "host.name", "@timestamp"],
            "sort": [{"@timestamp": "asc"}, {"kibana.alert.uuid": "asc"}],
            "query": {"range": {"@timestamp": {"gte": since}}},
        })
        if result.get("timed_out") or result.get("_shards", {}).get("failed"):
            raise ValueError("Elasticsearch returned incomplete results.")
        hits = result["hits"]
        rows = [_elastic(hit) for hit in hits["hits"]]
        total = hits.get("total")
        if isinstance(total, dict):
            if total.get("relation") == "gte":
                raise ValueError("Elasticsearch returned a partial count.")
            total = total["value"]
    else:
        result = request("POST", "/incidents/search", json={
            "userFilter": False, "filter": {"page": index, "size": size, "fromDate": since,
                                             "sort": [{"field": "id", "asc": True}]}
        })
        total = result.get("total")
        rows = result["data"]
        if rows is None and total == 0:
            rows = []
        for row in rows:
            row["_occurred_at"] = row.get("created") or row.get("occurred")
    return rows, (offset + len(rows) < total if total is not None else len(rows) == size), None


def fetch(provider: str, request, test: bool, since: datetime | None = None) -> tuple[str, list[dict]]:
    """Read one test page or a complete, bounded result. Never return a truncated sync."""
    if provider not in _KINDS:
        raise ValueError("Unknown API provider.")
    start = since or datetime.now(timezone.utc) - timedelta(days=1)
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    timestamp = start.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    items, cursor = [], None
    size = 1 if test else _PAGE
    for index in range(_MAX_PAGES):
        try:
            rows, more, cursor = _page(provider, request, size, len(items), index, cursor, timestamp)
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                raise TypeError
        except (TypeError, KeyError, AttributeError, IndexError):
            raise ValueError("Unexpected vendor response. Verify API URL, version and read permissions.") from None
        if provider=="gcp_assets" and (test or not more):
            from .cloud_graph import enrich_iam
            enrich_iam(request, items+rows, test)
        if test:
            return _KINDS[provider], rows[:1]
        if len(items) + len(rows) > _MAX_ROWS:
            break
        items.extend(rows)
        if not more:
            return _KINDS[provider], items
        if not rows and not cursor:
            raise ValueError("The API returned an incomplete page.")
    raise ValueError("API sync exceeds 5,000 records or 60 pages. Narrow the source scope.")
