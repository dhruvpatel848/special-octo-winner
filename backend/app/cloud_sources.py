"""Provider-specific read contracts. All remote calls use the connector HTTPS transport."""
from datetime import datetime, timezone
from urllib.parse import urlsplit
from functools import lru_cache
import re
import time
from hashlib import sha256

from .connection_http import ConnectionFailure
from . import cloud_findings, resource_inventory, access_observations

PROVIDERS = [
    *cloud_findings.PROVIDERS,
    *access_observations.PROVIDERS,
    *resource_inventory.PROVIDERS,
    dict(id="splunk", category="SIEM", label="Splunk", auth=["Bearer","Basic"],
         hint="Splunk management API, normally on port 8089. Read unexpired fired alerts. HEC tokens cannot read alerts."),
    dict(id="sentinel", category="SIEM", label="Microsoft Sentinel", auth=["Microsoft OAuth","Bearer"],
         hint="Workspace incidents. Assign Microsoft Sentinel Reader on the selected workspace."),
    dict(id="wazuh", category="SIEM", label="Wazuh", auth=["Basic","Bearer"],
         hint="Wazuh indexer URL, normally on port 9200. Grant search access to wazuh-alerts-* indices."),
    dict(id="crowdstrike", category="EDR", label="CrowdStrike Falcon", auth=["Falcon OAuth"],
         hint="Select the regional Falcon API. Grant Alerts read access to the client."),
    dict(id="aws", category="Cloud", label="AWS EC2", auth=["AWS Signature V4"],
         hint="One commercial region per connection. Use a dedicated IAM access key limited to ec2:DescribeInstances."),
    dict(id="azure", category="Cloud", label="Azure Virtual Machines", auth=["Microsoft OAuth","Bearer"],
         hint="Subscription VM inventory. Grant Microsoft.Compute/virtualMachines/read."),
    dict(id="gcp", category="Cloud", label="Google Cloud Compute", auth=["Service account","Bearer"],
         hint="Compute Engine instances in one project. Grant compute.instances.list. Use the private key in PEM format."),
]
KINDS = {**resource_inventory.KINDS,**cloud_findings.KINDS,"aws":"EC2","azure":"Generic","gcp":"Generic","sentinel":"Microsoft Sentinel",
         "crowdstrike":"Falcon direct","wazuh":"Wazuh","splunk":"Splunk"}
GUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
ARM = r"https://management\.azure\.com/subscriptions/" + GUID
ENDPOINTS = {
    "aws_logs":r"https://logs\.[a-z]{2}-[a-z]+-\d+\.amazonaws\.com/[a-zA-Z0-9~_.-]{1,512}",
    "azure_logs":r"https://api\.loganalytics\.azure\.com/v1/workspaces/"+GUID,
    "gcp_logs":r"https://logging\.googleapis\.com/v2/projects/[a-z][a-z0-9-]{4,28}[a-z0-9]",
    "aws_assets":r"https://config\.[a-z]{2}-[a-z]+-\d+\.amazonaws\.com",
    "azure_assets":ARM,
    "gcp_assets":r"https://cloudasset\.googleapis\.com/v1/projects/[a-z][a-z0-9-]{4,28}[a-z0-9]",
    "securityhub":r"https://securityhub\.[a-z]{2}-[a-z]+-\d+\.amazonaws\.com",
    "guardduty":r"https://guardduty\.[a-z]{2}-[a-z]+-\d+\.amazonaws\.com/detector/[a-fA-F0-9]{32}",
    "defendercloud":ARM,
    "scc":r"https://securitycenter\.googleapis\.com/v2/projects/[a-z][a-z0-9-]{4,28}[a-z0-9]",
    "azure":ARM,
    "sentinel":ARM + r"/resourceGroups/[\w().-]{1,90}/providers/Microsoft\.OperationalInsights/workspaces/[A-Za-z0-9-]{1,63}",
    "aws":r"https://ec2\.[a-z]{2}-[a-z]+-\d+\.amazonaws\.com",
    "gcp":r"https://compute\.googleapis\.com/compute/v1/projects/[a-z][a-z0-9-]{4,28}[a-z0-9]",
    "crowdstrike":r"https://api\.(?:(?:us-2|eu-1)\.)?crowdstrike\.com",
}


def validate(config):
    pattern = ENDPOINTS.get(config.provider)
    if pattern and not re.fullmatch(pattern,config.url):
        raise ConnectionFailure("Check the provider region and resource identifiers.")
    if config.auth == "AWS Signature V4" and not re.fullmatch(r"AKIA[A-Z0-9]{16}",config.username):
        raise ConnectionFailure("Enter a long-term IAM access key ID for a read-only IAM identity.")
    if config.auth == "Service account" and not re.fullmatch(r"[\w.-]+@[\w.-]+\.gserviceaccount\.com",config.username):
        raise ConnectionFailure("Enter the Google service account email.")
    if config.auth == "Falcon OAuth" and not re.fullmatch(r"[A-Za-z0-9_-]{8,128}",config.username):
        raise ConnectionFailure("Enter the Falcon client ID.")


@lru_cache(maxsize=1)
def ec2_model():
    from botocore.session import get_session
    return get_session().get_service_model("ec2").operation_model("DescribeInstances").output_shape


def ec2(config, secret, exchange, deadline):
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials
    from botocore.parsers import create_parser
    from urllib.parse import urlencode
    region = urlsplit(config.url).hostname.split(".")[1]
    signer = SigV4Auth(Credentials(config.username,secret),"ec2",region)
    def request(method, path, params):
        body = urlencode({"Action":"DescribeInstances","Version":"2016-11-15",**params}).encode()
        req = AWSRequest(method="POST",url=config.url+"/",data=body,
                         headers={"Content-Type":"application/x-www-form-urlencoded"})
        signer.add_auth(req)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ConnectionFailure("EC2 sync exceeded two minutes. Reduce the source scope.")
        raw = exchange(req.url,"POST",dict(req.headers),body,min(12,remaining))
        result = create_parser("ec2").parse({"body":raw,"status_code":200,"headers":{}},ec2_model())
        if not result.get("ResponseMetadata",{}).get("RequestId"):
            raise ValueError("Invalid EC2 response")
        return result
    return request


def gcp_token(config, secret, exchange):
    from google.oauth2.service_account import Credentials
    from types import SimpleNamespace
    import json
    endpoint = "https://oauth2.googleapis.com/token"
    try:
        credentials = Credentials.from_service_account_info(
            {"token_uri":endpoint,"client_email":config.username,"private_key":secret},
            scopes=["https://www.googleapis.com/auth/cloud-platform.read-only" if config.provider == "gcp_accounts"
                    else "https://www.googleapis.com/auth/cloud-platform" if config.provider in ("scc","gcp_assets","gcp_logs")
                    else "https://www.googleapis.com/auth/compute.readonly"])
    except (ValueError, TypeError):
        raise ConnectionFailure("Check the PEM private key for the selected service account.") from None

    def token_request(url,method,headers,body,**kwargs):
        if url != endpoint or method != "POST":
            raise ConnectionFailure("Unexpected Google token endpoint.")
        result = exchange(endpoint,"POST",headers,body,12)
        return SimpleNamespace(status=200,data=json.dumps(result).encode())
    credentials.refresh(token_request)
    return credentials.token


def arm_page(provider,request,size,cursor,since):
    sentinel = provider == "sentinel"
    path = "/providers/" + ("Microsoft.SecurityInsights/incidents" if sentinel else "Microsoft.Compute/virtualMachines")
    params = {"api-version":"2025-09-01" if sentinel else "2025-11-01"}
    if sentinel:
        params.update({"$top":size,"$filter":"properties/createdTimeUtc ge "+since})
    data = request("GET",path+cursor if cursor else path, params=None if cursor else params)
    link = data.get("nextLink")
    next_page = None
    if link:
        parsed = urlsplit(link)
        if (parsed.scheme!="https" or parsed.netloc!="management.azure.com" or
                not parsed.path.lower().endswith(path.lower()) or not parsed.query or parsed.fragment):
            raise ValueError("Invalid ARM continuation")
        next_page = "?" + parsed.query
    rows=[]
    for item in data["value"]:
        props=item["properties"]
        if sentinel:
            rows.append({**item,"_occurred_at":props.get("createdTimeUtc")})
        else:
            rows.append(dict(_resource=item["id"],external_id=props.get("vmId") or item["id"].lower(),hostname=item["name"],
                             category="cloud",asset_type="Azure VM",zone=item["location"],
                             model=props.get("hardwareProfile",{}).get("vmSize"),
                             os=props.get("storageProfile",{}).get("osDisk",{}).get("osType")))
    return rows,bool(next_page),next_page


def page(provider,request,size,offset,cursor,since):
    if provider in resource_inventory.KINDS:
        return resource_inventory.page(provider,request,size,cursor)
    if provider in cloud_findings.KINDS:
        return cloud_findings.page(provider,request,size,cursor,since)
    if provider in ("azure","sentinel"):
        return arm_page(provider,request,size,cursor,since)
    if provider=="aws":
        params={"MaxResults":max(5,size)}
        if cursor:
            params["NextToken"]=cursor
        data=request("POST","/",params=params)
        rows=[{**vm,"_account":reservation.get("OwnerId")} for reservation in data.get("Reservations",[]) for vm in reservation["Instances"]]
        token=data.get("NextToken")
    elif provider=="gcp":
        params={"maxResults":size,"returnPartialSuccess":"false"}
        if cursor:
            params["pageToken"]=cursor
        data=request("GET","/aggregated/instances",params=params)
        if data.get("unreachables") or ("items" not in data and data.get("kind")!="compute#instanceAggregatedList"):
            raise ValueError("Incomplete GCP inventory")
        rows=[]
        if data.get("warning",{}).get("code") not in (None,"NO_RESULTS_ON_PAGE"):
            raise ValueError("Incomplete GCP inventory")
        for scope,group in data.get("items",{}).items():
            if group.get("warning",{}).get("code") not in (None,"NO_RESULTS_ON_PAGE"):
                raise ValueError("Incomplete zone inventory")
            for vm in group.get("instances",[]):
                interfaces=vm.get("networkInterfaces") or [{}]
                rows.append(dict(external_id=str(vm["id"]),hostname=vm["name"],category="cloud",
                                 asset_type="Compute Engine VM",zone=scope.split("/")[-1],
                                 model=vm["machineType"].split("/")[-1],ip=interfaces[0].get("networkIP")))
        token=data.get("nextPageToken")
    elif provider=="splunk":
        data=request("GET","/services/alerts/fired_alerts/-",params={"output_mode":"json","count":size,"offset":offset})
        rows=[]
        for entry in data["entry"]:
            fields=entry["content"]
            name=fields.get("savedsearch_name") or fields.get("name") or entry["name"]
            severity={1:"info",2:"info",3:"low",4:"medium",5:"high",6:"critical"}[int(fields["severity"])]
            stamp=fields.get("trigger_time")
            occurred=datetime.fromtimestamp(float(stamp),timezone.utc).isoformat() if stamp else entry.get("published")
            identity = f"{fields['sid']}:{entry['name']}"
            event_id = sha256(identity.encode()).hexdigest()
            rows.append({"sid":fields["sid"],"search_name":name,"result":{"severity":severity,"event_id":event_id},
                         "_occurred_at":occurred})
        total=data.get("paging",{}).get("total")
        return rows,offset+len(rows)<int(total) if total is not None else len(rows)==size,None
    elif provider=="wazuh":
        data=request("POST","/wazuh-alerts-*/_search",json={"size":size,"from":offset,
            "track_total_hits":True,"sort":[{"timestamp":"asc"},{"id":"asc"}],
            "query":{"range":{"timestamp":{"gte":since}}},
            "_source":["id","rule","agent.name","timestamp"]})
        if data.get("timed_out") or data.get("_shards",{}).get("failed"):
            raise ValueError("Incomplete Wazuh results")
        hits=data["hits"]
        rows=[]
        for hit in hits["hits"]:
            record=hit["_source"]
            rows.append({**record,"_occurred_at":record.get("timestamp"),"_host":record.get("agent",{}).get("name")})
        total=hits["total"]
        if isinstance(total,dict):
            if total.get("relation")!="eq":
                raise ValueError("Incomplete count")
            total=total["value"]
        return rows,offset+len(rows)<total,None
    else:
        query={"limit":size,"filter":f"created_timestamp:>='{since}'"}
        if cursor:
            query["after"]=cursor
        data=request("POST","/alerts/combined/alerts/v1",json=query)
        if data.get("errors"):
            raise ValueError("Incomplete Falcon results")
        rows=[{**r,"_occurred_at":r.get("created_timestamp") or r.get("timestamp"),
               "_host":(r.get("device") or {}).get("hostname") or r.get("hostname")} for r in data["resources"]]
        token=data.get("meta",{}).get("pagination",{}).get("after")
    return rows,bool(token),token
