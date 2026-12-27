"""Read-only cloud security APIs and scoped, deterministic inventory matching."""
from collections import defaultdict
from datetime import datetime
from hashlib import sha256
import json
import re
import time
from urllib.parse import urlsplit

from sqlalchemy.orm import Mapped, mapped_column

from .connection_http import ConnectionFailure
from .db import Alert, Asset, Base
from .feeds import Incoming
from . import resource_inventory
from .resource_inventory import azure_key, aws_key

PROVIDERS = [
    dict(id="securityhub", category="Cloud security", label="AWS Security Hub", auth=["AWS Signature V4"],
         hint="Regional ASFF findings. Grant securityhub:GetFindings. Match EC2 and AWS Config resources."),
    dict(id="guardduty", category="Cloud security", label="Amazon GuardDuty", auth=["AWS Signature V4"],
         hint="Regional detector. Grant guardduty:ListFindings and guardduty:GetFindings."),
    dict(id="defendercloud", category="Cloud security", label="Microsoft Defender for Cloud",
         auth=["Microsoft OAuth","Bearer"],hint="Read subscription security alerts with Microsoft.Security/alerts/read."),
    dict(id="scc", category="Cloud security", label="Google Security Command Center",
         auth=["Service account","Bearer"],hint="Global project findings. Grant securitycenter.findings.list. Use the same project ID as your inventory."),
]
KINDS = {p["id"]:p["label"] for p in PROVIDERS}


class CloudLink(Base):
    __tablename__ = "cloud_finding_assets"
    alert_id: Mapped[str] = mapped_column(primary_key=True)
    asset_id: Mapped[str] = mapped_column(primary_key=True, index=True)


def aws_reader(config, secret, exchange, deadline):
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials
    endpoint = urlsplit(config.url)
    service, region = endpoint.hostname.split(".")[:2]
    signer = SigV4Auth(Credentials(config.username,secret), service, region)
    def read(method, path, json_body):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ConnectionFailure("Cloud finding sync timed out.")
        body = json.dumps(json_body).encode()
        if service=="logs":
            req = AWSRequest(method="POST",url=f"https://{endpoint.hostname}/",data=body,
                             headers={"Content-Type":"application/x-amz-json-1.1",
                                      "X-Amz-Target":"Logs_20140328.FilterLogEvents"})
        else:
            req = AWSRequest(method=method, url=config.url+path, data=body,
                         headers=({"Content-Type":"application/x-amz-json-1.1",
                                   "X-Amz-Target":"StarlingDoveService.SelectResourceConfig"}
                                  if service=="config" else {"Content-Type":"application/json"}))
        signer.add_auth(req)
        return exchange(req.url,method,dict(req.headers),body,min(remaining,12))
    return read


def page(provider, request, size, cursor, since):
    if provider == "securityhub":
        query = {"MaxResults":min(100,size), "Filters":{"UpdatedAt":[{"Start":since}]}}
        if cursor:
            query["NextToken"] = cursor
        data = request("POST","/findings",query)
        rows, token = data["Findings"], data.get("NextToken")
    elif provider == "guardduty":
        start = int(datetime.fromisoformat(since).timestamp()*1000)
        query = {"maxResults":min(50,size),"findingCriteria":{"criterion":{"updatedAt":{"greaterThanOrEqual":start}}}}
        if cursor:
            query["nextToken"] = cursor
        data = request("POST","/findings",query)
        ids, token = data["findingIds"], data.get("nextToken")
        rows = request("POST","/findings/get",{"findingIds":ids})["findings"] if ids else []
        if {r["id"] for r in rows} != set(ids):
            raise ConnectionFailure("GuardDuty returned incomplete finding details. Retry the sync.")
    elif provider == "defendercloud":
        path = "/providers/Microsoft.Security/alerts"
        data = request("GET",path+(cursor or ""),params=None if cursor else {"api-version":"2022-01-01"})
        rows, token = data["value"], None
        if data.get("nextLink"):
            url = urlsplit(data["nextLink"])
            if url.scheme!="https" or url.netloc!="management.azure.com" or not url.path.lower().endswith(path.lower()) or not url.query:
                raise ValueError("Invalid Defender continuation")
            token = "?"+url.query
    else:
        params = {"pageSize":size, "filter":f'eventTime >= "{since}"'}
        if cursor:
            params["pageToken"] = cursor
        data = request("GET","/sources/-/locations/global/findings",params=params)
        rows, token = data.get("listFindingsResults",[]), data.get("nextPageToken")
        if not rows and data.get("totalSize") and not token:
            raise ValueError("Missing SCC findings")
    return rows, bool(token), token


def ec2_key(account, region, instance):
    if re.fullmatch(r"[0-9]{12}",str(account)) and re.fullmatch(r"i-[a-f0-9]{8,17}",str(instance)):
        return f"aws:{account}:{region}:{instance}"


def gcp_key(project,zone,vm):
    return f"gcp:{project}:{zone}:{vm}"


def inventory_keys(source, item):
    url = urlsplit(source.url)
    if source.provider in resource_inventory.KINDS:
        return item["external_id"], item["_cloud_keys"]
    if source.provider=="aws":
        key = ec2_key(item.get("_account"),url.hostname.split(".")[1],item["InstanceId"])
        return item["InstanceId"], [key] if key else []
    if source.provider=="azure":
        key = azure_key(item.get("_resource"))
        return item["external_id"], [key] if key else []
    project = url.path.split("/")[-1]
    return item["external_id"], [gcp_key(project,item["zone"],vm) for vm in (item["external_id"],item["hostname"])]


def normalize(source, raw):
    provider = source.provider
    keys, resources = [], []
    url = urlsplit(source.url)
    if provider == "securityhub":
        ref = raw["Id"]
        identity = raw["ProductArn"]+"|"+ref
        title, rule = raw["Title"], raw.get("GeneratorId") or "Security Hub"
        level = raw["Severity"]["Label"].lower()
        occurred = raw.get("CreatedAt") or raw["UpdatedAt"]
        state = raw.get("Workflow",{}).get("Status") or raw.get("RecordState")
        for resource in raw["Resources"]:
            rid = resource["Id"]
            resources.append(rid)
            arn = re.fullmatch(r"arn:aws:ec2:([^:]+):(\d{12}):instance/(i-[a-f0-9]+)",rid)
            if arn and arn[2]==raw["AwsAccountId"]:
                keys.append(ec2_key(arn[2],arn[1],arn[3]))
            elif resource.get("Type")=="AwsEc2Instance":
                keys.append(ec2_key(raw["AwsAccountId"],resource.get("Region") or raw.get("Region"),rid))
            else:
                keys.append(aws_key(raw["AwsAccountId"],rid))
    elif provider == "guardduty":
        ref = raw["id"]
        identity = raw.get("arn") or raw["accountId"]+"|"+ref
        title, rule = raw.get("title") or raw["type"], raw["type"]
        score = float(raw["severity"])
        level = "critical" if score>=9 else "high" if score>=7 else "medium" if score>=4 else "low"
        occurred = raw.get("createdAt") or raw["updatedAt"]
        state = "Archived" if raw.get("service",{}).get("archived") else "Active"
        vm = (raw["resource"].get("instanceDetails") or {}).get("instanceId")
        if vm:
            resources.append(vm)
            keys.append(ec2_key(raw["accountId"],raw["region"],vm))
        for bucket in raw["resource"].get("s3BucketDetails") or []:
            if bucket.get("arn"):
                resources.append(bucket["arn"])
                keys.append(aws_key(raw["accountId"],bucket["arn"]))
        db = raw["resource"].get("rdsDbInstanceDetails") or {}
        if db.get("dbInstanceIdentifier"):
            rid = f'arn:aws:rds:{raw["region"]}:{raw["accountId"]}:db:{db["dbInstanceIdentifier"]}'
            resources.append(rid)
            keys.append(aws_key(raw["accountId"],rid))
    elif provider == "defendercloud":
        props = raw["properties"]
        ref = identity = raw["id"]
        title = props["alertDisplayName"]
        rule = props.get("alertType") or title
        level = props["severity"].lower()
        occurred = props.get("startTimeUtc") or props["timeGeneratedUtc"]
        state = props.get("status")
        for item in props.get("resourceIdentifiers") or []:
            rid = item.get("azureResourceId")
            if rid:
                resources.append(rid)
                if rid.lower().startswith(url.path.lower()+"/"):
                    keys.append(azure_key(rid))
    else:
        finding = raw["finding"]
        ref = identity = finding["name"]
        rule = finding["category"]
        title = finding.get("description") or rule
        level = finding["severity"].lower()
        occurred = finding["eventTime"]
        state = finding.get("state")
        rid = finding["resourceName"]
        resources.append(rid)
        match = re.fullmatch(r"//compute.googleapis.com/projects/([^/]+)/zones/([^/]+)/instances/([^/]+)",rid)
        project = url.path.split("/")[-1]
        resource = raw.get("resource") or {}
        project_ref = (resource.get("project") or resource.get("gcpMetadata",{}).get("project") or "")
        project_ref = project_ref.removeprefix("//cloudresourcemanager.googleapis.com/")
        if not project_ref and ref.startswith("projects/"):
            project_ref = "/".join(ref.split("/")[:2])
        numeric = match and match[1].isdigit() and (
            project_ref=="projects/"+match[1] or ref.startswith("projects/"+match[1]+"/"))
        if match and (match[1]==project or numeric):
            # Project-scoped SCC may return a project number instead of the configured project ID.
            keys.append(gcp_key(project,match[2],match[3]))
        elif not match:
            keys.append(resource_inventory.gcp_key(project,rid,project_ref))
    identifier = sha256(identity.encode()).hexdigest()
    event = Incoming(event_id=identifier, title=title[:256], rule=rule[:96],
                     severity="info" if level in ("informational","information") else level,confidence=0)
    evidence = {"cloud_finding":ref,"resource_ids":resources,"cloud_keys":sorted(set(filter(None,keys))),
                "provider_status":state,"confidence_reported":False}
    return event, evidence, occurred


def reconcile(db):
    # Also revisit older findings when inventory arrives later or duplicate resources appear.
    db.flush()
    index = defaultdict(set)
    for asset_id,software in db.query(Asset.id,Asset.software).filter(Asset.id.like("inv-%")):
        for key in (software or {}).get("cloud_keys",[]):
            index[key].add(asset_id)
    for aid,name,metadata in db.query(Asset.id,Asset.hostname,Asset.software).filter(
            Asset.id.like("gcp-vm-%"),Asset.asset_type=="GCP Compute VM"):
        if metadata and metadata.get("project") and metadata.get("zone"):
            for vm in (name,metadata.get("instance_id")):
                if vm:
                    index[gcp_key(metadata["project"],metadata["zone"],vm)].add(aid)
    prior = set(db.query(CloudLink.alert_id,CloudLink.asset_id).all())
    wanted = set()
    for alert in db.query(Alert).filter(Alert.id.like("EXT-%"),Alert.evidence["cloud_finding"].as_string().is_not(None)):
        keys = alert.evidence["cloud_keys"]
        matches = sorted({next(iter(index[k])) for k in keys if len(index[k])==1})
        wanted.update((alert.id,aid) for aid in matches)
        alert.asset_id = matches[0] if matches else None
        status = "Matched" if matches else "Ambiguous" if any(index[k] for k in keys) else "Unmatched"
        if alert.evidence.get("asset_match")!=status:
            alert.evidence = {**alert.evidence,"asset_match":status}
    for alert,asset in prior-wanted:
        db.query(CloudLink).filter_by(alert_id=alert,asset_id=asset).delete()
    db.add_all(CloudLink(alert_id=a,asset_id=b) for a,b in wanted-prior)
