"""Aggregate authorization and firewall outcomes. Never store request bodies or raw logs."""
from collections import Counter
from datetime import timedelta, timezone
import json

from sqlalchemy import JSON
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base, utcnow
from .connection_http import ConnectionFailure

PROVIDERS = [
    dict(id="aws_logs", category="Cloud access", label="AWS CloudWatch Logs", auth=["AWS Signature V4"],
         hint="CloudTrail JSON or default VPC Flow Logs. Grant logs:FilterLogEvents on one log group per connection."),
    dict(id="azure_logs", category="Cloud access", label="Azure Monitor Logs", auth=["Microsoft OAuth","Bearer"],
         hint="Log Analytics workspace ID. Grant query access to AzureActivity or AZFWNetworkRule."),
    dict(id="gcp_logs", category="Cloud access", label="Google Cloud Logging", auth=["Service account","Bearer"],
         hint="Project audit and firewall logs. Grant logging.logEntries.list and private log access where needed."),
]
LABELS = {p["id"]:p["label"] for p in PROVIDERS}


class Snapshot(Base):
    __tablename__ = "cloud_access_snapshots"
    source: Mapped[str] = mapped_column(primary_key=True)
    counts: Mapped[dict] = mapped_column(JSON)


def aws_outcome(message):
    if message.lstrip().startswith("{"):
        try:
            event = json.loads(message)
        except json.JSONDecodeError:
            return "unclassified"
        if event.get("eventSource") and event.get("eventName") and event.get("userIdentity"):
            code = event.get("errorCode")
            if code in ("AccessDenied","AccessDeniedException","UnauthorizedOperation","Client.UnauthorizedOperation"):
                return "iam_denied"
            if not code and not event.get("errorMessage") and event.get("eventType")=="AwsApiCall":
                return "iam_success"
    fields = message.split()
    if len(fields)==14 and fields[0]=="2" and fields[-1]=="OK":
        return {"ACCEPT":"network_allowed","REJECT":"network_denied"}.get(fields[-2],"unclassified")
    return "unclassified"


def google_outcome(entry):
    payload = entry.get("protoPayload") or {}
    if payload.get("@type")=="type.googleapis.com/google.cloud.audit.AuditLog":
        code = (payload.get("status") or {}).get("code",0)
        if code==7:
            return "iam_denied"
        checks = payload.get("authorizationInfo") or []
        if code==0 and checks and all(c.get("granted") is True for c in checks):
            return "iam_success"
    if entry.get("logName","").endswith("/logs/compute.googleapis.com%2Ffirewall"):
        return {"ALLOWED":"network_allowed","DENIED":"network_denied"}.get(
            (entry.get("jsonPayload") or {}).get("disposition"),"unclassified")
    return "unclassified"


AZURE_QUERY = """
union isfuzzy=true
(AzureActivity | project TimeGenerated, decision=case(ActivitySubstatusValue in~ ('Forbidden','403'),'iam_denied',
 ActivityStatusValue =~ 'Success' and isnotempty(Authorization_d.action),'iam_success','unclassified')),
(AZFWNetworkRule | project TimeGenerated, decision=case(Action =~ 'Allow','network_allowed',
 Action =~ 'Deny','network_denied','unclassified'))
| summarize total=count() by decision
"""


def download(config, request):
    end = utcnow().replace(tzinfo=timezone.utc)
    start = end-timedelta(hours=1)
    if config.provider=="azure_logs":
        page = request("POST","/query",json={"query":AZURE_QUERY,"timespan":"PT1H"})
        if page.get("error"):
            raise ConnectionFailure("Azure Monitor returned partial results. Check log table access.")
        result = {}
        for decision, count in page["tables"][0]["rows"]:
            if decision not in ("network_allowed","network_denied","iam_success","iam_denied","unclassified") or type(count)!=int or count<0:
                raise ValueError("Unexpected count")
            result[decision]=count
        return result
    counts = Counter()
    token = None
    aws = config.provider=="aws_logs"
    for _ in range(60):
        if aws:
            body = {"logGroupName":config.url.split("/")[-1].replace("~","/"), "limit":1000,
                    "startTime":int(start.timestamp()*1000),"endTime":int(end.timestamp()*1000)}
            if token:
                body["nextToken"]=token
            page = request("POST","/",body)
            counts.update(aws_outcome(row["message"]) for row in page["events"])
            token = page.get("nextToken")
        else:
            query = (f'timestamp >= "{start.isoformat()}" AND timestamp < "{end.isoformat()}" AND '
                     '(protoPayload."@type"="type.googleapis.com/google.cloud.audit.AuditLog" OR log_id("compute.googleapis.com/firewall"))')
            body = {"resourceNames":["projects/"+config.url.split("/")[-1]],"filter":query,"pageSize":500}
            if token:
                body["pageToken"]=token
            page = request("POST","/v2/entries:list",json=body)
            counts.update(google_outcome(entry) for entry in page.get("entries",[]))
            token = page.get("nextPageToken")
        if not token:
            return dict(counts)
    raise ConnectionFailure("Access log query exceeds 60 pages. Narrow the logging scope.")


def summary(db, source_model, now):
    sources = db.query(source_model,Snapshot).outerjoin(Snapshot,Snapshot.source==source_model.id).filter(
        source_model.provider.in_(LABELS)).order_by(source_model.name)
    return [dict(name=s.name, provider=LABELS[s.provider], observed=s.last_success.isoformat()+"Z" if s.last_success else None, counts=data.counts if data else {},
                 state="Failed" if s.error else "Paused" if not s.enabled else "Pending" if not data or not s.last_success
                 else "Stale" if now-s.last_success>timedelta(minutes=s.interval+5) else "Synced") for s,data in sources]
