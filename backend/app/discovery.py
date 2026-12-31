"""Observation-only inventory adapters. No commands or requests to discovered assets."""
import json
from types import SimpleNamespace
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from typing import Annotated

from .aws_schema import SERVICES
from . import cloud_graph, resource_inventory, inventory_feeds
from .connection_http import ConnectionFailure
from .access import digest
from .db import Asset, Base, Dependency
from sqlalchemy import JSON
from sqlalchemy.orm import Mapped, mapped_column

AWS = {"aws_config_"+service.lower(): service for service in SERVICES}
LIMIT = 5000
PROVIDERS = [
    dict(id="mapped_inventory", label="Custom inventory API", category="Inventory API",
         auth=["Bearer","X-API-Key"], hint="Full HTTPS collection URL. Map a complete list of assets using field paths."),
    dict(id="scim_users", label="SCIM 2.0 users", category="SaaS", auth=["Bearer"],
         hint="SCIM base URL. Requires read-only access to Users."),
    dict(id="scim_groups", label="SCIM 2.0 groups", category="SaaS", auth=["Bearer"],
         hint="SCIM base URL. Requires read-only access to Groups."),
    dict(id="endpoint_inventory", label="Prometheus node exporter", category="Endpoint",auth=["Bearer","Basic"],
         hint="Prometheus base URL with access to node_uname_info from enrolled machines."),
    dict(id="passive_inventory", label="Kubernetes node metrics",category="Passive",auth=["Bearer","Basic"],
         hint="Prometheus base URL with kube_node_info records from kube-state-metrics."),
    *[dict(id=k,label="AWS · "+v,category="AWS inventory",auth=["AWS Signature V4"],
           hint=f"Regional AWS Config endpoint. Grant config:SelectResourceConfig for recorded {v} resources.")
      for k,v in AWS.items()]
]
IDS = {p["id"] for p in PROVIDERS}

Path = Annotated[str,StringConstraints(pattern=r"^([A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){0,7})?$", max_length=120)]


class Mapping(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    rows: Path = "assets"
    external_id: Path = Field(min_length=1)
    hostname: Path = Field(min_length=1)
    kind: Path = ""
    owner: Path = ""
    os: Path = ""
    ip: Path = ""
    depends_on: Path = ""
    namespace: str = Field(default="", pattern="^[a-z0-9_-]{0,48}$")


class Spec(Base):
    __tablename__ = "inventory_mappings"
    source: Mapped[str] = mapped_column(primary_key=True)
    fields: Mapped[dict] = mapped_column(JSON)


class Membership(Base):
    __tablename__ = "inventory_memberships"
    source: Mapped[str] = mapped_column(primary_key=True)
    asset: Mapped[str] = mapped_column(primary_key=True,index=True)
    label: Mapped[str]


def select(row,path):
    for part in path.split(".") if path else ():
        if not isinstance(row,dict):
            return None
        row = row.get(part)
    return row


def identifier(value):
    if type(value) not in (str,int) or not str(value).strip() or len(str(value))>255:
        raise ConnectionFailure("An inventory identifier is missing or invalid.")
    return str(value).strip()


def mapped(request, spec):
    payload = request("GET","")
    rows = select(payload,spec.rows)
    if not isinstance(rows,list) or len(rows)>LIMIT:
        raise ConnectionFailure("Map a complete array of up to 5,000 records.")
    if isinstance(payload,dict) and (any(payload.get(k) for k in ("next","nextLink","@odata.nextLink","has_more","hasMore","nextToken"))
                                    or any(k in payload and payload[k]!=len(rows) for k in ("total","totalResults","totalCount"))):
        raise ConnectionFailure("The custom inventory must supply a complete snapshot without pagination.")
    for row in rows:
        name = select(row,spec.hostname)
        kind = select(row,spec.kind) if spec.kind else None
        kind = (kind or "device").strip()
        category = {"switch":"network","gateway":"network","router":"network","firewall":"network",
                    "user":"identity","group":"identity","role":"identity","controller":"ot",
                    "bucket":"cloud","database":"cloud","cloud":"cloud"}.get(kind.casefold(),"server")
        data = dict(hostname=name, external_id=identifier(select(row,spec.external_id)),
                    asset_type=kind, category=category)
        for field in ("ip","owner","os"):
            path = getattr(spec,field)
            if path and select(row,path):
                data[field] = select(row,path)
        deps = select(row,spec.depends_on) if spec.depends_on else []
        if not isinstance(deps,list) or len(deps)>100:
            raise ConnectionFailure("Map dependencies to an array of at most 100 identifiers per asset.")
        yield data, sorted({identifier(i) for i in deps})


def scim(request, user, test):
    index, total = 1, None
    for _ in range(60):
        data = request("GET","/Users" if user else "/Groups",
                       dict(startIndex=index,count=100,attributes="id,userName" if user else "id,displayName"))
        rows = data["Resources"]
        if (type(data["totalResults"]) is not int or not isinstance(rows,list)
                or data.get("startIndex",index)!=index or total not in (None,data["totalResults"])):
            raise ConnectionFailure("Directory changed or returned unexpected paging. Retry.")
        total = data["totalResults"]
        if total>LIMIT or index-1+len(rows)>total:
            raise ConnectionFailure("Limit the SCIM directory to 5,000 entries.")
        for item in rows:
            yield dict(external_id=identifier(item["id"]),category="identity",
                       hostname=item["userName" if user else "displayName"],
                       asset_type="SCIM user" if user else "SCIM group"), []
        index += len(rows)
        if index-1==total or test:
            return
        if not rows:
            break
    raise ConnectionFailure("Directory pagination incomplete.")


def metrics(request, endpoint):
    metric = "node_uname_info" if endpoint else "kube_node_info"
    data = request("GET","/api/v1/query",{"query":metric})
    if data["status"]!="success" or data.get("warnings") or data["data"]["resultType"]!="vector":
        raise ConnectionFailure("Expected a complete Prometheus instant vector.")
    for sample in data["data"]["result"]:
        labels = sample["metric"]
        name = labels["nodename" if endpoint else "node"]
        identity = [labels.get("cluster",""),labels.get("job",""), labels["instance"] if endpoint else name]
        yield dict(external_id=digest(json.dumps(identity)), hostname=name,
                   asset_type="Endpoint" if endpoint else "Kubernetes node",
                   os=labels.get("sysname" if endpoint else "os_image") or None), []


def regional(request, service, test):
    types = ["AWS::"+service+"::"+kind for kind in SERVICES[service]]
    for i in range(0,len(types),12):
        selected = types[i:i+12]
        query = dict(Expression="SELECT accountId, awsRegion, resourceType, resourceId, resourceName, arn, relationships "
                     + "WHERE resourceType IN ("+", ".join(map(repr,selected))+")", Limit=1 if test else 100)
        for _ in range(60):
            page = request("POST","/",query)
            for raw in page["Results"]:
                row = json.loads(raw)
                if row["resourceType"] not in selected:
                    raise ConnectionFailure("AWS Config returned a resource outside this profile.")
                account, region, rid = row["accountId"], row["awsRegion"], identifier(row["resourceId"])
                if len(account)!=12 or not account.isdigit() or not region:
                    raise ConnectionFailure("Missing AWS account or region.")
                key = resource_inventory.aws_key(account,row.get("arn") or "")
                alias = f"config:{account}:{region}:{row['resourceType']}:{rid}"
                facts = cloud_graph.facts(SimpleNamespace(provider="aws_assets"),
                    {k:row[k] for k in ("resourceId","accountId","awsRegion","relationships","resourceType") if k in row})
                yield dict(external_id=digest(key or alias), hostname=row.get("resourceName") or rid,
                           category="identity" if service=="IAM" else "cloud", zone=region, vendor="AWS",
                           asset_type=service+" "+row["resourceType"].split("::")[-1],
                           _cloud_facts=facts,_cloud_keys=[key] if key else []), []
            if test:
                return
            if not page.get("NextToken"):
                break
            query["NextToken"]=page["NextToken"]
        else:
            raise ConnectionFailure("Incomplete AWS Config result. Reduce the source scope.")


def collect(config, request, test):
    kind = config.provider
    if kind in AWS:
        stream = regional(request,AWS[kind],test)
    elif kind=="mapped_inventory":
        stream = mapped(request,config.mapping)
    elif kind.startswith("scim_"):
        stream = scim(request,kind=="scim_users",test)
    else:
        stream = metrics(request,kind=="endpoint_inventory")
    values = {}
    for row, links in stream:
        facts = {k:row.pop(k) for k in list(row) if k.startswith("_")}
        key, record = next(iter(inventory_feeds.records("Generic",[row]).items()))
        if key in values or len(values)>=LIMIT:
            raise ConnectionFailure("Duplicate identifiers or more than 5,000 assets. Narrow this source.")
        values[key] = {**record,**facts,"_links":links}
    if any(ref not in values or key==ref for key,v in values.items() for ref in v["_links"]):
        raise ConnectionFailure("A dependency refers to itself or an asset outside the snapshot.")
    if sum(len(v["_links"]) for v in values.values())>20000:
        raise ConnectionFailure("Reduce the scope to 20,000 dependency records.")
    return values


def apply(db, source, rows, now, label):
    """Replace only the requesting source's assertions within the sync transaction."""
    namespace = ""
    if rows and source.provider=="mapped_inventory":
        namespace = db.get(Spec,source.id).fields["namespace"]
    domain = "shared/"+namespace if namespace else "source/"+source.id
    if source.provider in AWS:
        domain = "aws-config"
    ids = {k:"inv-"+digest(domain+":"+k) for k in rows}
    old = {r.asset for r in db.query(Membership).filter_by(source=source.id)}
    db.query(Membership).filter_by(source=source.id).delete()
    db.query(Dependency).filter(Dependency.meta["inventory_source"].as_string()==source.id).delete(
        synchronize_session=False)
    touched = list(old | set(ids.values()))
    assets, labels = {}, {}
    for pos in range(0,len(touched),400):
        batch = touched[pos:pos+400]
        assets.update({a.id:a for a in db.query(Asset).filter(Asset.id.in_(batch))})
        for other in db.query(Membership).filter(Membership.asset.in_(batch)):
            labels.setdefault(other.asset,[]).append(other.label)
    for aid in old - set(ids.values()):
        if aid in assets:
            a=assets[aid]
            a.discovery_sources=sorted(labels.get(aid,[]))
            if not a.discovery_sources:
                a.software={k:v for k,v in a.software.items() if k not in ("cloud_facts","cloud_keys")}
                if a.status=="discovered":
                    a.status="stale"
    title=label+" · "+source.name
    edges=[]
    for external, values in rows.items():
        aid=ids[external]
        a=assets.get(aid)
        if not a:
            a=Asset(id=aid,first_seen=now,managed=False,status="discovered",zone="unknown")
            db.add(a)
        elif a.status=="stale":
            a.status="discovered"
        if labels.get(aid) and a.hostname.casefold()!=values["hostname"].casefold():
            raise ConnectionFailure("Shared identifier has conflicting names. Verify the namespace.")
        for field, value in values.items():
            if not field.startswith("_"):
                setattr(a,field,value)
        if not labels.get(aid):
            for field in ("ip","owner","os"):
                if field not in values:
                    setattr(a,field,None)
        a.discovery_sources=sorted([*labels.get(aid,[]),title])
        a.last_seen=now
        a.software={**(a.software or {}),"inventory_fingerprint":digest(domain+":"+external)}
        if "_cloud_facts" in values:
            a.software.update(cloud_facts=values["_cloud_facts"],cloud_keys=values["_cloud_keys"])
        db.add(Membership(source=source.id,asset=aid,label=title))
        edges.extend(Dependency(source=aid,target=ids[target],relation="depends_on",discovered=True,
                                meta={"inventory_source":source.id}) for target in values["_links"])
    db.flush()
    db.add_all(edges)
    db.flush()
