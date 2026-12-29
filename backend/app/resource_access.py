"""Per-view asset grants. Restricted sessions use explicit projections and review-only actions."""
import json

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import JSON, text, or_
from sqlalchemy.orm import Mapped, mapped_column

from . import oidc, scim
from .access import WorkspaceUser, access, digest
from .cloud_findings import CloudLink
from .db import Alert, Asset, AuditEvent, Base, Dependency, session_scope
from .events import bus

router = APIRouter()
ADMIN = "/api/integrations/resource-access"
VIEWS = ("assets","detections","graph","reports","remediation","approvals")


class Policy(Base):
    __tablename__ = "resource_access"
    id: Mapped[int] = mapped_column(primary_key=True)
    revision: Mapped[int]
    rules: Mapped[dict] = mapped_column(JSON)


class Views(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assets: set[str] = Field(max_length=5000)
    detections: set[str] = Field(max_length=5000)
    graph: set[str] = Field(max_length=5000)
    reports: set[str] = Field(max_length=5000)
    remediation: set[str] = Field(default_factory=set,max_length=5000)
    approvals: set[str] = Field(default_factory=set,max_length=5000)


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=0)
    target: str = Field(min_length=1,max_length=512)
    views: Views | None


def targets(db):
    users={u.principal:u.role for u in access.users.values() if not access.passwords}
    users.update({m.principal:m.role for m in db.query(WorkspaceUser)})
    result={"user:"+name:name+" · "+role for name,role in users.items()
            if role in ("viewer","operator","approver")}
    p=db.get(oidc.Provider,1)
    if p and p.active:
        def add(subject,label):
            principal="oidc:"+digest(json.dumps([p.settings["issuer"],subject]))
            result["user:"+principal]=label+" · SSO"
        for grant in db.query(oidc.Grant):
            add(grant.subject,grant.subject)
        for row in db.query(scim.Resource).filter_by(kind="Users"):
            add(row.external,row.attrs["userName"])
        for group in db.query(scim.Resource).filter_by(kind="Groups"):
            result["group:directory:"+group.id]=group.attrs["displayName"]+" · Directory group"
        for name in p.settings["groups"]:
            result["group:"+scim.binding(p)+":"+name]=name+" · SSO group"
    return result


def resolve(user,db=None):
    if not access.production or not user or user.role in ("inventory","ingest"):
        return None
    if db is None:
        with session_scope() as session:
            return resolve(user,session)
    policy=db.get(Policy,1)
    if not policy:
        return None
    rules=policy.rules
    direct=rules.get("user:"+user.principal)
    grouped=user.principal.startswith("oidc:") and any(k.startswith("group:") for k in rules)
    if not grouped and direct is None:
        return None
    grants=[]
    if grouped:
        p=db.get(oidc.Provider,1)
        if p and p.active:
            prefix="group:"+scim.binding(p)+":"
            keys=[prefix+g for g in user.groups]+["group:directory:"+g for g in user.directory_groups]
            grants=[rules[key] for key in keys if key in rules]
    result={}
    for view in VIEWS:
        ids=set().union(*(g.get(view,[]) for g in grants))
        if direct is not None:
            ids=ids.intersection(direct.get(view,[])) if grouped else set(direct.get(view,[]))
        result[view]=ids
    if user.role not in ("admin","operator"):
        result["remediation"].clear()
    if user.role not in ("admin","approver"):
        result["approvals"].clear()
    return policy.revision,result



def describe(scope):
    if scope is None:
        return None
    revision,views=scope
    return {"revision":revision,"views":[key for key,ids in views.items() if ids]}


@router.get(ADMIN)
def catalog(request:Request):
    oidc.local_admin(request)
    with session_scope() as db:
        policy=db.get(Policy,1)
        return dict(revision=policy.revision if policy else 0,rules={k:{v:r.get(v,[]) for v in VIEWS} for k,r in policy.rules.items()} if policy else {},
                    targets=targets(db),assets=[dict(id=i,name=n) for i,n in
                    db.query(Asset.id,Asset.hostname).filter(Asset.known.is_(True)).order_by(Asset.hostname)])


@router.post(ADMIN)
def save(body:Change,request:Request):
    oidc.local_admin(request)
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        policy=db.get(Policy,1)
        if (policy.revision if policy else 0)!=body.revision:
            raise HTTPException(409,"Resource permissions changed. Reload before editing.")
        rules=dict(policy.rules) if policy else {}
        previous=rules.get(body.target)
        if body.views is None:
            if previous is None:
                raise HTTPException(404,"Rule no longer exists.")
            del rules[body.target]
        else:
            if body.target not in targets(db):
                raise HTTPException(422,"Select a current user or group.")
            ids=set().union(*(getattr(body.views,k) for k in VIEWS))
            known={i for i, in db.query(Asset.id).filter(Asset.known.is_(True))}
            if not ids.issubset(known):
                raise HTTPException(422,"Some assets are no longer available. Refresh and try again.")
            rules[body.target]={k:sorted(getattr(body.views,k)) for k in VIEWS}
        db.merge(Policy(id=1,rules=rules,revision=body.revision+1))
        db.add(AuditEvent(kind="access",agent=request.state.principal,message="Resource permissions changed",
                          data=dict(target=body.target,revision=body.revision+1,before=previous,after=rules.get(body.target))))
    bus.publish("settings",{"reason":"permissions"})
    return {"revision":body.revision+1}


def limited_response(scope,path,method):
    """Default deny includes raw evidence, global summaries, mutations and mission exports."""
    if scope is None or path in ("/api/session","/readyz","/healthz") or path.startswith("/api/auth/"):
        return None
    # The handlers recheck the specific plan and role under the review transaction.
    submit=scope[1]["remediation"]
    decide=scope[1]["approvals"]
    if path == "/api/soc/workbench" and scope[1]["detections"] and scope[1]["assets"]:
        return None
    if (submit or decide) and (path == "/api/enforcement" or path.startswith("/api/enforcement/")):
        return None  # The console checks each named actor and asset again at dispatch.
    if method=="GET" and (
        (submit and path in ("/api/fix-reviews/preview","/api/fix-reviews/recommendations")) or
        ((submit or decide) and path in ("/api/fix-reviews","/api/fix-reviews/workspace")) or
        (decide and path=="/api/approvals")
    ):
        return None
    if method=="POST" and ((submit and path=="/api/fix-reviews") or
                           (decide and path.startswith("/api/approvals/FIX-") and path.count("/")==3)):
        return None
    headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}
    def reply(value,status=200):
        return JSONResponse(value,status_code=status,headers=headers)
    routes={"/api/assets":"assets","/api/alerts":"detections","/api/graph":"graph",
            "/api/reports/incidents":"reports"}
    detail=path.startswith("/api/assets/")
    view="assets" if detail else routes.get(path)
    allowed=scope[1].get(view)
    if method!="GET" or not allowed:
        return reply({"detail":"Outside your resource permissions."},403)
    with session_scope() as db:
        rows=db.query(Asset).filter(Asset.known.is_(True),Asset.id.in_(allowed))
        if detail:
            rows=rows.filter(Asset.id==path[len("/api/assets/"):])
        nodes={a.id:{k:getattr(a,k) for k in ("id","hostname","asset_type","criticality","status","environment")}
               for a in rows.order_by(Asset.hostname)}
        if detail:
            if not nodes:
                return reply({"detail":"Asset unavailable."},404)
            return reply(next(iter(nodes.values())))
        if view=="assets":
            return reply(list(nodes.values()))
        ids=list(nodes)
        if view=="graph":
            edges=[dict(source=d.source,target=d.target,relation=d.relation) for d in
                   db.query(Dependency).filter(Dependency.source.in_(ids),Dependency.target.in_(ids))]
            # Resolve aliases against the complete inventory before applying the boundary.
            # A hidden duplicate must never make an ambiguous reference look unique.
            from .cloud_graph import project
            inventory=[{"id":i,"software":dict(sw)} for i,sw in db.query(Asset.id,Asset.software)
                       .filter(Asset.known.is_(True)) if (sw or {}).get("cloud_facts")]
            cloud,_=project(inventory)
            edges.extend({k:e[k] for k in ("source","target","relation")} for e in cloud
                         if e["source"] in nodes and e["target"] in nodes)
            return reply({"nodes":list(nodes.values()),"edges":edges})
        # Exclude alerts shared with any hidden asset, even if the primary asset is allowed.
        linked=db.query(CloudLink.alert_id).filter(CloudLink.asset_id.in_(ids))
        hidden=db.query(CloudLink.alert_id).filter(~CloudLink.asset_id.in_(ids))
        query=db.query(Alert).filter(or_(Alert.asset_id.in_(ids),Alert.id.in_(linked)),
                 or_(Alert.asset_id.is_(None),Alert.asset_id.in_(ids)),~Alert.id.in_(hidden))
        links={}
        for alert,asset in db.query(CloudLink.alert_id,CloudLink.asset_id).filter(CloudLink.asset_id.in_(ids)):
            links.setdefault(alert,set()).add(asset)
        results=[]
        for a in query.order_by(Alert.ts.desc()):
            assets=links.get(a.id,set())
            if a.asset_id:
                assets.add(a.asset_id)
            results.append(dict(id=a.id,ts=a.ts.isoformat()+"Z",title=a.title,severity=a.severity,
                                status=a.status,assets=[nodes[i]["hostname"] for i in sorted(assets)]))
        return reply(results)
