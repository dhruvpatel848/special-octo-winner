"""Inbound SCIM 2.0 for one OIDC issuer and client per workspace."""
import asyncio
import json
import re
import secrets
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import ForeignKey, JSON, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from . import oidc
from .access import BrowserSession, access, digest
from .db import Base, AuditEvent, session_scope, utcnow
from .events import bus

router = APIRouter()
BASE = "/api/scim/v2"
ADMIN = "/api/integrations/scim"
CORE = "urn:ietf:params:scim:schemas:core:2.0:"
MSG = "urn:ietf:params:scim:api:messages:2.0:"
MEDIA = "application/scim+json"


class Directory(Base):
    __tablename__ = "scim_directory"
    id: Mapped[int] = mapped_column(primary_key=True)
    client: Mapped[str]
    token_hash: Mapped[str | None]
    revision: Mapped[int]
    received: Mapped[datetime | None]


class Resource(Base):
    __tablename__ = "scim_resources"
    __table_args__ = (UniqueConstraint("kind","lookup"), UniqueConstraint("kind","external"))
    id: Mapped[str] = mapped_column(primary_key=True)
    kind: Mapped[str]
    lookup: Mapped[str]
    external: Mapped[str | None]
    attrs: Mapped[dict] = mapped_column(JSON)
    version: Mapped[int]
    created: Mapped[datetime]
    modified: Mapped[datetime]


class Member(Base):
    __tablename__ = "scim_members"
    group_id: Mapped[str] = mapped_column(ForeignKey("scim_resources.id",ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("scim_resources.id",ondelete="CASCADE"), primary_key=True,index=True)


def binding(provider):
    return digest(json.dumps([provider.settings["issuer"],provider.settings["client_id"]]))


def effective(provider, names):
    roles={provider.settings["groups"][name] for name in names if name in provider.settings["groups"]}
    return roles.pop() if len(roles)==1 else None


def check_login(db, provider, subject, role):
    directory=db.get(Directory,1)
    if not directory:
        return
    oidc.require(directory.token_hash and directory.client==binding(provider))
    user=db.query(Resource).filter_by(kind="Users",external=subject).first()
    oidc.require(user and user.attrs["active"])
    groups=db.query(Resource).join(Member,Member.group_id==Resource.id).filter(Member.user_id==user.id)
    names={g.attrs["displayName"]:g.id for g in groups}
    oidc.require(effective(provider,names)==role)
    return names


def revoke(db,subjects=None):
    grants=db.query(oidc.Grant)
    keys=[g.key for g in grants if subjects is None or g.subject in subjects]
    for i in range(0,len(keys),400):
        part=keys[i:i+400]
        db.query(BrowserSession).filter(BrowserSession.digest.in_(part)).delete(synchronize_session=False)
        db.query(oidc.Grant).filter(oidc.Grant.key.in_(part)).delete(synchronize_session=False)
    return len(keys)


@router.get(ADMIN)
def status(request:Request, offset:int=0, search:str="", kind:Literal["Users","Groups"]="Users"):
    oidc.local_admin(request)
    with session_scope() as db:
        d=db.get(Directory,1)
        p=db.get(oidc.Provider,1)
        result=dict(endpoint=access.origin+BASE,configured=bool(d),enabled=bool(d and d.token_hash),
                    ready=bool(p and p.active),revision=d.revision if d else 0,
                    received=d.received.isoformat()+"Z" if d and d.received else None)
        if not d:
            return result
        users=db.query(Resource).filter_by(kind="Users")
        groups=db.query(Resource).filter_by(kind="Groups")
        query=db.query(Resource).filter_by(kind=kind)
        if search:
            query=query.filter(Resource.lookup.contains(search.casefold(),autoescape=True))
        rows=[]
        for row in query.order_by(Resource.lookup).offset(max(0,offset)).limit(20):
            if kind=="Groups":
                name=row.attrs["displayName"]
                role=effective(p,[name])
                count=db.query(Member).filter_by(group_id=row.id).count()
                detail=f"{count} member" if count==1 else f"{count} members"
            else:
                name=row.attrs["userName"]
                names=[g.attrs["displayName"] for g in groups.join(Member,Member.group_id==Resource.id)
                       .filter(Member.user_id==row.id)]
                detail=", ".join(names) or "No groups"
                role=effective(p,names) if row.attrs["active"] else "Inactive"
            rows.append(dict(id=row.id,name=name,detail=detail,role=role or "No unique role"))
        return dict(**result,users=users.count(),groups=groups.count(),total=query.count(),rows=rows)


@router.post(ADMIN+"/{action}")
def manage(action:Literal["enable","rotate","pause","resume","disconnect"],revision:int,request:Request):
    oidc.local_admin(request)
    token=None
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        d=db.get(Directory,1)
        p=db.get(oidc.Provider,1)
        if (d.revision if d else 0)!=revision or bool(d)==(action=="enable"):
            raise HTTPException(409,"Directory changed. Refresh settings.")
        if action=="disconnect":
            if p and p.active:
                raise HTTPException(409,"Disable SSO before disconnecting the directory.")
            db.query(Member).delete()
            db.query(Resource).delete()
            db.delete(d)
        else:
            if action!="pause" and not (p and p.active):
                raise HTTPException(409,"Enable SSO first.")
            if not d:
                d=Directory(id=1,client=binding(p))
                db.add(d)
            if (action=="rotate" and not d.token_hash) or (action=="resume" and d.token_hash):
                raise HTTPException(409,"Refresh the directory status.")
            if action!="pause":
                token="scim_"+secrets.token_urlsafe(40)
            d.token_hash=digest(token) if token else None
            d.revision=revision+1
        ended=0 if action=="rotate" else revoke(db)
        db.add(AuditEvent(kind="access",agent=request.state.principal,message="SCIM "+action,
                          data={"sessions_revoked":ended,"revision":revision+1}))
    bus.publish("settings",{"reason":"scim"})
    return {"token":token,"sessions_revoked":ended}


class Problem(Exception):
    def __init__(self,detail,status=400,kind="invalidValue"):
        self.body={"schemas":[MSG+"Error"],"status":str(status),"detail":detail}
        if kind:
            self.body["scimType"]=kind
        self.status=status


def check(condition,detail="Invalid directory resource."):
    if not condition:
        raise Problem(detail)


def respond(body,code=200,headers=None):
    return JSONResponse(body,status_code=code,media_type=MEDIA,headers=headers)


def name_field(kind):
    return "userName" if kind=="Users" else "displayName"


def stamp(value):
    return value.isoformat()+"Z"


def etag(row):
    return f'W/"{row.version}"'


def render(db,row,exclude=False):
    location=access.origin+BASE+"/"+row.kind+"/"+row.id
    kind=row.kind[:-1]
    out=dict(row.attrs,id=row.id,schemas=[CORE+kind],
             meta=dict(resourceType=kind,created=stamp(row.created),lastModified=stamp(row.modified),
                       version=etag(row),location=location))
    if row.external is not None:
        out["externalId"]=row.external
    if kind=="Group" and not exclude:
        out["members"]=[{"value":m.user_id} for m in db.query(Member).filter_by(group_id=row.id).order_by(Member.user_id)]
    if kind=="User":
        out["groups"]=[{"value":m.group_id,"type":"direct"} for m in db.query(Member).filter_by(user_id=row.id)]
    return out


def listing(db,kind,params):
    query=db.query(Resource).filter_by(kind=kind)
    if params.get("filter"):
        match=re.fullmatch(r'([a-zA-Z]+)\s+eq\s+("(?:[^"\\]|\\.)*")',params["filter"].strip(),re.I)
        if not match or match[1].lower() not in (name_field(kind).lower(),"externalid","id"):
            raise Problem("Use eq on id, externalId or the resource name.",400,"invalidFilter")
        value=json.loads(match[2])
        field=match[1].lower()
        if field=="externalid":
            query=query.filter_by(external=value)
        elif field=="id":
            query=query.filter_by(id=value)
        else:
            query=query.filter_by(lookup=value.casefold())
    start=max(1,int(params.get("startIndex",1)))
    count=min(200,max(0,int(params.get("count",100))))
    rows=query.order_by(Resource.id).offset(start-1).limit(count)
    records=[render(db,row,"members" in params.get("excludedAttributes","").split(",")) for row in rows]
    return respond(dict(schemas=[MSG+"ListResponse"],Resources=records,startIndex=start,
                        itemsPerPage=len(records),totalResults=query.count()))


def member_ids(values):
    check(isinstance(values,list))
    ids=set()
    for member in values:
        check(isinstance(member,dict) and isinstance(member.get("value"),str) and member.get("type","User")=="User")
        ids.add(member["value"])
    return ids


def patch(kind,body,attrs,members):
    operations=body.get("Operations")
    check(isinstance(operations,list) and 0<len(operations)<=1000)
    for step in operations:
        check(isinstance(step,dict))
        op=str(step.get("op")).lower()
        check(op in ("add","replace","remove"))
        path=step.get("path")
        value=step.get("value")
        if path is None:
            check(isinstance(value,dict) and op!="remove")
            changes=value
        else:
            check(isinstance(path,str))
            changes={path:value}
        for key,val in changes.items():
            single=re.fullmatch(r'members\[value\s+eq\s+"([^"]+)"\]',key,re.I)
            if kind=="Groups" and single and op=="remove":
                members.discard(single[1])
            elif kind=="Groups" and key.lower()=="members":
                if op=="remove":
                    if val is None:
                        members.clear()
                    else:
                        members.difference_update(member_ids(val))
                elif op=="replace":
                    members.clear()
                    members.update(member_ids(val))
                else:
                    members.update(member_ids(val))
            elif key in ("displayName",name_field(kind),"externalId") or (
                    kind=="Users" and key in ("active","name","emails")):
                if op=="remove":
                    check(key in ("name","emails") or key=="displayName" and kind=="Users")
                    attrs.pop(key,None)
                else:
                    attrs[key]=val
            else:
                raise Problem("Unsupported or read-only attribute.",400,"invalidPath")


def normalized(kind,attrs):
    field=name_field(kind)
    name=attrs.get(field)
    check(isinstance(name,str) and 0<len(name)<=256 and name==name.strip())
    external=attrs.get("externalId")
    if kind=="Users" or external is not None:
        check(isinstance(external,str) and 0<len(external)<=255 and external.strip()==external,
              "Provide the immutable OIDC subject as user externalId.")
    fields={field:name}
    if kind=="Users":
        active=attrs.get("active",True)
        if isinstance(active,str) and active.lower() in ("true","false"):
            active=active.lower()=="true"
        check(isinstance(active,bool))
        fields["active"]=active
        if "displayName" in attrs:
            check(isinstance(attrs["displayName"],str) and len(attrs["displayName"])<=256)
            fields["displayName"]=attrs["displayName"]
        if "name" in attrs:
            check(isinstance(attrs["name"],dict))
            fields["name"]={k:v for k,v in attrs["name"].items() if k in ("givenName","familyName","formatted")
                            and isinstance(v,str) and len(v)<=256}
        if "emails" in attrs:
            check(isinstance(attrs["emails"],list) and len(attrs["emails"])<=20)
            fields["emails"]=[]
            for email in attrs["emails"]:
                check(isinstance(email,dict) and isinstance(email.get("value"),str) and len(email["value"])<=320)
                fields["emails"].append({k:v for k,v in email.items() if k in ("value","type","primary")
                                         and isinstance(v,(str,bool))})
    return fields,external

def commit_change(db,row,kind,method,body):
    now=utcnow()
    creating=row is None
    if creating:
        row=Resource(id=secrets.token_hex(16),kind=kind,version=0,created=now,attrs={})
    before=set()
    if kind=="Groups":
        before={m.user_id for m in db.query(Member).filter_by(group_id=row.id)}
    members=before.copy()
    old_name=row.attrs.get("displayName")
    deleting=method=="DELETE"
    if deleting:
        members.clear()
        changed=True
    else:
        check("password" not in body,"SCIM does not accept passwords.")
        if method=="PATCH":
            attrs=dict(row.attrs,externalId=row.external)
            patch(kind,body,attrs,members)
        else:
            attrs=dict(body)
            if not creating:
                attrs.setdefault("externalId",row.external)
                if kind=="Users":
                    attrs.setdefault("active",row.attrs["active"])
            if kind=="Groups":
                members=member_ids(attrs.get("members",[]))
        fields,external=normalized(kind,attrs)
        if not creating and row.external!=external:
            raise Problem("externalId cannot change.",400,"mutability")
        name=fields[name_field(kind)].casefold()
        others=db.query(Resource).filter(Resource.kind==kind,Resource.id!=row.id)
        if others.filter_by(lookup=name).first() or (external and others.filter_by(external=external).first()):
            raise Problem("Resource already exists.",409,"uniqueness")
        changed=creating or row.attrs!=fields or members!=before
        if not changed:
            return row,0,False
        row.attrs,row.lookup,row.external=fields,name,external
        row.version+=1
        row.modified=now
        db.add(row)
        db.flush()
    if kind=="Groups":
        affected=(before|members) if deleting or old_name!=row.attrs["displayName"] else (before^members)
        subjects=set()
        ids=list(affected)
        for i in range(0,len(ids),400):
            part=ids[i:i+400]
            users=db.query(Resource).filter(Resource.kind=="Users",Resource.id.in_(part)).all()
            check(len(users)==len(part),"A referenced user does not exist.")
            subjects.update(u.external for u in users)
        if not deleting:
            removed=list(before-members)
            for i in range(0,len(removed),400):
                db.query(Member).filter(Member.group_id==row.id,Member.user_id.in_(removed[i:i+400])).delete(synchronize_session=False)
            db.add_all(Member(group_id=row.id,user_id=uid) for uid in members-before)
    else:
        subjects={row.external}
        if deleting:
            db.query(Resource).filter(Resource.id.in_(db.query(Member.group_id).filter_by(user_id=row.id))).update(
                {"modified":now,"version":Resource.version+1},synchronize_session=False)
    ended=revoke(db,subjects)
    if deleting:
        db.delete(row)
    db.flush()
    return row,ended,changed


def authorized(db,request):
    scheme,_,token=request.headers.get("authorization","").partition(" ")
    if not access.production or scheme.lower()!="bearer" or not re.fullmatch(r"scim_[A-Za-z0-9_-]{54}",token):
        return False
    directory=db.get(Directory,1)
    if not directory or not directory.token_hash or not secrets.compare_digest(digest(token),directory.token_hash):
        return False
    provider=db.get(oidc.Provider,1)
    return bool(provider and provider.active and binding(provider)==directory.client)


def authenticate(request):
    with session_scope() as db:
        return authorized(db,request)


def discovery(kind,uid):
    def field(name,typ="string",many=False,required=False,mode="readWrite",**extra):
        return dict(name=name,type=typ,multiValued=many,required=required,mutability=mode,
                    returned="default",uniqueness="none",**extra)
    records=[]
    for name in ("User","Group"):
        if kind=="ResourceTypes":
            record={"schemas":[CORE+"ResourceType"],"id":name,"name":name,"endpoint":"/"+name+"s","schema":CORE+name}
        else:
            attrs=[field("displayName",required=name=="Group")]
            if name=="User":
                attrs.extend([field("userName",required=True),field("active","boolean"),
                              field("name","complex",subAttributes=[field(x) for x in ("givenName","familyName","formatted")]),
                              field("emails","complex",True,subAttributes=[field("value"),field("type"),field("primary","boolean")]),
                              field("groups","complex",True,mode="readOnly",subAttributes=[field("value"),field("type")])])
            else:
                attrs.append(field("members","complex",True,subAttributes=[field("value",required=True)]))
            record={"schemas":[CORE+"Schema"],"id":CORE+name,"name":name,"attributes":attrs}
        if record["id"]==uid:
            return respond(record)
        records.append(record)
    if uid:
        raise Problem("Resource not found.",404,None)
    return respond(dict(schemas=[MSG+"ListResponse"],Resources=records,totalResults=len(records),
                        itemsPerPage=len(records),startIndex=1))


def process(request,kind,uid,raw):
    method=request.method
    with session_scope() as db:
        if method!="GET":
            db.execute(text("BEGIN IMMEDIATE"))
        if not authorized(db,request):
            raise Problem("SCIM credentials required.",401,None)
        directory=db.get(Directory,1)
        if method=="GET" and kind in ("Schemas","ResourceTypes"):
            return discovery(kind,uid)
        if kind=="ServiceProviderConfig" and method=="GET" and not uid:
            return respond(dict(schemas=[CORE+kind],patch={"supported":True},bulk={"supported":False},
                filter={"supported":True,"maxResults":200},etag={"supported":True},sort={"supported":False},
                changePassword={"supported":False},authenticationSchemes=[dict(type="oauthbearertoken",
                name="Bearer",description="Workspace provisioning credential")]))
        if kind not in ("Users","Groups"):
            raise Problem("Unknown resource.",404,None)
        row=db.get(Resource,uid) if uid else None
        if uid and (not row or row.kind!=kind):
            raise Problem("Resource not found.",404,None)
        if method=="GET":
            if not row:
                return listing(db,kind,request.query_params)
            return respond(render(db,row),headers={"ETag":etag(row)})
        if bool(uid)==(method=="POST"):
            raise Problem("Unsupported method.",405,None)
        if row and request.headers.get("if-match","*") not in ("*",etag(row)):
            raise Problem("Resource changed. Read the current version.",412,None)
        body=json.loads(raw) if method!="DELETE" else {}
        check(isinstance(body,dict))
        row,ended,changed=commit_change(db,row,kind,method,body)
        directory.received=utcnow()
        db.add(AuditEvent(kind="access",agent="scim",message=f"SCIM {method} {kind}",
                          data={"resource":row.id,"revision":row.version,"sessions_revoked":ended,"changed":changed}))
        if method=="DELETE":
            response=Response(status_code=204)
        else:
            data=render(db,row)
            response=respond(data,201 if method=="POST" else 200,{"Location":data["meta"]["location"],"ETag":etag(row)})
    if changed:
        bus.publish("settings",{"reason":"scim"})
    return response


@router.api_route(BASE+"/{kind}",methods=["GET","POST"])
@router.api_route(BASE+"/{kind}/{uid}",methods=["GET","PUT","PATCH","DELETE"])
async def resource(request:Request,kind:str,uid:str|None=None):
    try:
        raw=bytearray()
        async for chunk in request.stream():
            if len(raw)+len(chunk)>1048576:
                raise Problem("Request too large.",413,"tooLarge")
            raw.extend(chunk)
        return await asyncio.to_thread(process,request,kind,request.path_params.get("uid"),raw)
    except Problem as error:
        return respond(error.body,error.status,{"WWW-Authenticate":"Bearer"} if error.status==401 else None)
    except (ValueError,OverflowError,RecursionError):
        return respond(Problem("Invalid request format.",400,"invalidSyntax").body,400)
