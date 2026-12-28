"""Confidential OIDC client. One trusted issuer per isolated workspace."""
import asyncio
import logging
import base64
import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Literal
from urllib.parse import quote_plus, urlencode, urlsplit

import jwt
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import JSON, ForeignKey, text
from sqlalchemy.orm import Mapped, mapped_column

from . import connection_http as http
from .access import BrowserSession, TTL, User, access, digest
from .connections import cipher
from .db import AuditEvent, Base, session_scope, utcnow
from .events import bus

router = APIRouter()
ADMIN = "/api/integrations/oidc"
CALLBACK = "/api/auth/oidc/callback"
CHECK_SECONDS = 60


class Provider(Base):
    __tablename__ = "oidc_provider"
    id: Mapped[int] = mapped_column(primary_key=True)
    revision: Mapped[int]
    active: Mapped[bool]
    settings: Mapped[dict] = mapped_column(JSON)
    secret: Mapped[str]


class Grant(Base):
    __tablename__ = "oidc_grants"
    key: Mapped[str] = mapped_column(primary_key=True)
    revision: Mapped[int]
    token: Mapped[str]
    role: Mapped[str]
    subject: Mapped[str]
    checked: Mapped[datetime]


class Membership(Base):
    __tablename__ = "oidc_memberships"
    key: Mapped[str] = mapped_column(ForeignKey("oidc_grants.key",ondelete="CASCADE"),primary_key=True)
    names: Mapped[list] = mapped_column(JSON)


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    revision: int = Field(ge=0)
    issuer: str = Field(max_length=512)
    client_id: str = Field(min_length=1, max_length=256)
    secret: SecretStr = Field(default=SecretStr(""), max_length=4096)
    claim: str = Field(min_length=1,max_length=128)
    scope: str = Field(pattern=r"^openid(?: [A-Za-z0-9._:/-]+)*$", max_length=256)
    groups: dict[str, Literal["viewer","operator","approver","admin"]] = Field(min_length=1,max_length=100)


def require(condition):
    if not condition:
        raise ValueError("Invalid provider response")


def enabled():
    if not access.production:
        return False
    with session_scope() as db:
        provider = db.get(Provider,1)
        return bool(provider and provider.active)


def local_admin(request):
    if not access.production or request.state.user.role!="admin" or request.state.user.principal.startswith("oidc:"):
        raise HTTPException(403,"Use a local administrator account to manage single sign-on.")


def public(db):
    p = db.get(Provider,1)
    result = {"revision":p.revision if p else 0, "enabled":bool(p and p.active),
              "callback":access.origin+CALLBACK, "check_seconds":CHECK_SECONDS}
    if p:
        result.update({k:p.settings[k] for k in ("issuer","client_id","claim","scope","groups")})
    result["sessions"] = [
        {"id":digest(grant.key), "subject":grant.subject, "role":grant.role,
         "checked":grant.checked.isoformat()+"Z","expires":session.expires.isoformat()+"Z"}
        for grant,session in db.query(Grant,BrowserSession).join(
            BrowserSession, BrowserSession.digest==Grant.key).filter(BrowserSession.expires>utcnow())
    ]
    return result


@router.delete(ADMIN+"/sessions/{session_id}")
def revoke(session_id:str, request:Request):
    local_admin(request)
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        grant=next((g for g in db.query(Grant) if digest(g.key)==session_id),None)
        if not grant:
            raise HTTPException(404,"Session has ended.")
        session=db.get(BrowserSession,grant.key)
        if session:
            db.add(AuditEvent(kind="access",agent=request.state.user.principal,message="SSO session ended by administrator",
                              data={"principal":session.principal,"role":grant.role}))
            db.delete(session)
        db.delete(grant)
    bus.publish("settings",{"reason":"oidc"})
    return {"ok":True}


def fetch(url, headers=None, form=None):
    body = urlencode(form).encode() if form is not None else None
    headers = dict(headers or {})
    if body is not None:
        headers["Content-Type"]="application/x-www-form-urlencoded"
    data = http.exchange(url,"POST" if body else "GET",headers,body,5)
    require(isinstance(data,dict))
    return data


def client_headers(provider):
    secret = cipher().decrypt(provider.secret.encode()).decode()
    raw = quote_plus(provider.settings["client_id"])+":"+quote_plus(secret)
    return {"Authorization":"Basic "+base64.b64encode(raw.encode()).decode()}


def discover(config, old):
    issuer=config.issuer
    http.validate_url(issuer,"oidc")
    require(all(0<len(g)<=256 and g==g.strip() for g in config.groups))
    secret=config.secret.get_secret_value()
    if not secret:
        require(old and old.active and old.settings["issuer"]==issuer and old.settings["client_id"]==config.client_id)
        encrypted=old.secret
    else:
        encrypted=cipher().encrypt(secret.encode()).decode()
    doc=fetch(issuer+"/.well-known/openid-configuration")
    require(doc["issuer"]==issuer and "code" in doc["response_types_supported"])
    require("RS256" in doc["id_token_signing_alg_values_supported"])
    require("S256" in doc.get("code_challenge_methods_supported",["S256"]))
    require("client_secret_basic" in doc.get("token_endpoint_auth_methods_supported",["client_secret_basic"]))
    settings=config.model_dump(exclude={"revision","secret"})
    for name in ("authorization_endpoint","token_endpoint","jwks_uri","userinfo_endpoint","introspection_endpoint"):
        url=doc[name]
        http.validate_url(url,"oidc")
        require(urlsplit(url).netloc==urlsplit(issuer).netloc)
        settings[name]=url
    require(any(k.get("kty")=="RSA" and k.get("kid") for k in fetch(settings["jwks_uri"])["keys"]))
    provider=Provider(id=1,revision=config.revision+1,active=True,settings=settings,secret=encrypted)
    probe=fetch(settings["introspection_endpoint"],client_headers(provider),{"token":secrets.token_urlsafe(32)})
    require(probe.get("active") is False)
    return provider


@router.get(ADMIN)
def read(request:Request):
    local_admin(request)
    with session_scope() as db:
        return public(db)


def change(request,revision,provider=None):
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        old=db.get(Provider,1)
        if (old.revision if old else 0)!=revision:
            raise HTTPException(409,"SSO changed. Reload settings.")
        if provider:
            from .scim import Directory, binding
            directory=db.get(Directory,1)
            if directory and binding(provider)!=directory.client:
                raise HTTPException(409,"Disable SSO and disconnect SCIM before changing issuer or client.")
            db.merge(provider)
        elif old:
            old.active=False
            old.revision+=1
            old.secret=""
        total=db.query(BrowserSession).filter(BrowserSession.principal.like("oidc:%")).delete()
        db.query(Grant).delete()
        db.add(AuditEvent(kind="access",agent=request.state.user.principal,
            message="SSO configured" if provider else "SSO disabled",
            data={"revision":revision+1,"sessions_revoked":total,"groups":provider.settings["groups"] if provider else {}}))
        db.flush()
        result=public(db)
    bus.publish("settings",{"reason":"oidc"})
    return result


@router.post(ADMIN+"/{action}")
def configure(action:Literal["test","save"], body:Config, request:Request):
    local_admin(request)
    with session_scope() as db:
        old=db.get(Provider,1)
        if (old.revision if old else 0)!=body.revision:
            raise HTTPException(409,"SSO changed. Reload settings.")
    try:
        provider=discover(body,old)
    except Exception:
        raise HTTPException(400,"Check HTTPS issuer, client secret, signing keys and same-origin UserInfo and introspection endpoints.") from None
    if action=="test":
        return {"ok":True}
    return change(request,body.revision,provider)


@router.delete(ADMIN)
def disable(revision:int,request:Request):
    local_admin(request)
    return change(request,revision)


def current(revision=None):
    with session_scope() as db:
        p=db.get(Provider,1)
        require(p and p.active and revision in (None,p.revision))
        return p


def flow_cookie():
    return "__Host-ember-flow" if access.secure else "ember-flow"


def redirect(url):
    return RedirectResponse(url,303,headers={"Referrer-Policy":"no-referrer","Cache-Control":"no-store"})


@router.get("/api/auth/oidc/start")
def start():
    if not enabled():
        raise HTTPException(404,"SSO unavailable")
    p=current()
    state,nonce,verifier=[secrets.token_urlsafe(40) for _ in range(3)]
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    params=dict(response_type="code",client_id=p.settings["client_id"],scope=p.settings["scope"],
                redirect_uri=access.origin+CALLBACK,nonce=nonce,state=state,
                code_challenge_method="S256",code_challenge=challenge)
    response=redirect(p.settings["authorization_endpoint"]+"?"+urlencode(params))
    payload=json.dumps([state,nonce,verifier,p.revision]).encode()
    response.set_cookie(flow_cookie(),cipher().encrypt(payload).decode(),max_age=300,
                        secure=access.secure,httponly=True,samesite="lax")
    return response


def validate_id(p,encoded,nonce):
    cfg=p.settings
    header=jwt.get_unverified_header(encoded)
    require(header["alg"]=="RS256" and header["kid"])
    keys=[k for k in fetch(cfg["jwks_uri"])["keys"] if k.get("kid")==header["kid"]
          and k.get("use","sig")=="sig" and k.get("kty")=="RSA" and k.get("alg","RS256")=="RS256"]
    require(len(keys)==1)
    key=jwt.PyJWK.from_dict(keys[0]).key
    require(key.key_size>=2048)
    claims=jwt.decode(encoded,key,algorithms=["RS256"],issuer=cfg["issuer"],audience=cfg["client_id"],
                      options={"require":["exp","iat","sub","iss","aud","nonce"]})
    require(claims["nonce"]==nonce and claims["sub"] and len(claims["sub"])<=255)
    require(claims.get("azp",cfg["client_id"])==cfg["client_id"])
    require(claims["aud"] in (cfg["client_id"],[cfg["client_id"]]))
    return claims


def lookup(p,token,subject):
    cfg=p.settings
    check=fetch(cfg["introspection_endpoint"],client_headers(p),{"token":token})
    require(check["active"] is True and check.get("sub",subject)==subject)
    require(check.get("client_id",cfg["client_id"])==cfg["client_id"])
    info=fetch(cfg["userinfo_endpoint"],{"Authorization":"Bearer "+token})
    require(info["sub"]==subject)
    groups=info[cfg["claim"]]
    require(isinstance(groups,list) and all(isinstance(g,str) for g in groups))
    roles={cfg["groups"][g] for g in groups if g in cfg["groups"]}
    require(len(roles)==1)
    principal="oidc:"+digest(json.dumps([cfg["issuer"],subject]))
    return User(principal,roles.pop(),digest(token),groups=tuple(sorted(set(groups).intersection(cfg["groups"]))))


def complete(request):
    state,nonce,verifier,revision=json.loads(cipher().decrypt(request.cookies[flow_cookie()].encode(),ttl=300))
    query=request.query_params
    require(len(query.getlist("state"))==len(query.getlist("code"))==1 and "error" not in query)
    require(secrets.compare_digest(state,query["state"]) and 0<len(query["code"])<=4096)
    p=current(revision)
    require(query.get("iss",p.settings["issuer"])==p.settings["issuer"])
    result=fetch(p.settings["token_endpoint"],client_headers(p),dict(grant_type="authorization_code",
                 redirect_uri=access.origin+CALLBACK,code=query["code"],code_verifier=verifier))
    require(result["token_type"].lower()=="bearer")
    claims=validate_id(p,result["id_token"],nonce)
    token=result["access_token"]
    require(isinstance(token,str) and 0<len(token)<=16384)
    user=lookup(p,token,claims["sub"])
    now=utcnow()
    expires=min(datetime.fromtimestamp(claims["exp"],timezone.utc).replace(tzinfo=None),
                now+timedelta(seconds=min(TTL,int(result.get("expires_in",TTL)))))
    require(expires>now)
    key=secrets.token_urlsafe(32)
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        latest=db.get(Provider,1)
        require(latest.active and latest.revision==revision)
        from .scim import check_login
        directory_groups=check_login(db,latest,claims["sub"],user.role)
        if directory_groups is not None:
            require(set(user.groups).intersection(directory_groups))
        previous=digest(request.cookies.get(access.cookie,""))
        db.query(BrowserSession).filter((BrowserSession.expires<=now)|(BrowserSession.digest==previous)).delete()
        db.query(Grant).filter(~Grant.key.in_(db.query(BrowserSession.digest))).delete(synchronize_session=False)
        db.add(Grant(key=digest(key),revision=revision,token=cipher().encrypt(token.encode()).decode(),
                     role=user.role,subject=claims["sub"],checked=now))
        db.flush()
        db.add(Membership(key=digest(key),names=list(user.groups)))
        db.add(BrowserSession(digest=digest(key),principal=user.principal,fingerprint=user.fingerprint,expires=expires))
        db.add(AuditEvent(kind="access",agent=user.principal,message="SSO sign-in",data={"role":user.role,"revision":revision}))
    bus.publish("settings",{"reason":"oidc"})
    response=redirect(access.origin+"/diagnostics")
    response.set_cookie(access.cookie,key,max_age=int((expires-now).total_seconds()),secure=access.secure,
                        httponly=True,samesite="strict")
    return response


@router.get(CALLBACK)
def callback(request:Request):
    if not access.production:
        raise HTTPException(404)
    try:
        response=complete(request)
    except Exception:
        with session_scope() as db:
            db.add(AuditEvent(kind="access",agent="oidc",message="SSO sign-in denied",data={}))
        response=redirect(access.origin+"/?sso=denied")
    request.scope["query_string"]=b""
    response.delete_cookie(flow_cookie(),secure=access.secure,httponly=True,samesite="lax")
    return response


def validate_session(row, *, force=False):
    with session_scope() as db:
        grant=db.get(Grant,row.digest)
        membership=db.get(Membership,row.digest)
        if not grant or not membership:
            return None
    due=force or grant.checked+timedelta(seconds=CHECK_SECONDS)<=utcnow()
    try:
        p=current(grant.revision)
        token=cipher().decrypt(grant.token.encode()).decode()
        groups=tuple(membership.names)
        user=lookup(p,token,grant.subject) if due else User(row.principal,grant.role,digest(token),groups=groups)
        require(user.groups==groups)
        require(user.fingerprint==row.fingerprint and user.principal==row.principal)
    except Exception:
        with session_scope() as db:
            if db.query(BrowserSession).filter_by(digest=row.digest).delete():
                db.query(Grant).filter_by(key=row.digest).delete()
                db.add(AuditEvent(kind="access",agent=row.principal,message="SSO session revoked",
                                  data={"reason":"Provider validation or role check failed"}))
        bus.publish("settings",{"reason":"oidc"})
        return None
    with session_scope() as db:
        if due:
            db.query(Grant).filter_by(key=row.digest).update({"checked":utcnow()})
        session=db.get(BrowserSession,row.digest)
        if session and session.expires>utcnow():
            from .scim import check_login
            try:
                names=check_login(db,p,grant.subject,user.role)
            except ValueError:
                return None
            if names is not None:
                return User(user.principal,user.role,user.sha256,
                            groups=tuple(g for g in user.groups if g in names),
                            directory_groups=tuple(sorted(names.values())))
            return user
    return None

def sweep():
    """End idle grants too. Authorization always enforces the deadline independently."""
    now=utcnow()
    with session_scope() as db:
        expired=db.query(BrowserSession.digest).filter(BrowserSession.expires<=now)
        db.query(Grant).filter(Grant.key.in_(expired)).delete(synchronize_session=False)
        db.query(BrowserSession).filter(BrowserSession.expires<=now).delete()
        db.query(Grant).filter(~Grant.key.in_(db.query(BrowserSession.digest))).delete(synchronize_session=False)
        rows=db.query(BrowserSession).join(Grant,Grant.key==BrowserSession.digest).filter(
            Grant.checked<=now-timedelta(seconds=CHECK_SECONDS)).order_by(Grant.checked).limit(50).all()
    for row in rows:
        validate_session(row)


async def monitor():
    while True:
        try:
            await asyncio.to_thread(sweep)
        except Exception:
            logging.getLogger(__name__).error("Could not check idle SSO sessions")
        await asyncio.sleep(15)
