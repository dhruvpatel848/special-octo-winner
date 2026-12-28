import secrets
import time
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa

from app import oidc
from app.access import access, User, BrowserSession, digest
from app.db import session_scope, utcnow


@pytest.fixture
def provider(client, monkeypatch):
    client.cookies.clear()
    admin = secrets.token_urlsafe(32)
    monkeypatch.setattr(access, "production", True)
    monkeypatch.setattr(access, "passwords", False)
    monkeypatch.setattr(access, "origin", "http://testserver")
    monkeypatch.setattr(access, "users", {"admin": User("admin","admin",digest(admin))})
    monkeypatch.setenv("AEGIS_INTEGRATION_KEY", Fernet.generate_key().decode())
    key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
    issuer = "https://id.example.org"
    cfg = dict(issuer=issuer,client_id="client",secret=secrets.token_urlsafe(),revision=0,
               claim="groups",scope="openid groups",groups={"Blue":"operator","Audit":"approver"})
    state = dict(groups=["Blue"],token=secrets.token_urlsafe(),claims={},active=True)
    headers = {"Authorization":"Bearer "+admin}
    def fetch(url, headers=None, form=None):
        if url.endswith("openid-configuration"):
            return dict(issuer=issuer,authorization_endpoint=issuer+"/auth",token_endpoint=issuer+"/token",
                        jwks_uri=issuer+"/keys",userinfo_endpoint=issuer+"/info",introspection_endpoint=issuer+"/check",
                        id_token_signing_alg_values_supported=["RS256"],response_types_supported=["code"])
        if url.endswith("/keys"):
            return {"keys":[dict(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(),as_dict=True), kid="rsa")]}
        if url.endswith("/token"):
            now=int(time.time())
            body=dict(iss=issuer,sub="admin",aud="client",iat=now,exp=now+600,nonce=state["nonce"])
            body.update(state["claims"])
            signing_key=state.get("signer",key)
            return dict(access_token=state["token"],token_type="Bearer",
                        id_token=jwt.encode(body,signing_key,algorithm="RS256",headers={"kid":"rsa"}))
        if url.endswith("/check"):
            if state.get("offline"):
                raise TimeoutError
            return {"active":form["token"]==state["token"] and state["active"]}
        assert url.endswith("/info")
        return {"sub":state.get("subject","admin"),"groups":state["groups"]}
    monkeypatch.setattr(oidc,"fetch",fetch)
    result=client.post(oidc.ADMIN+"/save",headers=headers,json=cfg)
    assert result.status_code==200 and cfg["secret"] not in result.text
    def sign_in(tamper=False):
        start=client.get("/api/auth/oidc/start",follow_redirects=False)
        params=parse_qs(urlsplit(start.headers["location"]).query)
        state["nonce"]=params["nonce"][0]
        return client.get(oidc.CALLBACK,params={"code":"test","state":"bad" if tamper else params["state"][0]},
                          follow_redirects=False)
    yield state,sign_in,headers,cfg
    with session_scope() as db:
        db.query(oidc.Provider).delete()
        db.query(oidc.Grant).delete()
        db.query(BrowserSession).filter(BrowserSession.principal.like("oidc:%")).delete()
    client.cookies.clear()


@pytest.mark.parametrize("changes",[
    {"claims":{"aud":"other"}},{"claims":{"nonce":"wrong"}},{"claims":{"exp":1}},
    {"claims":{"iss":"https://other.example.org"}},{"claims":{"azp":"other"}},
    {"groups":["Blue","Audit"]},{"groups":[]},{"groups":"Blue"},{"subject":"different"},
    {"active":False},{"offline":True},{"tamper":True},{"invalid_signature":True}
])
def test_denial(client,provider,changes):
    state,sign_in,_,_=provider
    state.update(changes)
    if state.get("invalid_signature"):
        state["signer"]=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    assert sign_in(state.get("tamper",False)).headers["location"].endswith("?sso=denied")
    assert client.get("/api/assets").status_code==401


@pytest.mark.parametrize("loss",[{"active":False},{"groups":[]},{"groups":["Audit"]},{"offline":True}])
def test_automatic_revocation(client,provider,loss):
    state,sign_in,headers,cfg=provider
    assert sign_in().headers["location"].endswith("/diagnostics")
    info=client.get("/api/session").json()
    assert info["principal"].startswith("oidc:") and info["role"]=="operator"
    assert client.get(oidc.ADMIN).status_code==403
    with session_scope() as db:
        g=db.query(oidc.Grant).one()
        assert state["token"] not in g.token and db.get(oidc.Provider,1).secret!=cfg["secret"]
        g.checked=utcnow()-timedelta(seconds=61)
    state.update(loss)
    oidc.sweep()
    assert client.get("/api/assets").status_code==401
    with session_scope() as db:
        assert db.query(oidc.Grant).count()==0


def test_remap_and_secret_boundary(client,provider):
    _,sign_in,headers,cfg=provider
    sign_in()
    assert client.get("/api/session").json()["authenticated"]
    assert client.post(oidc.ADMIN+"/save",headers=headers,json=cfg).status_code==409
    cfg.update(revision=1,secret="",groups={"Blue":"viewer"})
    assert client.post(oidc.ADMIN+"/save",headers=headers,json={**cfg,"client_id":"other"}).status_code==400
    assert client.post(oidc.ADMIN+"/save",headers=headers,json=cfg).status_code==200
    assert client.get("/api/assets").status_code==401
    sign_in()
    assert client.get("/api/session").json()["role"]=="viewer"
    response=client.post(oidc.ADMIN+"/save",headers=headers,json={**cfg,"groups":{},"secret":"sensitive"})
    assert response.status_code==422 and "sensitive" not in response.text


def test_role_change_cannot_bypass_separation_of_duties(client,provider):
    from app.db import Asset, Approval, Vulnerability
    from app import resource_access
    state, sign_in, admin, _ = provider
    headers={"Origin":"http://testserver"}
    asset="sso-review-target"
    with session_scope() as db:
        db.add(Asset(id=asset,hostname=asset,category="server",asset_type="server",environment="it"))
        db.flush()
        db.add(Vulnerability(id=asset,asset_id=asset,title="Outdated service",cve="test",software="test",
                             installed_version="1",fixed_version="2",cvss=6,exploitability=0.5))
    try:
        targets=client.get(resource_access.ADMIN,headers=admin).json()["targets"]
        for revision,(group,view) in enumerate([("Blue","remediation"),("Audit","approvals")]):
            target=next(key for key in targets if key.endswith(":"+group))
            rule={name:([asset] if name==view else []) for name in resource_access.VIEWS}
            assert client.post(resource_access.ADMIN,headers=admin,
                               json=dict(revision=revision,target=target,views=rule)).status_code==200
        sign_in()
        source={"asset":asset,"source":"finding","ref":asset}
        preview=client.get("/api/fix-reviews/preview",params=source).json()
        review=client.post("/api/fix-reviews",headers=headers,json={**source,"revision":preview["revision"]}).json()
        path="/api/approvals/"+review["id"]
        def approve():
            return client.post(path,headers=headers,json={"decision":"approved"})
        assert approve().status_code==403
        state["groups"]=["Audit"]
        sign_in()
        assert client.get("/api/session").json()["role"]=="approver"
        assert approve().status_code==403
        state.update(subject="second",claims={"sub":"second"})
        sign_in()
        result=approve()
        assert result.status_code==200 and result.json()["status"]=="approved"
        assert result.json()["decided_by"]!=review["payload"]["requested_by"]
        with session_scope() as db:
            assert db.get(Vulnerability,asset).status=="open"
    finally:
        with session_scope() as db:
            db.query(resource_access.Policy).delete()
            db.query(Approval).filter_by(asset_id=asset).delete()
            db.query(Vulnerability).filter_by(id=asset).delete()
            db.query(Asset).filter_by(id=asset).delete()
