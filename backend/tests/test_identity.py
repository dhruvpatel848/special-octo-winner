import time
from types import SimpleNamespace
import secrets
from tls_mailbox import mailbox

import pyotp
import pytest
from app.mailer import Relay
from cryptography.fernet import Fernet

from app.access import User, access, digest
from app.db import session_scope
from app.identity import Identity, check_configuration

ORIGIN={"Origin":"http://testserver"}


@pytest.fixture
def password_workspace(client, monkeypatch):
    admin_token=secrets.token_urlsafe(32)
    monkeypatch.setattr(access,"users",{"admin":User("admin","admin",digest(admin_token))})
    monkeypatch.setattr(access,"admin_email","owner@example.org")
    monkeypatch.setattr(access,"passwords",True)
    monkeypatch.setattr(access,"production",True)
    monkeypatch.setattr(access,"origin",ORIGIN["Origin"])
    monkeypatch.setenv("AEGIS_INTEGRATION_KEY",Fernet.generate_key().decode())
    check_configuration()
    client.cookies.clear()
    yield admin_token
    client.cookies.clear()
    with session_scope() as db:
        db.query(Identity).filter_by(principal="admin").delete()


def test_authentication_and_mail_recovery(client,password_workspace,monkeypatch,tmp_path):
    mail=[]
    listener, pem = mailbox(tmp_path, mail)
    monkeypatch.setenv("SSL_CERT_FILE",pem)
    monkeypatch.delenv("EMBER_SMTP_HOST",raising=False)
    email=access.admin_email
    password=secrets.token_urlsafe()
    def post(endpoint,**kwargs):
        return client.post("/api/auth/"+endpoint,json={"email":email,**kwargs},headers=ORIGIN)
    try:
        assert client.post("/api/session",json={"token":password_workspace},headers=ORIGIN).status_code==401
        assert client.get("/api/assets",headers={"Authorization":"Bearer "+password_workspace}).status_code==401
        setup=post("enroll",password=password,code=password_workspace).json()
        totp=pyotp.TOTP(setup["secret"])
        first=totp.now()
        result=post("confirm",ticket=setup["ticket"],code=first).json()
        assert result["authenticated"]
        assert post("enroll",password=password,code=password_workspace).status_code==401
        assert post("login",password=password,code=first).status_code==401
        endpoint="/api/integrations/smtp"
        relay=dict(host="127.0.0.1",port=listener.port,sender="emberwatch@example.org",security="starttls",revision=0)
        assert client.put(endpoint,json=relay,headers=ORIGIN).status_code==200
        assert mail.pop()["To"]==email
        assert client.put(endpoint,json=relay,headers=ORIGIN).status_code==409
        assert "password" not in client.get(endpoint).json()
        assert client.put(endpoint,json={**relay,"revision":1,"sender":"not-email","password":password},headers=ORIGIN).status_code==422
        assert post("forgot").status_code==200
        assert len(mail)==1 and mail[0]["To"]==email
        recovery=mail[0].get_payload(decode=True).decode().splitlines()[2]
        new_password=secrets.token_urlsafe()
        future=time.time()+30
        monkeypatch.setattr("app.identity.time", SimpleNamespace(time=lambda:future))
        assert post("reset",recovery=recovery,password=new_password,code=totp.at(future)).status_code==200
        assert not client.get("/api/session").json()["authenticated"]
        assert post("reset",recovery=recovery,password=password,code=totp.at(future)).status_code==401
        future+=30
        assert post("login",password=new_password,code=totp.at(future)).status_code==200
        bad=post("login",password=password*10,code="123456")
        assert bad.status_code==422 and password not in bad.text
        assert post("login",password=password,code=result["codes"][0]).status_code==401
        assert post("login",password=new_password,code=result["codes"][0]).status_code==200
        assert post("login",password=new_password,code=result["codes"][0]).status_code==401
    finally:
        listener.stop()
        with session_scope() as db:
            db.query(Relay).delete()

