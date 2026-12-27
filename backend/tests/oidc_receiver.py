"""Isolated HTTPS issuer used only by the browser integration test."""
import base64
import hashlib
import secrets
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa


class Issuer:
    def __init__(self, root, secret):
        self.root = root
        self.basic = "Basic "+base64.b64encode(("browser:"+secret).encode()).decode()
        self.signer = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        self.codes = {}
        self.tokens = set()

    def respond(self, handler):
        issuer = "https://127.0.0.1:"+str(handler.server.server_port)+"/oidc"
        url = urlsplit(handler.path)
        path = url.path.removeprefix("/oidc/")
        if path == ".well-known/openid-configuration":
            return handler.respond(dict(issuer=issuer, authorization_endpoint=issuer+"/authorize",
                token_endpoint=issuer+"/token",userinfo_endpoint=issuer+"/userinfo",jwks_uri=issuer+"/keys",
                introspection_endpoint=issuer+"/check",response_types_supported=["code"],
                id_token_signing_alg_values_supported=["RS256"],code_challenge_methods_supported=["S256"]))
        if path == "keys":
            key=jwt.algorithms.RSAAlgorithm.to_jwk(self.signer.public_key(),as_dict=True)
            return handler.respond({"keys":[dict(key,kid="one",alg="RS256")]})
        if path == "authorize":
            params=parse_qs(url.query)
            assert params["client_id"]==["browser"] and params["code_challenge_method"]==["S256"]
            code=secrets.token_urlsafe()
            self.codes[code]=params
            handler.send_response(302)
            handler.send_header("Location",params["redirect_uri"][0]+"?"+urlencode(dict(code=code,state=params["state"][0])))
            handler.end_headers()
            return
        if path == "userinfo":
            assert handler.headers["Authorization"].removeprefix("Bearer ") in self.tokens
            return handler.respond(dict(sub="user-01",groups=(self.root/"membership").read_text().split()))
        params=parse_qs(handler.rfile.read(int(handler.headers["Content-Length"])).decode())
        if handler.headers.get("Authorization")!=self.basic:
            return handler.send_error(401)
        if path=="check":
            return handler.respond(dict(active=params["token"][0] in self.tokens,sub="user-01",client_id="browser"))
        if path=="token":
            auth=self.codes.pop(params["code"][0])
            assert auth["redirect_uri"]==params["redirect_uri"]
            challenge=base64.urlsafe_b64encode(hashlib.sha256(params["code_verifier"][0].encode()).digest())
            assert challenge.decode().rstrip("=")==auth["code_challenge"][0]
            token=secrets.token_urlsafe()
            self.tokens.add(token)
            now=int(time.time())
            claims=dict(iss=issuer,sub="user-01",aud="browser",iat=now,exp=now+600,nonce=auth["nonce"][0])
            return handler.respond(dict(access_token=token,token_type="Bearer",expires_in=600,
                id_token=jwt.encode(claims,self.signer,algorithm="RS256",headers={"kid":"one"})))
        handler.send_error(404)
