"""Local machine inventory only. No remote enumeration, commands or inbound service."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import re
import ssl
import sys
import time
from urllib.parse import urlsplit


def report(url, key_file, device_id, ca=None):
    origin=urlsplit(url)
    if (origin.scheme!="https" or not origin.hostname or origin.username is not None
            or origin.query or origin.fragment or origin.path not in ("","/")):
        raise ValueError("Require a workspace HTTPS origin")
    if key_file.is_symlink() or not key_file.is_file() or key_file.stat().st_size>512:
        raise ValueError("Invalid key file")
    if os.name=="posix" and (key_file.stat().st_uid!=os.getuid() or key_file.stat().st_mode & 0o077):
        raise ValueError("Require owner-only publisher key")
    token=key_file.read_text().strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{40,128}",token):
        raise ValueError("Invalid publisher key")
    payload=dict(external_id=hashlib.sha256(device_id.encode()).hexdigest(),hostname=platform.node(),
                 asset_type="Managed endpoint",os=platform.system()+" "+platform.release(),
                 model=platform.machine() or "unspecified")
    conn=http.client.HTTPSConnection(origin.hostname,origin.port,timeout=15,
                                     context=ssl.create_default_context(cafile=ca))
    try:
        conn.request("POST","/api/ingest/assets",json.dumps(payload).encode(),
                     {"Content-Type":"application/json","Authorization":"Bearer "+token})
        res=conn.getresponse()
        if res.status!=200 or payload["external_id"] not in json.loads(res.read(8192))["ids"]:
            raise RuntimeError("Report rejected")
    finally:
        conn.close()


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--origin",required=True)
    parser.add_argument("--key-file",type=Path,required=True)
    parser.add_argument("--device-id",required=True)
    parser.add_argument("--ca")
    parser.add_argument("--interval",type=int,default=0)
    a=parser.parse_args()
    if not a.device_id.strip() or (a.interval and not 60<=a.interval<=86400):
        parser.error("Provide a stable asset identifier and optional 60–86400 second interval")
    while True:
        try:
            report(a.origin,a.key_file,a.device_id,a.ca)
            print("Inventory acknowledged",flush=True)
        except Exception:
            print("Inventory not acknowledged. Check TLS, identity, key permissions and publisher status.",file=sys.stderr)
            if not a.interval:
                sys.exit(1)
        if not a.interval:
            break
        time.sleep(a.interval)
