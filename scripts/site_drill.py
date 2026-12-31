"""Synthetic-only cross-host drill. Launch from a trusted clean checkout of main."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import zipfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ROOT = Path(__file__).resolve().parents[1]
PAD = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=b"ember-drill")
KEYS = ["AEGIS_BACKUP_KEY","AEGIS_INTEGRATION_KEY","AEGIS_ADMIN_TOKEN"]
TEST = """
import os
from cryptography.fernet import Fernet
from app.db import Asset,session_scope,Alert,utcnow,TelemetryEvent
from app.enforcement import storage,record,verify_chain
assert os.environ['EMBER_GCP_DISPATCH']=='off' and os.environ['ENABLE_LEGACY_HOST_WRITES']=='0'
box=Fernet(os.environ['AEGIS_INTEGRATION_KEY'])
with session_scope() as db:
    if source:
        db.add(Asset(id=marker,hostname=marker,environment='cloud',asset_type='vm',category='cloud'))
        db.flush()
        for batch in range(100):
            db.bulk_insert_mappings(TelemetryEvent,[
                dict(asset_id=marker,source='edr',event_type='heartbeat',ts=utcnow(),
                     payload={'sequence':batch*1000+i}) for i in range(1000)])
        db.add(Alert(id=marker,asset_id=marker,ts=utcnow(),severity='low',rule='drill',title='Recovery check',
                     confidence=1,tactic='Observation',technique='Observation',
                     evidence={'proof':box.encrypt(marker.encode()).decode()}))
    else:
        alert=db.get(Alert,marker)
        assert db.get(Asset,alert.asset_id).hostname==marker
        assert db.get(Asset,marker+'-late') is None
        count = db.query(TelemetryEvent).filter_by(asset_id=marker).count()
        assert count==100000, ("Recovered event count",count)
        assert box.decrypt(alert.evidence['proof'])==marker.encode()
with storage().transaction() as db:
    if source:
        record(db,'','site-drill','snapshot',{'marker':marker})
    else:
        assert db.execute('select frozen from control').fetchone()[0]
    assert verify_chain(db)
    assert any(marker in row[-2] for row in db.execute("select * from journal"))
"""


def run(*args):
    return subprocess.check_output(args,text=True,cwd=ROOT,timeout=120).strip()


def exercise(folder, key, marker, source):
    start = time.monotonic()
    env = {k:v for k,v in os.environ.items() if not k.startswith(("AEGIS_","EMBER_","COMPOSE_"))}
    env["COMPOSE_PROJECT_NAME"] = "ewdr"+secrets.token_hex(10)
    assert run("docker","info","--format","{{.OSType}}") == "linux"
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        with zipfile.ZipFile(ROOT/"release/Emberwatch-observation.zip") as package:
            package.extractall(root)

        def job(*args, **kw):
            return subprocess.run(args,env=env,cwd=root,timeout=600,check=True,**kw)

        deploy = [sys.executable,"scripts/deploy.py"]
        compose = ["docker","compose","-f","docker-compose.yml"]
        job(*deploy,"init")
        path = root/".env"
        with socket.socket() as probe:
            probe.bind(("127.0.0.1",0))
            port = str(probe.getsockname()[1])
        settings = dict(EMBER_ADMIN_EMAIL="drill@example.org",AEGIS_PORT=port,
                        AEGIS_ORIGIN="http://127.0.0.1:"+port)
        wrapped = folder/"keys.bin"
        archive = folder/"snapshot.aegis"
        if not source:
            payload = json.loads(key.decrypt(wrapped.read_bytes(),PAD))
            assert payload["marker"] == marker
            assert hashlib.sha256(archive.read_bytes()).hexdigest() == payload["hash"]
            settings.update(zip(KEYS,payload["keys"],strict=True))
        lines = path.read_text().splitlines()
        path.write_text("\n".join(k+"="+settings[k] if (k:=s.partition("=")[0]) in settings else s
                                  for s in lines)+"\n")
        job(*deploy,"check")
        try:
            if not source:
                job(*compose,"build")
                restore = [*compose,"run","--rm","-T","maintenance","python","storage.py","restore"]
                corrupt = bytearray(archive.read_bytes())
                corrupt[len(corrupt)//2] ^= 1
                try:
                    job(*restore,input=corrupt,capture_output=True)
                except subprocess.CalledProcessError as exc:
                    assert b"InvalidToken" in exc.stderr
                else:
                    raise RuntimeError("Corrupt snapshot accepted")
                print("Corrupt snapshot rejected")
                with archive.open("rb") as f:
                    job(*restore,stdin=f)
            job(*deploy,"up")
            job(*deploy,"diagnose")
            job(*compose,"exec","-T","backend","python","-",
                input=(f"source={source}\nmarker={marker!r}\n"+TEST).encode())
            if source:
                with tempfile.TemporaryDirectory() as repo, tempfile.TemporaryDirectory(dir="/dev/shm") as replica:
                    job(sys.executable,"scripts/verified_backup.py","--backup-dir",repo,
                        "--replica-dir",replica,"--allow-downtime")
                    snapshot, = Path(replica).glob("*.aegis")
                    assert snapshot.read_bytes()==(Path(repo)/snapshot.name).read_bytes()
                    archive.write_bytes(snapshot.read_bytes())
                late = marker+"-late"
                job(*compose,"exec","-T","backend","python","-",input=(
                    "from app.db import Asset,session_scope\n"
                    f"with session_scope() as db: db.add(Asset(id={late!r},hostname={late!r},"
                    "environment='cloud',asset_type='vm',category='cloud'))\n"
                    f"with session_scope() as db: assert db.get(Asset,{late!r})\n").encode())
                values = dict(s.split("=",1) for s in path.read_text().splitlines() if s.startswith("AEGIS_"))
                payload = dict(keys=[values[k] for k in KEYS],marker=marker,
                               hash=hashlib.sha256(archive.read_bytes()).hexdigest())
                wrapped.write_bytes(key.encrypt(json.dumps(payload).encode(),PAD))
            else:
                print("Health, 100000 events, snapshot boundary, asset, alert, decryption, audit chain, freeze and dispatch passed.",
                      "Restore including build and negative test seconds",round(time.monotonic()-start,2))
        finally:
            job(*compose,"down","-v","--rmi","local")


def receive():
    private = rsa.generate_private_key(public_exponent=65537,key_size=4096)
    public = private.public_key().public_bytes(serialization.Encoding.DER,
                                               serialization.PublicFormat.SubjectPublicKeyInfo)
    marker = hashlib.sha256(public).hexdigest()[:24]
    head = run("git","rev-parse","HEAD")
    assert run("git","ls-remote","origin","refs/heads/main").split()[0]==head
    run(sys.executable,"scripts/package_release.py")
    run("gh","workflow","run","site.yml","--ref","main","-f","recipient="+base64.b64encode(public).decode(),
        "-f","marker="+marker)
    for _ in range(150):
        runs = json.loads(run("gh","run","list","--workflow","site.yml","--json",
                              "databaseId,displayTitle,headSha,conclusion"))
        matches = [r for r in runs if r["displayTitle"]=="Site "+marker and r["headSha"]==head]
        if matches:
            item, = matches
            if item["conclusion"]:
                break
        time.sleep(6)
    else:
        raise TimeoutError("Source job timed out")
    print("Source run",item["databaseId"],item["conclusion"])
    assert item["conclusion"] == "success"
    with tempfile.TemporaryDirectory() as directory:
        run("gh","run","download",str(item["databaseId"]),"-n","sealed-drill","-D",directory)
        exercise(Path(directory),private,marker,False)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    if sys.argv[1:]==["source"] and os.getenv("RUNNER_ENVIRONMENT")=="github-hosted":
        der = base64.b64decode(os.environ["RECIPIENT"],validate=True)
        pub = serialization.load_der_public_key(der)
        assert isinstance(pub,rsa.RSAPublicKey) and pub.key_size==4096
        target = ROOT/"sealed-drill"
        target.mkdir(mode=0o700)
        exercise(target,pub,hashlib.sha256(der).hexdigest()[:24],True)
    elif sys.argv[1:]==["receive"]:
        receive()
    else:
        raise SystemExit("Run python scripts/site_drill.py receive")
