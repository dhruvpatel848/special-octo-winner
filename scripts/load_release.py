"""Exercise a locally built observation ZIP on a disposable Docker project only.

Run with the backend Python environment. No target URL or existing credentials
are accepted. Local fixture data and TLS keys are destroyed after the run.
"""
import hashlib
import ipaddress
import json
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from math import ceil
from pathlib import Path

import pyotp
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from dotenv import dotenv_values
from websockets.sync.client import connect

ORIGIN = "https://127.0.0.1:18443"
OWNER = "owner@example.org"
ZIP = Path(__file__).resolve().parents[1] / "release/Emberwatch-observation.zip"


def certificates(root):
    now = datetime.now(timezone.utc)

    def issue(cn, ca=None):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(ca[1].subject if ca else name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=not ca, path_length=None), True)
        )
        if ca:
            cert = cert.add_extension(
                x509.SubjectAlternativeName(
                    [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
                ),
                False,
            )
        return key, cert.sign(ca[0] if ca else key, hashes.SHA256())

    ca = issue("Isolated load run")
    key, leaf = issue("localhost", ca)
    pem = serialization.Encoding.PEM
    (root / "ca.pem").write_bytes(ca[1].public_bytes(pem))
    (root / "tls/fullchain.pem").write_bytes(leaf.public_bytes(pem))
    (root / "tls/privkey.pem").write_bytes(
        key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )


FIXTURES = """
from app.db import Asset,Alert,session_scope,utcnow
with session_scope() as db:
    assert not db.query(Asset).filter(Asset.id.like('perf-%')).count()
    db.bulk_insert_mappings(Asset,[dict(id=f'perf-{i}',hostname=f'perf-{i}',environment='cloud',asset_type='vm',category='cloud') for i in range(1000)])
    db.bulk_insert_mappings(Alert,[dict(id=f'perf-{i}',asset_id=f'perf-{i%1000}',ts=utcnow(),severity=['critical','medium','high','low'][i%4],rule='load',title='Read workload',confidence=0.9,tactic='Observation',technique='Observation',evidence={'index':i}) for i in range(10000)])
"""


MIXED = """
from app.connections import persist
from app.db import session_scope,utcnow,TelemetryEvent,Asset
from app.enforcement import storage,record,verify_chain
from types import SimpleNamespace
from concurrent.futures import ThreadPoolExecutor
from sqlalchemy import text
import time
source=SimpleNamespace(id='load-inventory',provider='servicenow',name='Load inventory')
with session_scope() as db:
    assert db.get(Asset,'perf-0')
with storage().transaction() as db:
    for i in range(5000):
        record(db,'','load-test','benchmark',{'sequence':i})
def writer(index):
    latencies=[]
    waits=[]
    end=time.monotonic()+duration
    while time.monotonic()<end:
        start=time.monotonic()
        with session_scope() as db:
            db.execute(text("BEGIN IMMEDIATE"))
            waits.append(time.monotonic()-start)
            if index:
                persist(db,source,True,{str(k):{'hostname':'inventory-'+str(k)} for k in range(100)},utcnow())
            else:
                db.bulk_insert_mappings(TelemetryEvent,[dict(asset_id='perf-'+str(k),source='edr',
                    event_type='heartbeat',ts=utcnow()) for k in range(100)])
        latencies.append(time.monotonic()-start)
        time.sleep(.25)
    return len(latencies),sorted(latencies)[int(.95*len(latencies))],max(waits)
def journal():
    elapsed=[]
    for i in range(20):
        start=time.monotonic()
        with storage().transaction(write=False) as db:
            assert verify_chain(db)
        elapsed.append(time.monotonic()-start)
        time.sleep(1)
    return max(elapsed)
with ThreadPoolExecutor(3) as pool:
    tasks=[pool.submit(writer,i) for i in range(2)]
    task=pool.submit(journal)
    for name,job in zip(('ingestion','inventory'),tasks):
        n,lag,wait=job.result()
        print(name,n*100,'rows p95 commit ms',round(lag*1000,2),'max lock wait ms',round(wait*1000,2))
    print('5000-event chain max ms',round(task.result()*1000,2))
with session_scope() as db:
    expected=tasks[0].result()[0]*100
    retained=db.query(TelemetryEvent).filter_by(source='edr',event_type='heartbeat').count()
    print('Ingested and retained',expected,retained)
    assert retained==expected
    from app.read_snapshot import telemetry_counts
    assert telemetry_counts(db)[("edr",True)]==expected
"""


def call(client, path, body=None, expected=200):
    res = client.request(
        "GET" if body is None else "POST",
        ORIGIN + path,
        json=body,
        timeout=20,
        allow_redirects=False,
    )
    assert res.status_code == expected, (path, res.status_code)
    return res.json()


def exercise(root, run, duration):
    def session():
        client = requests.Session()
        client.trust_env = False
        client.verify = str(root / "ca.pem")
        client.headers.update({"Origin": ORIGIN})
        return client

    def activate(email, role, token):
        client = session()
        enrollment = call(
            client,
            "/api/auth/enroll",
            dict(email=email, password=secrets.token_urlsafe(30), code=token),
        )
        otp = pyotp.TOTP(enrollment["secret"])
        result = call(
            client,
            "/api/auth/confirm",
            dict(email=email, ticket=enrollment["ticket"], code=otp.now()),
        )
        assert result["role"] == role and len(result["codes"]) == 8
        cookie = next(iter(client.cookies))
        assert (
            cookie.name.startswith("__Host-")
            and cookie.secure
            and cookie.has_nonstandard_attr("HttpOnly")
        )
        return client

    assert call(session(), "/readyz") == {"status": "ready"}
    call(session(), "/api/users", expected=401)
    admin = activate(OWNER, "admin", dotenv_values(root / ".env")["AEGIS_ADMIN_TOKEN"])
    feeds="/api/integrations/inventory"
    enrolled=call(admin,feeds,dict(name="Endpoint report",kind="Generic"))
    key=root/"publisher.key"
    key.touch(mode=0o600)
    key.write_text(enrolled["token"])
    agent=[sys.executable,"scripts/endpoint_report.py","--origin",ORIGIN,"--key-file",str(key),
           "--device-id","isolated-device","--ca",str(root/"ca.pem")]
    run(*agent)
    run(*agent)
    record=next(f for f in call(admin,feeds) if f["id"]==enrolled["id"])
    assert record["count"]==1 and record["received"]
    call(admin,feeds+"/"+record["id"]+"/disable?revision="+str(record["revision"]),{})
    try:
        run(*agent,capture_output=True)
    except subprocess.CalledProcessError:
        pass
    else:
        raise AssertionError("Revoked source remained active")
    key.unlink()
    print("PASS endpoint reporter TLS, stable identity, revocation")
    with connect(
        ORIGIN.replace("http", "ws") + "/ws",
        origin=ORIGIN,
        additional_headers={
            "Cookie": "; ".join(k + "=" + v for k, v in admin.cookies.items())
        },
        ssl=ssl.create_default_context(cafile=str(root / "ca.pem")),
        proxy=None,
    ) as ws:
        assert json.loads(ws.recv(timeout=5))["topic"] == "hello"
    assert (
        "max-age="
        in admin.get(ORIGIN + "/", timeout=5).headers["Strict-Transport-Security"]
    )
    print("TLS and authenticated WSS OK")
    base = "/api/enforcement"
    assert not call(admin, base)["live"]
    assert not call(admin, base + "/tickets")["configured"]
    assert call(admin, base + "/outcomes")["total"] == 0
    template = call(admin, base + "/templates", dict(name="Recovery check", steps=["Check health"]))
    assert call(admin, base)["templates"] == [template]
    run(
        "docker",
        "compose",
        "exec",
        "-T",
        "backend",
        "python",
        "-",
        input=FIXTURES,
        text=True,
    )
    clients = []
    for i in range(50):
        email = f"check{i}@example.org"
        invitation = call(admin, "/api/users", dict(principal=email, role="viewer"))
        clients.append(activate(email, "viewer", invitation["token"]))
    print("50 MFA sessions. Columns are count and p50/p95/p99 milliseconds")
    stage(clients[:4], ["overview", "assets", "alerts", "session"], 12, 0.25)
    mix = [
        "overview",
        "session",
        "assets",
        "approvals",
        "telemetry?limit=50",
        "overview",
        "session",
        "alerts",
        "assets",
        "vulnerabilities",
    ]
    def investigate():
        elapsed=[]
        end=time.monotonic()+duration
        while time.monotonic()<end:
            start=time.monotonic()
            result=call(admin,"/api/soc/workbench?alert_id=perf-"+str(len(elapsed)%100))
            assert result["facts"]["inventory"]
            elapsed.append(time.monotonic()-start)
            time.sleep(.4)
        return len(elapsed),round(sorted(elapsed)[int(len(elapsed)*.95)]*1000,2)

    with ThreadPoolExecutor(2) as pool:
        writes=pool.submit(run,"docker","compose","exec","-T","backend","python","-",
                           input=f"duration={duration}\n"+MIXED,text=True)
        reads=pool.submit(investigate)
        stage(clients[:20], mix, 25, 1)
        remaining = duration-20
        counts = 0
        failures = 0
        while remaining:
            seconds = min(300, remaining)
            result = stage(clients, mix, seconds, 2, strict=False)
            counts += len(result)
            failures += sum(row[1] != "200" for row in result)
            remaining -= seconds
            run("docker","compose","exec","-T","backend","python","-c",
                "from pathlib import Path; import shutil; p=Path('/sys/fs/cgroup/memory.current'); "
                "print('memory MiB',int(p.read_text())//2**20 if p.exists() else 'unknown',"
                "'free MiB',shutil.disk_usage('/data').free//2**20)")
        print("Full concurrency requests",counts,"failures",failures)
        assert failures==0
        writes.result()
        print("Workbench count and p95 ms",reads.result())
    # Only exercise the throwaway project created below.
    run("docker","compose","exec","-T","backend","python","-c",
        "import storage\ntry: storage.hold_volume(storage.ROOT)\nexcept BlockingIOError: print('Second writer blocked')\nelse: raise RuntimeError('Missing lock')")
    start=time.monotonic()
    run("docker","compose","kill","-s","SIGKILL","backend")
    run("docker","compose","up","-d","--no-deps","--wait","backend")
    assert call(admin,"/readyz")["status"]=="ready"
    assert call(admin,"/api/soc/workbench?alert_id=perf-0")["facts"]["inventory"]
    assert not call(admin,"/api/enforcement")["live"]
    assert call(admin, base)["templates"] == [template]
    call(admin, base + "/templates/" + template["id"] + "/retire", {})
    assert not call(admin, base)["templates"]
    assert not call(admin, base + "/tickets")["configured"]
    assert call(admin, base + "/outcomes")["total"] == 0
    print("Checklist persistence, retirement, ticket and outcome checks passed")
    print("Single-host writer recovery seconds",round(time.monotonic()-start,2))


def stage(clients, paths, seconds, delay, strict=True):
    start = time.perf_counter()

    def work(i):
        c = clients[i]
        measurements = []
        j = i
        while time.perf_counter() - start < seconds:
            path = paths[j % len(paths)]
            t = time.perf_counter()
            try:
                response = c.get(
                    ORIGIN + "/api/" + path, timeout=20, allow_redirects=False
                )
                result = str(response.status_code)
                if result == "200":
                    data = response.json()
                    if path == "overview":
                        assert data["alerts"]["total"] >= 10000
                    if path == "assets":
                        assert len(data) >= 1000
                    if path == "alerts":
                        assert len(data) >= 10000
                    if path == "session":
                        assert data["role"] == "viewer"
            except Exception as e:
                result = type(e).__name__
            measurements.append((path, result, (time.perf_counter() - t) * 1000))
            j += 1
            time.sleep(delay)
        return measurements

    with ThreadPoolExecutor(len(clients)) as pool:
        rows = sum(list(pool.map(work, range(len(clients)))), [])
    elapsed = time.perf_counter() - start
    print(
        len(clients),
        "clients",
        round(elapsed, 2),
        "sec",
        len(rows),
        "calls",
        round(len(rows) / elapsed, 2),
        "rps",
        Counter(r[1] for r in rows),
    )
    for k in ["all", *sorted(set(paths))]:
        values = sorted(r[2] for r in rows if k == "all" or r[0] == k)
        if values:
            print(
                k,
                len(values),
                *[round(values[ceil(len(values) * q) - 1]) for q in (0.5, 0.95, 0.99)],
            )
    assert rows and (not strict or all(r[1] == "200" for r in rows))
    return rows


def main():
    duration = int(os.environ.get("EMBER_MIXED_SECONDS", "60"))
    if not 60 <= duration <= 3600:
        raise ValueError("Choose 60–3600 seconds for the isolated mixed workload")
    if not __debug__:
        raise RuntimeError("Load validation requires assertions")
    assert (
        hashlib.sha256(ZIP.read_bytes()).hexdigest()
        == ZIP.with_suffix(".zip.sha256").read_text().split()[0]
    )
    with tempfile.TemporaryDirectory(prefix="ember-load-") as directory:
        root = Path(directory)
        with zipfile.ZipFile(ZIP) as package:
            package.extractall(root)
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("AEGIS_", "EMBER_", "COMPOSE_"))
        }
        env["COMPOSE_PROJECT_NAME"] = "emberload" + secrets.token_hex(8)

        def run(*cmd, **options):
            subprocess.run(cmd, cwd=root, env=env, check=True, **options)

        deploy = [sys.executable, "scripts/deploy.py"]
        run(*deploy, "init")
        certificates(root)
        if os.getenv("RUNNER_ENVIRONMENT") == "github-hosted" and sys.platform=="linux":
            tls = root / "tls"
            run("sudo","chgrp","101",str(tls),str(tls/"privkey.pem"),str(tls/"fullchain.pem"))
            tls.chmod(0o750)
            for pem in tls.glob("*.pem"):
                pem.chmod(0o640)
        path = root / ".env"
        values = dict(
            AEGIS_PORT="18443",
            AEGIS_TLS="on",
            AEGIS_ORIGIN=ORIGIN,
            EMBER_ADMIN_EMAIL=OWNER,
        )
        lines = path.read_text().splitlines()
        path.write_text(
            "\n".join(
                f"{key}={values[key]}"
                if (key := line.partition("=")[0]) in values
                else line
                for line in lines
            )
            + "\n"
        )
        run(*deploy, "check")
        try:
            run(*deploy, "up")
            run(*deploy, "diagnose")
            exercise(root, run, duration)
            run(*deploy, "diagnose")
        finally:
            run("docker", "compose", "down", "--volumes", "--rmi", "local")


if __name__ == "__main__":
    main()
