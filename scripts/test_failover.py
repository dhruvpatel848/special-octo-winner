"""Crash the active container only within a fresh, disposable Compose project."""
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen
from zipfile import ZipFile

if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Require assertions")
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)/"install"
        backups=Path(tmp)/"backups"
        backups.mkdir(mode=0o700)
        with ZipFile(Path(__file__).resolve().parents[1]/"release/Emberwatch-observation.zip") as z:
            z.extractall(root)
        env={k:v for k,v in os.environ.items() if not k.startswith(("AEGIS_","EMBER_","COMPOSE_"))}
        project="ewfail"+secrets.token_hex(7)
        env.update(COMPOSE_PROJECT_NAME=project,AEGIS_PORT="18448",
                   AEGIS_ORIGIN="http://127.0.0.1:18448",EMBER_ADMIN_EMAIL="failover@example.org")
        def run(*cmd):
            return subprocess.run(cmd,cwd=root,env=env,check=True,stdout=subprocess.PIPE,text=True).stdout
        def compose(*cmd):
            return run("docker","compose","-f","docker-compose.yml","-f","scripts/ha/docker-compose.ha.yml",*cmd)
        def ready():
            for _ in range(120):
                try:
                    with urlopen(env["AEGIS_ORIGIN"]+"/readyz",timeout=3) as r:
                        if r.status==200:
                            return
                except OSError:
                    pass
                time.sleep(1)
            raise RuntimeError("Readiness timeout")
        run(sys.executable,"scripts/deploy.py","init")
        run(sys.executable,"scripts/ha/kubernetes.py","compose")
        try:
            compose("up","--build","-d")
            ready()
            for _ in range(2):
                active = compose("exec","-T","frontend","sh","-c",
                                 "if test -f /run/leader/standby; then echo standby; else echo backend; fi").strip()
                other = "standby" if active=="backend" else "backend"
                assert compose("exec","-T",active,"printenv","EMBER_GCP_DISPATCH").strip()=="off"
                compose("exec","-T",other,"test","-f","/tmp/waiting")
                compose("exec","-T",active,"touch","/data/recovery-proof")
                start=time.monotonic()
                compose("kill",active)
                ready()
                compose("exec","-T",other,"test","-f","/data/recovery-proof")
                compose("exec","-T",other,"test","!","-f","/tmp/waiting")
                print("PASS takeover",active,"to",other,round(time.monotonic()-start,2),flush=True)
                compose("start",active)
                for i in range(30):
                    if compose("exec","-T",active,"sh","-c","test -e /tmp/waiting && echo waiting || true").strip():
                        break
                    time.sleep(1)
                else:
                    raise RuntimeError("Previous leader did not return to standby")
            compose("up","-d","--wait","--wait-timeout","150")
            result=run(sys.executable,"scripts/verified_backup.py","--backup-dir",str(backups),
                       "--allow-downtime","--ha")
            assert len(list(backups.glob("*.aegis")))==1
            ready()
            print("PASS fenced pair backup and isolated restore",result)
            run(sys.executable,"scripts/host_health.py","--backup-dir",str(backups),"--ha")
        except Exception:
            print(compose("logs","--tail","8"))
            raise
        finally:
            compose("down","--volumes","--rmi","local")
