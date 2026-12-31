"""Exercise the release on an isolated Docker project with a new volume and keys."""
import json
import hashlib
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from zipfile import ZipFile

if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Require assertions")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)/"test"
        backups = Path(tmp)/"backups"
        backups.mkdir(mode=0o700)
        with ZipFile(Path(__file__).resolve().parents[1]/"release/Emberwatch-observation.zip") as archive:
            archive.extractall(root)
        env = {k:v for k,v in os.environ.items() if not k.startswith(("AEGIS_", "EMBER_", "COMPOSE_"))}
        env.update(COMPOSE_PROJECT_NAME="ewbackup"+secrets.token_hex(6), AEGIS_PORT="18449",
                   AEGIS_ORIGIN="http://127.0.0.1:18449", EMBER_ADMIN_EMAIL="ops@example.org")

        def run(*command, **kw):
            return subprocess.run(command, env=env, cwd=root, check=True, **kw)

        try:
            run(sys.executable, "scripts/deploy.py", "init")
            run(sys.executable, "scripts/deploy.py", "up")
            args = ("--backup-dir", str(backups))
            command = (sys.executable, "scripts/verified_backup.py", *args, "--allow-downtime")
            if sys.platform=="linux":
                refused = subprocess.run([*command,"--replica-dir",str(backups)],cwd=root,env=env,capture_output=True)
                assert refused.returncode == 1 and json.loads(refused.stdout)["stage"]=="preflight"
                with tempfile.TemporaryDirectory(dir="/dev/shm") as replica:
                    result = run(*command,"--replica-dir",replica,capture_output=True)
                    report = json.loads(result.stdout)
                    copy = Path(replica)/report["archive"]
                    assert copy.read_bytes() == (backups/copy.name).read_bytes()
                    assert hashlib.sha256(copy.read_bytes()).hexdigest() == report["replica_sha256"]
                    assert list(Path(replica).iterdir()) == [copy]
                    probe = [sys.executable,"scripts/host_health.py",*args,"--replica-dir",replica,
                             "--min-free-mib","1","--min-free-percent","1"]
                    assert json.loads(run(*probe,capture_output=True).stdout)["checks"]["replica"]["status"]=="ok"
                    copy.unlink()
                    failed = subprocess.run(probe,cwd=root,env=env,capture_output=True)
                    assert failed.returncode == 1 and "replica" in json.loads(failed.stdout)["alerts"]
                    print("PASS secondary storage preflight, publish and digest")
            else:
                run(*command)
            assert len(list(backups.glob("*.aegis"))) == 1
            status = run(sys.executable, "scripts/host_health.py", *args, capture_output=True)
            assert json.loads(status.stdout)["checks"]["backup"]["status"] == "ok"
            print("PASS encrypted backup, isolated restore and healthy restart")
        finally:
            run("docker","compose","down","--volumes","--rmi","local")
