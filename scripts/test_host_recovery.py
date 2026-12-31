"""Exercise the release on an isolated Docker project with a new volume and keys."""
import json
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
            run(sys.executable, "scripts/verified_backup.py", *args, "--allow-downtime")
            assert len(list(backups.glob("*.aegis"))) == 1
            status = run(sys.executable, "scripts/host_health.py", *args, capture_output=True)
            assert json.loads(status.stdout)["checks"]["backup"]["status"] == "ok"
            print("PASS encrypted backup, isolated restore and healthy restart")
        finally:
            run("docker","compose","down","--volumes","--rmi","local")
