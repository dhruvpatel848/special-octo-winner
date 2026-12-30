"""Exercise the packaged launcher with a delayed backend in an isolated Compose project."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from zipfile import ZipFile

import hashlib

ZIP = Path(__file__).resolve().parents[1] / "release/Emberwatch-observation.zip"


def main():
    if not __debug__ or hashlib.sha256(ZIP.read_bytes()).hexdigest() != ZIP.with_suffix(".zip.sha256").read_text().split()[0]:
        raise RuntimeError("Enable assertions and verify the release checksum.")
    with tempfile.TemporaryDirectory(prefix="ember-start-") as folder:
        root = Path(folder)
        with ZipFile(ZIP) as archive:
            archive.extractall(root)
        env = {k:v for k,v in os.environ.items() if not k.startswith(("AEGIS_", "EMBER_", "COMPOSE_"))}
        env.update(COMPOSE_PROJECT_NAME="emberstart"+secrets.token_hex(8), AEGIS_PORT="18444",
                   AEGIS_BIND="127.0.0.1", AEGIS_ORIGIN="http://127.0.0.1:18444",
                   EMBER_ADMIN_EMAIL="owner@example.org")

        def deploy(*args, code=0):
            result = subprocess.run([sys.executable, "scripts/deploy.py", *args], env=env,
                                    cwd=root, text=True, stdout=subprocess.PIPE, timeout=600)
            assert result.returncode == code, (args, result.returncode)
            return result.stdout

        deploy("init")
        compose = root / "docker-compose.yml"
        original = compose.read_text()
        assert 'EMBER_GCP_DISPATCH: "off"' in original
        delay = '    command: ["sh", "-c", "sleep 32 && exec python storage.py serve"]'
        modified = original.replace("  backend:\n", "  backend:\n"+delay+"\n", 1)
        assert delay in modified
        compose.write_text(modified)
        try:
            deploy("up", "--wait-seconds", "15", code=2)
            report = json.loads(deploy("diagnose", code=1))
            assert report["backend"]["health"] == "starting" and report["frontend"]["status"] == "absent", report
            print("Timeout reported with proxy absent")
            deploy("up", "--wait-seconds", "120")
            assert all(item["health"] == "healthy" for item in json.loads(deploy("diagnose")).values())
            print("Delayed backend recovered, both services healthy")
        finally:
            subprocess.run(["docker", "compose", "down", "--volumes", "--rmi", "local"],
                           check=True, cwd=root, env=env)


if __name__ == "__main__":
    main()
