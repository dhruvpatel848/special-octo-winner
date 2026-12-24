"""Run from a trusted host with Python 3.10+ and Docker Compose v2."""
import argparse
import base64
import os
from pathlib import Path
import secrets
import subprocess

ROOT = Path(__file__).resolve().parents[1]
ENV = ROOT / ".env"


def initialize():
    if ENV.exists():
        return
    template = (ROOT / ".env.example").read_text(encoding="utf8")
    for name in ("AEGIS_ADMIN_TOKEN", "AEGIS_INTEGRATION_KEY", "AEGIS_BACKUP_KEY"):
        value = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
        if name == "AEGIS_ADMIN_TOKEN":
            value = value.rstrip("=")
        template = template.replace(name+"=\n", name+"="+value+"\n")
    with os.fdopen(os.open(ENV, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(template)
    print("Created .env. Set EMBER_ADMIN_EMAIL before starting. Store these secrets separately and restrict file access.")


def compose(*args, **kwargs):
    return subprocess.run(["docker", "compose", "-f", "docker-compose.yml", *args], cwd=ROOT, check=True, **kwargs)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=["init", "up", "check", "backup", "restore"])
    parser.add_argument("file", type=Path, nargs="?")
    args = parser.parse_args()
    if args.operation == "init":
        initialize()
        return
    if not ENV.exists():
        parser.error("Run python scripts/deploy.py init first, or recover the original .env")
    compose("config", "--quiet")
    if args.operation == "up":
        compose("up", "--build", "--wait", "--wait-timeout", "240")
        print("Open AEGIS_ORIGIN from .env and select Activate account for first sign-in.")
    elif args.operation in ("backup", "restore"):
        if not args.file:
            parser.error("An archive path is required")
        if compose("ps", "--status", "running", "-q", "backend", stdout=subprocess.PIPE).stdout.strip():
            parser.error("Stop the stack first with docker compose stop")
        command = ["run", "--rm", "--no-deps", "-T", "maintenance", "python", "storage.py", args.operation]
        if args.operation == "backup":
            with args.file.open("xb") as f:
                try:
                    compose(*command, stdout=f)
                    if not f.tell():
                        raise RuntimeError("Empty backup")
                except BaseException:
                    f.close()
                    args.file.unlink(missing_ok=True)
                    raise
        else:
            with args.file.open("rb") as f:
                compose(*command, stdin=f)


if __name__ == "__main__":
    main()

