"""Run from a trusted host with Python 3.10+ and Docker Compose v2."""
import argparse
import base64
import json
import os
import re
from pathlib import Path
import secrets
import ssl
import subprocess
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
ENV = ROOT / ".env"


def initialize():
    (ENV.parent / "tls").mkdir(mode=0o700, exist_ok=True)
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


def check_installation(parser):
    # Validate effective values after Compose interpolation. Never print resolved secrets.
    services = json.loads(compose("--profile", "maintenance", "config", "--format", "json",
                                  stdout=subprocess.PIPE).stdout)["services"]
    env = services["backend"]["environment"]
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", env["EMBER_ADMIN_EMAIL"]):
        parser.error("Set EMBER_ADMIN_EMAIL to the administrator's email address.")
    if not re.fullmatch(r"[a-zA-Z0-9_-]{32,256}", env.get("AEGIS_ADMIN_TOKEN") or ""):
        parser.error("AEGIS_ADMIN_TOKEN must contain 32 to 256 URL-safe characters.")
    keys = [env["AEGIS_INTEGRATION_KEY"], services["maintenance"]["environment"]["AEGIS_BACKUP_KEY"]]
    if any(not re.fullmatch(r"[A-Za-z0-9_-]{43}=", key) for key in keys):
        parser.error("Integration and backup keys must each encode 32 bytes in URL-safe base64.")
    if base64.urlsafe_b64decode(keys[0]) == base64.urlsafe_b64decode(keys[1]):
        parser.error("Use separate integration and backup keys.")
    try:
        origin = urlsplit(env["AEGIS_ORIGIN"])
        port = origin.port
    except ValueError:
        parser.error("Invalid AEGIS_ORIGIN hostname or port.")
    if not origin.hostname or origin.username is not None or origin.path or origin.query or origin.fragment or port == 0:
        parser.error("Set AEGIS_ORIGIN to the exact browser origin without a path or trailing slash.")
    front = services["frontend"]
    tls = front.get("environment", {}).get("AEGIS_TLS", "off")
    if tls not in ("on", "off"):
        parser.error("AEGIS_TLS must be on or off.")
    if tls == "on":
        if origin.scheme != "https" or (port or 443) != int(front["ports"][0]["published"]):
            parser.error("Direct TLS requires HTTPS and a browser port matching AEGIS_PORT.")
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(ROOT / "tls/fullchain.pem", ROOT / "tls/privkey.pem", password=b"")
        except (OSError, ValueError):
            parser.error("Supply a readable TLS full chain and matching unencrypted private key in tls/.")
    elif front["ports"][0].get("host_ip", "127.0.0.1") != "127.0.0.1":
        parser.error("Only direct TLS may bind outside 127.0.0.1.")
    if origin.scheme != "https":
        if origin.scheme != "http" or origin.hostname not in ("127.0.0.1", "localhost", "::1"):
            parser.error("Use HTTPS for remote access.")
        if (port or 80) != int(services["frontend"]["ports"][0]["published"]):
            parser.error("Match the local HTTP port in AEGIS_ORIGIN to AEGIS_PORT.")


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
    if args.operation in ("check", "up"):
        check_installation(parser)
    else:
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

