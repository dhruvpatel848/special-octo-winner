"""Run from a trusted host with Python 3.10+ and Docker Compose v2."""
import argparse
import base64
import json
import os
import re
from pathlib import Path
import secrets
import ssl
import time
import subprocess
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
ENV = ROOT / ".env"


def initialize():
    store = ENV.parent / ".ember-upgrades"
    store.mkdir(mode=0o700, exist_ok=True)
    (store / "control").mkdir(mode=0o755, exist_ok=True)
    (ENV.parent / "upgrade-gate").mkdir(mode=0o755, exist_ok=True)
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


SERVICES = ("backend", "frontend")
STATE_FORMAT = ("{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}} "
                "{{.State.Health.FailingStreak}}{{else}}none 0{{end}} "
                "{{.RestartCount}} {{.State.OOMKilled}} {{.State.ExitCode}}")


def service_state(service, *, ha=False):
    # Allowlist fields at source. Docker logs, probe output and Config.Env may contain secrets.
    try:
        overlay=("-f","scripts/ha/docker-compose.ha.yml") if ha else ()
        ids = compose(*overlay,"ps", "--all", "-q", service, capture_output=True, timeout=10).stdout.split()
        if not ids:
            return {"status": "absent"}
        if len(ids) != 1 or not re.fullmatch(rb"[0-9a-f]{12,64}", ids[0]):
            return {"status": "ambiguous"}
        info = subprocess.run(["docker", "inspect", "--type", "container", "--format", STATE_FORMAT,
                               ids[0].decode("ascii")], check=True, capture_output=True, timeout=10)
        status, health, failures, restarts, oom, exit_code = info.stdout.decode("ascii").split()
        if status not in {"created","running","restarting","paused","exited","dead","removing"} or (
                health not in {"none","starting","healthy","unhealthy"} or oom not in {"true","false"}):
            return {"status": "unavailable"}
        return dict(status=status, health=health, failed_checks=int(failures), restarts=int(restarts),
                    out_of_memory=oom == "true", exit_code=int(exit_code))
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"status": "unavailable"}


def healthy(state):
    return state["status"] == "running" and state.get("health") == "healthy"


def diagnostics():
    return {service: service_state(service) for service in SERVICES}


def wait_ready(service, seconds):
    start = time.monotonic()
    last = None
    while True:
        state = service_state(service)
        elapsed = time.monotonic() - start
        if state != last:
            print(f"{service} after {elapsed:.0f}s {json.dumps(state)}", flush=True)
            last = state
        if healthy(state):
            return
        if state["status"] in {"dead", "exited", "paused", "ambiguous"} or state.get("health") == "none":
            raise RuntimeError(f"{service} cannot become ready. Check the container state and health check.")
        if elapsed >= seconds:
            raise RuntimeError(f"{service} did not become healthy in {seconds}s. "
                               "Check host memory, volume access and local logs before retrying.")
        time.sleep(min(3, seconds - elapsed))


def start_stack(seconds, direct_tls=False):
    # Build time must not consume either service's readiness budget.
    compose("build", *SERVICES)
    if direct_tls:
        try:
            compose("run","--rm","--no-deps","-T","--entrypoint","sh","frontend","-ec",
                    "test -r /run/ember-tls/fullchain.pem && test -r /run/ember-tls/privkey.pem",
                    capture_output=True, timeout=45)
        except subprocess.CalledProcessError as exc:
            raise RuntimeError("TLS preflight failed. Check nginx directory traversal and certificate "
                               "read access as described in DEPLOYMENT.md.") from exc
    for service in SERVICES:
        compose("up", "--detach", "--no-build", "--no-deps", service)
        wait_ready(service, seconds)
    report = diagnostics()
    if not all(healthy(state) for state in report.values()):
        raise RuntimeError("A service lost readiness during startup. Inspect both services.")


def check_installation(parser):
    # Validate effective values after Compose interpolation. Never print resolved secrets.
    services = json.loads(compose("--profile", "maintenance", "config", "--format", "json",
                                  stdout=subprocess.PIPE).stdout)["services"]
    env = services["backend"]["environment"]
    if (not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", env["EMBER_ADMIN_EMAIL"])
            or env["EMBER_ADMIN_EMAIL"].lower().endswith((".invalid", ".localhost", ".test", ".example"))):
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
    return tls == "on"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=["init", "up", "check", "backup", "restore", "diagnose"])
    parser.add_argument("file", type=Path, nargs="?")
    parser.add_argument("--wait-seconds", type=int, default=240, help="Readiness budget per service, excluding builds")
    args = parser.parse_args()
    if not 15 <= args.wait_seconds <= 1800:
        parser.error("Use 15 to 1800 seconds per service.")
    if args.operation == "diagnose":
        report = diagnostics()
        print(json.dumps(report, indent=2))
        raise SystemExit(0 if all(healthy(state) for state in report.values()) else 1)
    if args.operation == "init":
        initialize()
        return
    if not ENV.exists():
        parser.error("Run python scripts/deploy.py init first, or recover the original .env")
    if args.operation in ("check", "up"):
        direct_tls = check_installation(parser)
    else:
        compose("config", "--quiet")
    if args.operation == "up":
        try:
            start_stack(args.wait_seconds, direct_tls)
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            print(json.dumps(diagnostics(), indent=2))
            parser.error(f"{exc} Run python scripts/deploy.py diagnose for service status.")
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

