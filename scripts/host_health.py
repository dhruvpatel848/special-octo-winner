"""Read-only host checks for one observation installation. Run as its deployment account."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import stat
import subprocess
import sys
import time
from urllib.parse import urlsplit

import deploy
import upgrade


def capacity(total, free, args):
    if not 0 <= free <= total or total <= 0:
        return {"status": "unavailable"}
    low = free < args.min_free_mib * 2**20 or free * 100 < total * args.min_free_percent
    return {"status": "low" if low else "ok", "free_mib": free // 2**20,
            "free_percent": round(100 * free / total, 2)}


def local_disk(path, args):
    usage = shutil.disk_usage(path)
    return capacity(usage.total, usage.free, args)


def volume_disk(args):
    # Docker's data volume can live on a different filesystem from the deployment.
    probe = "import shutil; d=shutil.disk_usage('/data'); print(d.total, d.free)"
    result = deploy.compose("exec", "-T", "backend", "python", "-I", "-c", probe,
                            timeout=10, capture_output=True)
    total, free = map(int, result.stdout.split())
    return capacity(total, free, args)


def backup_age(args):
    # The operator publishes completed cold backups atomically into a dedicated directory.
    # This only checks metadata and framing. Full authentication requires a restore drill.
    newest = None
    for path in args.backup_dir.iterdir():
        if path.suffix != ".aegis":
            continue
        meta = path.lstat()
        if not stat.S_ISREG(meta.st_mode):
            return {"status": "unsafe_entry"}
        if newest is None or meta.st_mtime_ns > newest[0]:
            newest = (meta.st_mtime_ns, path)
    if newest is None:
        return {"status": "missing"}
    with newest[1].open("rb") as archive:
        magic = b"EMBERBACKUP2\n"
        if archive.read(len(magic)) != magic:
            return {"status": "invalid_format"}
        archive.seek(0, os.SEEK_END)
        size = archive.tell()
        archive.seek(max(0, size - 256))
        tail = archive.read(256)
        # A complete stream ends with a separate encrypted terminal frame.
        if size < 300 or not tail.endswith(b"\n") or b"\n" not in tail[:-1]:
            return {"status": "incomplete"}
    seconds = (time.time_ns() - newest[0]) // 10**9
    if seconds < 0:
        return {"status": "future_timestamp"}
    return {"status": "stale" if seconds > args.max_backup_hours * 3600 else "ok",
            "age_seconds": seconds, "bytes": size}


def manager(args):
    store = deploy.ROOT / ".ember-upgrades"
    if not args.require_manager:
        try:
            (store / "host").stat()
        except FileNotFoundError:
            return {"status": "not_configured"}
    suffix = hashlib.sha256(os.fsencode(deploy.ROOT)).hexdigest()[:12]
    ctl = ["systemctl"] if os.getuid() == 0 else ["systemctl", "--user"]
    result = subprocess.run([*ctl, "show", f"emberwatch-manager-{suffix}.service",
                             "--property=ActiveState,SubState,UnitFileState"],
                            check=True, capture_output=True, timeout=10)
    fields = dict(line.split("=", 1) for line in result.stdout.decode("ascii").splitlines())
    if fields.get("ActiveState") != "active" or fields.get("SubState") != "running":
        return {"status": "inactive"}
    if fields.get("UnitFileState") != "enabled":
        return {"status": "disabled"}
    if not (store / "control" / "manager.sock").is_socket():
        return {"status": "missing_socket"}
    return {"status": "ok"}


def checked(fn, *args):
    try:
        return fn(*args)
    except (OSError, ValueError, subprocess.SubprocessError, AttributeError):
        # A provider error may include environment data, paths, addresses or probe bodies.
        return {"status": "unavailable"}


def transmit(config, event):
    """Send only bounded probe results. Never redirect, proxy or log the secret URL."""
    url = urlsplit(config["url"])
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.fragment or url.port == 0 or "\\" in config["url"]):
        raise ValueError("Expected HTTPS")
    body = json.dumps(event, separators=(",", ":")).encode()
    headers = {"Content-Type": "application/json", "Idempotency-Key": event["id"]}
    if "token" in config:
        if not re.fullmatch(r"[!-~]{1,4096}", config["token"]):
            raise ValueError("Invalid bearer token")
        headers["Authorization"] = "Bearer " + config["token"]
    context = ssl.create_default_context(cafile=config.get("ca_file"))
    for attempt in range(3):
        connection = http.client.HTTPSConnection(url.hostname, url.port, timeout=5, context=context)
        try:
            path = (url.path or "/") + ("?" + url.query if url.query else "")
            connection.request("POST", path, body, headers)
            code = connection.getresponse().status
            if 200 <= code < 300:
                return
            if code < 500 and code not in (408, 429):
                break
        except ssl.SSLCertVerificationError:
            break
        except (OSError, http.client.HTTPException):
            pass
        finally:
            connection.close()
        if attempt < 2:
            time.sleep(2**attempt)
    raise RuntimeError("Webhook unavailable")


def notify(config_path, report):
    # URL, credentials, replay state and lock stay outside the installation.
    config_path = config_path.absolute()
    if config_path.parent.is_symlink() or not config_path.is_file() or config_path.is_symlink():
        raise ValueError("Invalid webhook path")
    if os.name == "posix":
        for path in (config_path, config_path.parent):
            if path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077:
                raise ValueError("Webhook directory and settings must be private")
    if config_path.stat().st_size > 16384:
        raise ValueError("Oversized webhook configuration")
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if (not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", config["site"])
            or set(config) - {"site", "url", "token", "ca_file"}):
        raise ValueError("Invalid webhook configuration")
    key = hashlib.sha256((config["site"] + "\n" + config["url"]).encode()).hexdigest()[:24]
    state = config_path.parent / ("delivery-" + key + ".json")
    with state.with_suffix(".lock").open("a") as lease:
        if os.name == "posix":
            import fcntl
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        else:
            import msvcrt
            msvcrt.locking(lease.fileno(), msvcrt.LK_NBLCK, 1)
        record = json.loads(state.read_text()) if state.exists() else {}
        def deliver(event):
            transmit(config, event)
            record.clear()
            record["sent"] = event["alerts"]
            upgrade.write_json(state, record)

        retried = "pending" in record
        if retried:
            deliver(record["pending"])
        alerts = sorted(report["alerts"])
        if record.get("sent") == alerts:
            return "sent" if retried else "unchanged"
        kind = "alert" if alerts else ("recovered" if record else "healthy")
        event = dict(site=config["site"], id=secrets.token_hex(16), event=kind,
                     observed_at=int(time.time()), checks=report["checks"], alerts=alerts)
        record["pending"] = event
        upgrade.write_json(state, record)
        deliver(event)
        return "sent"


def replica_status(args):
    from verified_backup import replica_directory
    with replica_directory(args.backup_dir, args.replica_dir) as fd:
        latest = max(args.backup_dir.glob("*.aegis"), key=lambda path: path.lstat().st_mtime_ns,
                     default=None)
        if latest is None or not stat.S_ISREG(latest.lstat().st_mode):
            return {"status": "missing_source"}
        try:
            remote = os.stat(latest.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return {"status": "missing_copy"}
        if not stat.S_ISREG(remote.st_mode) or remote.st_size != latest.lstat().st_size:
            return {"status": "mismatch"}
        volume = os.fstatvfs(fd)
        return capacity(volume.f_blocks * volume.f_frsize, volume.f_bavail * volume.f_frsize, args)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-dir", type=Path, required=True)
    parser.add_argument("--replica-dir", type=Path, help="Check secondary storage and most recent copy")
    parser.add_argument("--max-backup-hours", type=int, default=24)
    parser.add_argument("--min-free-mib", type=int, default=2048)
    parser.add_argument("--min-free-percent", type=int, default=10)
    parser.add_argument("--require-manager", action="store_true")
    parser.add_argument("--webhook-config", type=Path)
    parser.add_argument("--ha", action="store_true",help="Also monitor the second API container")
    args = parser.parse_args(argv)
    if args.max_backup_hours < 1 or args.min_free_mib < 1 or not 1 <= args.min_free_percent <= 100:
        parser.error("Use positive thresholds and a free percentage between 1 and 100.")

    checks = deploy.diagnostics()
    if args.ha:
        checks["standby"]=deploy.service_state("standby",ha=True)
    alerts = [name for name, state in checks.items() if not deploy.healthy(state)]
    extra = {
        "install_disk": checked(local_disk, deploy.ROOT, args),
        "volume_disk": checked(volume_disk, args),
        "backup_disk": checked(local_disk, args.backup_dir, args),
        "backup": checked(backup_age, args),
        "update_manager": checked(manager, args),
    }
    if args.replica_dir:
        extra["replica"] = checked(replica_status, args)
    alerts.extend(name for name, result in extra.items() if result["status"] not in {"ok", "not_configured"})
    report = {"status": "alert" if alerts else "ok", "alerts": alerts, "checks": {**checks, **extra}}
    if args.webhook_config:
        try:
            report["delivery"] = notify(args.webhook_config, report)
        except Exception:
            # Do not print request errors, which can contain credentials.
            report["delivery"] = "failed"
            print(json.dumps(report))
            return 2
    print(json.dumps(report))
    return int(bool(alerts))


if __name__ == "__main__":
    sys.exit(main())
