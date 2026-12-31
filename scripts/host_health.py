"""Read-only host checks for one observation installation. Run as its deployment account."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time

import deploy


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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-dir", type=Path, required=True)
    parser.add_argument("--max-backup-hours", type=int, default=24)
    parser.add_argument("--min-free-mib", type=int, default=2048)
    parser.add_argument("--min-free-percent", type=int, default=10)
    parser.add_argument("--require-manager", action="store_true")
    args = parser.parse_args(argv)
    if args.max_backup_hours < 1 or args.min_free_mib < 1 or not 1 <= args.min_free_percent <= 100:
        parser.error("Use positive thresholds and a free percentage between 1 and 100.")

    checks = deploy.diagnostics()
    alerts = [name for name, state in checks.items() if not deploy.healthy(state)]
    extra = {
        "install_disk": checked(local_disk, deploy.ROOT, args),
        "volume_disk": checked(volume_disk, args),
        "backup_disk": checked(local_disk, args.backup_dir, args),
        "backup": checked(backup_age, args),
        "update_manager": checked(manager, args),
    }
    alerts.extend(name for name, result in extra.items() if result["status"] not in {"ok", "not_configured"})
    print(json.dumps({"status": "alert" if alerts else "ok", "alerts": alerts, "checks": {**checks, **extra}}))
    return int(bool(alerts))


if __name__ == "__main__":
    sys.exit(main())
