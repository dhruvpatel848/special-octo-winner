"""Scheduled cold backup for the standard single-writer Compose installation."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
from contextlib import contextmanager
import subprocess
import sys
import time

import upgrade as u


def rotate(folder, prefix, archive, keep):
    # Never delete a path supplied by another operator or another project.
    owned = re.compile(re.escape(prefix) + r"[0-9]{8}T[0-9]{6}Z-[a-f0-9]{24}\.aegis")
    previous = sorted((p for p in folder.iterdir() if p != archive and owned.fullmatch(p.name)
                       and not p.is_symlink() and p.is_file()), reverse=True)
    for old in previous[keep-1:]:
        old.unlink()


def single_writer(project, volume):
    active = u.inspect("backend", project)
    u.require("EMBER_GCP_DISPATCH=off" in active["Config"]["Env"], "Dispatch must be off")
    running = u.run("docker", "ps", "-q", "--no-trunc", "--filter", "volume="+volume,
                    capture=True).splitlines()
    u.require(running == [active["Id"]], "Additional volume users")
    services = u.run("docker", "ps", "-a", "--filter", "label=com.docker.compose.project="+project,
                     "--format", '{{.Label "com.docker.compose.service"}}', capture=True)
    u.require(set(services.splitlines()) == set(u.SERVICES), "Unexpected services")


def pair(project,volume):
    overlay=("-f","scripts/ha/docker-compose.ha.yml")
    ids=set()
    image=None
    for name in ("backend","standby"):
        cid=u.compose(*overlay,"ps","-q",name,project=project,capture=True)
        u.require(re.fullmatch("[a-f0-9]{12,64}",cid),"Expected one service")
        info=json.loads(u.run("docker","inspect",cid,capture=True))[0]
        env=info["Config"]["Env"]
        u.require(info["State"]["Health"]["Status"]=="healthy" and "EMBER_INSTANCE="+name in env
                  and "EMBER_GCP_DISPATCH=off" in env and info["Config"]["Labels"]["com.docker.compose.project"]==project
                  and any(m["Destination"]=="/data" and m.get("Name")==volume for m in info["Mounts"]),
                  "Wrong HA deployment")
        ids.add(info["Id"])
        image=image or info["Image"]
    running=u.run("docker","ps","-q","--no-trunc","--filter","volume="+volume,capture=True)
    u.require(set(running.splitlines())==ids and len(ids)==2,"Unexpected volume users")
    u.compose(*overlay,"exec","-T","frontend","wget","-q","-O","/dev/null",
              "http://127.0.0.1:8081/readyz",project=project,timeout=20)
    return {"backend":image}


@contextmanager
def replica_directory(folder, target):
    """Pin the destination filesystem before interrupting service."""
    if target is None:
        yield None
        return
    u.require(sys.platform == "linux" and target.is_absolute() and target.resolve(strict=True) == target
              and not target.is_relative_to(u.ROOT), "Use an independent Linux directory")
    fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        u.require(info.st_dev not in (folder.stat().st_dev, u.ROOT.stat().st_dev)
                  and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                  "Expected separate owner-only storage")
        os.fsync(fd)
        yield fd
    finally:
        os.close(fd)


def replicate(archive, fd):
    name = archive.name
    partial = "." + name + "." + secrets.token_hex(12)
    digest = hashlib.sha256()
    writer = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    try:
        with os.fdopen(writer, "wb") as out, archive.open("rb") as source:
            for chunk in iter(lambda: source.read(1024**2), b""):
                digest.update(chunk)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        check = hashlib.sha256()
        with os.fdopen(os.open(partial, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd), "rb") as copy:
            for chunk in iter(lambda: copy.read(1024**2), b""):
                check.update(chunk)
        u.require(check.digest() == digest.digest(), "Backup copy mismatch")
        os.link(partial, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
    finally:
        os.unlink(partial, dir_fd=fd)
        os.fsync(fd)
    return digest.hexdigest()


def snapshot(folder, keep, progress, ha=False, replica=None):
    cfg = u.config()
    project = cfg["name"]
    volume = cfg["volumes"]["observation-data"]["name"]
    images = pair(project,volume) if ha else u.check_running(project, volume)
    overlay=("-f","scripts/ha/docker-compose.ha.yml") if ha else ()
    services=(*u.SERVICES,"standby") if ha else u.SERVICES
    if not ha:
        single_writer(project, volume)
    prefix = "ember-" + hashlib.sha256(project.encode()).hexdigest()[:16] + "-"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    archive = folder / (prefix + stamp + "-" + secrets.token_hex(12) + ".aegis")
    partial = archive.with_suffix(".partial")
    key = cfg["services"]["maintenance"]["environment"]["AEGIS_BACKUP_KEY"]
    job = ["docker", "run", "--rm", "-i", "--network", "none", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", "--read-only", "-e", "AEGIS_BACKUP_KEY"]
    env = dict(os.environ, AEGIS_BACKUP_KEY=key)
    try:
        with partial.open("xb") as sink:
            progress["stage"] = "backup"
            start = time.monotonic()
            try:
                u.compose(*overlay,"stop", *services, project=project, capture=True, timeout=180)
                u.require(not u.run("docker", "ps", "-q", "--filter", "volume="+volume, capture=True),
                          "Volume in use")
                u.run(*job, "--mount", "type=volume,src="+volume+",dst=/data",
                      images["backend"], "python", "storage.py", "backup",
                      stdin=subprocess.DEVNULL, stdout=sink, env=env)
                sink.flush()
                os.fsync(sink.fileno())
            finally:
                stage, progress["stage"] = progress["stage"], "restart"
                u.compose(*overlay,"start", *services, project=project, capture=True, timeout=300)
                if ha:
                    for attempt in range(60):
                        try:
                            pair(project,volume)
                            break
                        except (RuntimeError,subprocess.CalledProcessError):
                            if attempt==59:
                                raise
                            time.sleep(3)
                else:
                    u.wait_for(project, volume, images)
                progress["downtime_seconds"] = round(time.monotonic()-start, 2)
                progress["stage"] = stage
        progress["stage"] = "restore_drill"
        # --rm discards this anonymous volume. Only the encrypted stream enters the job.
        with partial.open("rb") as source:
            u.run(*job, "--volume", "/data", images["backend"], "python",
                  "storage.py", "restore", stdin=source, env=env, capture=True)
        progress["stage"] = "publish"
        progress["bytes"] = partial.stat().st_size
        partial.replace(archive)
        if os.name == "posix":
            fd = os.open(folder, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        if replica is not None:
            progress["stage"] = "replication"
            progress["replica_sha256"] = replicate(archive, replica)
            progress["archive"] = archive.name
        progress["stage"] = "retention"
        rotate(folder, prefix, archive, keep)
    finally:
        partial.unlink(missing_ok=True)
    progress["stage"] = "verified"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-dir", type=Path, required=True)
    parser.add_argument("--replica-dir", type=Path, help="Separate mounted Linux storage, mode 0700")
    parser.add_argument("--keep", type=int, default=14)
    parser.add_argument("--ha", action="store_true",help="Use the Linux HA overlay")
    parser.add_argument("--allow-downtime", action="store_true", required=True)
    args = parser.parse_args()
    progress = {"stage": "preflight"}
    os.umask(0o077)
    try:
        u.require(2 <= args.keep <= 10000, "Invalid retention")
        folder = args.backup_dir.resolve(strict=True)
        u.require(Path.cwd() == u.ROOT == Path(__file__).resolve().parents[1]
                  and folder.is_dir() and not folder.is_relative_to(u.ROOT), "Invalid directory")
        if os.name == "posix":
            import fcntl
            u.require(folder.stat().st_uid == os.getuid() and folder.stat().st_mode & 0o077 == 0,
                      "Insecure backup directory")
        with (u.STORE/"lock").open("a") as lease:
            if os.name == "posix":
                fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                import msvcrt
                msvcrt.locking(lease.fileno(), msvcrt.LK_NBLCK, 1)
            u.require(not u.PENDING.exists() and not u.GATE.exists(), "Maintenance pending")
            with replica_directory(folder, args.replica_dir) as fd:
                snapshot(folder, args.keep, progress, args.ha, fd)
    except Exception:
        print(json.dumps({"status":"failed", **progress}))
        return 1
    print(json.dumps({"status":"ok", **progress}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
