"""Upgrade one running Linux Emberwatch ZIP installation. Python 3.10+, Docker Compose v2."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time
from urllib.request import Request, urlopen
from zipfile import ZipFile

REPO = "dhruvpatel848/special-octo-winner"
ZIP = "Emberwatch-observation.zip"
SERVICES = ("backend", "frontend")
ROOT = Path.cwd()
STORE = ROOT / ".ember-upgrades"
PENDING = STORE / "pending.json"
CURRENT = STORE / "current.json"
GATE = ROOT / "upgrade-gate" / "closed"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def fetch(url, limit):
    with urlopen(Request(url, headers={"User-Agent": "Emberwatch-upgrade"}), timeout=60) as response:
        require(response.url.startswith("https://"), "Expected an HTTPS release.")
        data = response.read(limit + 1)
        require(len(data) <= limit, "Download exceeds size limit.")
        return data


class NoRelease(RuntimeError):
    pass


def latest(preview):
    releases = json.loads(fetch(f"https://api.github.com/repos/{REPO}/releases?per_page=100", 8 << 20))
    choices = [r for r in releases if not r["draft"] and (preview or not r["prerelease"])
               and any(a["name"] == ZIP for a in r["assets"])]
    if not choices:
        raise NoRelease("No eligible release found. Use --prerelease only for evaluation installations.")
    release = max(choices, key=lambda r: (r["published_at"], r["id"]))
    tag = release["tag_name"]
    require(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,100}", tag), "Unexpected tag.")
    assets = {a["name"]: a for a in release["assets"] if a["state"] == "uploaded"}
    require(ZIP in assets and ZIP+".sha256" in assets, "Release upload incomplete. Retry later.")
    digest = assets[ZIP].get("digest", "")
    require(re.fullmatch("sha256:[0-9a-f]{64}", digest), "Missing GitHub artifact digest.")
    return dict(tag=tag, published=release["published_at"], id=release["id"], sha256=digest[7:])


def download(release, work):
    url = f"https://github.com/{REPO}/releases/download/{release['tag']}/{ZIP}"
    checksum = fetch(url+".sha256", 256).decode("ascii").split()
    require(checksum == [release["sha256"], ZIP], "Published checksums disagree.")
    data = fetch(url, 128 << 20)
    require(hashlib.sha256(data).hexdigest() == checksum[0], "Archive checksum mismatch.")
    path = work / ZIP
    path.write_bytes(data)
    return path


def extract(path, stage):
    with ZipFile(path) as archive:
        names = archive.namelist()
        require(len(names) == len(set(names)) <= 5000 and
                sum(i.file_size for i in archive.infolist()) <= 512 << 20, "Unexpected archive size.")
        for info in archive.infolist():
            name = info.filename
            require(re.fullmatch(r"[a-zA-Z0-9._/-]+", name) and
                    not set(name.split("/")) & {"", ".", "..", ".env"} and
                    (name in {"docker-compose.yml", ".env.example"} or
                     ("/" not in name and name.endswith(".md")) or
                     name.split("/")[0] in {"backend", "frontend", "scripts", "sandbox"}) and
                    (info.external_attr >> 16) & 0o170000 != 0o120000, "Unexpected archive path.")
        require({"scripts/deploy.py", "scripts/upgrade.py", "scripts/storage.py", "docker-compose.yml",
                 "backend/Dockerfile", "frontend/Dockerfile"} <= set(names), "Incomplete release.")
        archive.extractall(stage)
        for item in stage.rglob("*"):
            item.chmod(0o755 if item.is_dir() else 0o644)
        require("/run/upgrade-gate/closed" in (stage/"frontend/nginx.conf").read_text()
                and "/run/upgrade-gate" in (stage/"docker-compose.yml").read_text(),
                "This release predates safe automated upgrades.")


def write_json(path, data):
    temporary = path.with_suffix(".tmp")
    with temporary.open("w") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    temporary.replace(path)
    if os.name == "nt":  # Test harness on Docker Desktop
        return
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def run(*args, cwd=ROOT, capture=False, **kwargs):
    result = subprocess.run(args, cwd=cwd, check=True,
                            **({"stdout": subprocess.PIPE} if capture else {}), **kwargs)
    return result.stdout.decode().strip() if capture else None


def compose(*args, cwd=ROOT, project=None, **kwargs):
    prefix = ("-p", project) if project else ()
    return run("docker", "compose", "-f", "docker-compose.yml", *prefix, *args, cwd=cwd, **kwargs)


def config(cwd=ROOT, project=None):
    return json.loads(compose("--profile", "maintenance", "config", "--format", "json",
                              cwd=cwd, project=project, capture=True))


def inspect(service, project):
    cid = compose("ps", "-q", service, project=project, capture=True, timeout=20)
    require(re.fullmatch("[0-9a-f]{12,64}", cid), f"Expected one running {service}.")
    return json.loads(run("docker", "inspect", cid, capture=True, timeout=20))[0]


def check_running(project, volume, images=None):
    found = {}
    for service in SERVICES:
        info = inspect(service, project)
        require(info["State"]["Health"]["Status"] == "healthy", f"{service} is not healthy.")
        require(info["Config"]["Labels"]["com.docker.compose.project"] == project, "Wrong Compose project.")
        found[service] = info["Image"]
        if images:
            require(found[service] == images[service], f"Unexpected {service} image.")
        if service == "backend":
            require(not any(v.startswith("EMBER_INSTANCE=") for v in info["Config"]["Env"]),
                    "Stop the HA overlay and return to standard Compose before upgrading.")
            require(any(m["Destination"] == "/data" and m.get("Name") == volume for m in info["Mounts"]),
                    "Running backend does not use the configured data volume.")
            require(not any(v.startswith("EMBER_GCP_DISPATCH=") and v != "EMBER_GCP_DISPATCH=off"
                            for v in info["Config"]["Env"]), "Disable live dispatch before upgrading.")
    return found


def start(project, volume, tags):
    images = {}
    for service in SERVICES:
        images[service] = run("docker", "image", "inspect", "--format", "{{.Id}}", tags[service], capture=True)
        run("docker", "tag", tags[service], project+"-"+service)
    for service in SERVICES:
        compose("up", "-d", "--no-build", "--no-deps", "--force-recreate", service, project=project)
        deadline = time.monotonic() + 600
        while True:
            state = inspect(service, project)["State"]
            if state["Health"]["Status"] == "healthy":
                break
            require(time.monotonic() < deadline and state["Health"]["Status"] != "unhealthy",
                    f"{service} did not become healthy.")
            time.sleep(3)
    check_running(project, volume, images)
    compose("exec", "-T", "frontend", "wget", "-q", "-O", "/dev/null",
            "http://127.0.0.1:8081/", project=project, timeout=15)
    compose("exec", "-T", "frontend", "wget", "-q", "-O", "/dev/null",
            "http://127.0.0.1:8081/readyz", project=project, timeout=15)


# Unpack the authenticated backup into a new volume without the disaster restore
# path's intentional revocation of logins, connectors and approvals.
CLONE = """
import storage as s, os, sys, tempfile, tarfile
lock = s.hold_volume(s.ROOT)
if any(s.ROOT.iterdir()):
    raise RuntimeError('Upgrade destination must be empty')
with tempfile.TemporaryFile(dir=s.ROOT) as tmp:
    s.unpack_stream(sys.stdin.buffer, tmp, os.environ['AEGIS_BACKUP_KEY'])
    tmp.seek(0)
    with tarfile.open(fileobj=tmp, mode='r:gz') as archive:
        if any(not (m.isfile() or m.isdir()) for m in archive):
            raise RuntimeError('Unexpected archive member')
        archive.extractall(s.ROOT, filter='data')
s.validate(s.ROOT)
"""


def copy_volume(work, state, key):
    backup = work / "data.aegis"
    require(not run("docker", "ps", "-q", "--filter", "volume="+state["old"], capture=True),
            "Another container is using the data volume.")
    def job(volume, image, *command, **streams):
        run("docker", "run", "--rm", "-i", "--network", "none", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "-e", "AEGIS_BACKUP_KEY",
            "--mount", f"type=volume,src={volume},dst=/data", image, "python", *command,
            env=dict(os.environ, AEGIS_BACKUP_KEY=key), **streams)
    with backup.open("xb") as out:
        job(state["old"], state["saved"]["backend"], "storage.py", "backup", stdout=out,
            stdin=subprocess.DEVNULL)
        out.flush()
        os.fsync(out.fileno())
    require(backup.stat().st_size, "Backup was empty.")
    run("docker", "volume", "create", state["new"])
    with backup.open("rb") as source:
        job(state["new"], state["candidate"]["backend"], "-c", CLONE, stdin=source)
    print("Encrypted backup verified on a new volume.", flush=True)

def rollback(state):
    project = state["project"]
    work = STORE / state["run"]
    print("Restoring previous release and volume.", flush=True)
    if state["phase"] == "swap":
        # Use the original compose file even if interrupted during file replacement.
        run("docker", "compose", "-p", project, "-f", str(work/"original.yml"),
            "--project-directory", str(ROOT), "stop", *SERVICES)
        for name in state["files"]:
            old, current = work/"previous"/name, ROOT/name
            if old.exists() or name not in state["existed"]:
                if current.exists():
                    current.replace(work/"failed"/name)
                if old.exists():
                    old.replace(current)
        start(project, state["old"], state["saved"])
    else:
        compose("start", *SERVICES, project=project)
        wait_for(project, state["old"], state["images"])
    GATE.unlink(missing_ok=True)
    PENDING.unlink()
    print("Rollback verified. The old installation is healthy.", flush=True)


def wait_for(project, volume, images):
    deadline = time.monotonic() + 600
    while True:
        try:
            check_running(project, volume, images)
            return
        except (RuntimeError, subprocess.CalledProcessError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(3)


def commit(state):
    record = dict(state["release"])
    if state.get("prior") and not state.get("reverse"):
        record["previous"] = state["prior"]
    write_json(CURRENT, record)
    GATE.unlink(missing_ok=True)
    PENDING.unlink()


def upgrade(release, reverse=False):
    require(not os.environ.get("COMPOSE_FILE"), "Unset COMPOSE_FILE. Only stock ZIP deployments are supported.")
    cfg = config()
    project = cfg["name"]
    old = cfg["volumes"]["observation-data"]["name"]
    images = check_running(project, old)
    running = dict(line.split("=", 1) for line in inspect("backend", project)["Config"]["Env"] if "=" in line)
    for key in ("AEGIS_INTEGRATION_KEY", "EMBER_ADMIN_EMAIL", "AEGIS_ORIGIN", "AEGIS_ADMIN_TOKEN"):
        require(running.get(key) == cfg["services"]["backend"]["environment"].get(key),
                f"Current configuration differs from the running service for {key}.")
    require(cfg["services"]["backend"]["environment"].get("EMBER_GCP_DISPATCH", "off") == "off",
            "Live dispatch must be off.")
    require(not (ROOT/".git").exists() and not (ROOT/"backend/data").exists(),
            "Use a dedicated ZIP installation, not a checkout or host database.")
    require(not any((ROOT/name).exists() for name in ("compose.override.yaml","compose.override.yml",
            "docker-compose.override.yml","docker-compose.override.yaml")), "Custom Compose overrides require manual review.")
    stamp = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(5)
    work = STORE / stamp
    work.mkdir(mode=0o700)
    stage = work / "candidate"
    shutil.copyfile(Path(__file__), work/"recover.py")
    print(f"Preparing {release['tag']}. Recovery files in {work}", flush=True)
    extract(download(release, work), stage)
    files = sorted(p.name for p in stage.iterdir())
    for name in files:
        require(not (ROOT/name).is_symlink(), "Unexpected link in installation.")
    for name in ("previous", "failed", "settings"):
        (work/name).mkdir()
    for dest in (stage, work/"settings"):
        shutil.copyfile(ROOT/".env", dest/".env")
        (dest/".env").chmod(0o600)
        if (ROOT/"tls").is_dir():
            shutil.copytree(ROOT/"tls", dest/"tls")
    shutil.copyfile(ROOT/"docker-compose.yml", work/"original.yml")
    # Keep the original Compose project. An explicit volume name makes the
    # selected copy survive subsequent deploy.py runs and backup commands.
    new = "ember-data-" + stamp
    manifest = stage/"docker-compose.yml"
    text = manifest.read_text()
    require(text.count("  observation-data: {}") == 1, "Unsupported release volume layout.")
    manifest.write_text(text.replace("  observation-data: {}", f"  observation-data:\n    external: true\n    name: {new}"))
    temp_project = "emberbuild" + secrets.token_hex(8)
    candidate = config(stage, project)
    require(candidate["services"]["backend"]["environment"].get("EMBER_GCP_DISPATCH") == "off"
            and candidate["volumes"]["observation-data"]["name"] == new, "Unsafe candidate configuration.")
    for key in ("AEGIS_INTEGRATION_KEY","EMBER_ADMIN_EMAIL","AEGIS_ORIGIN","AEGIS_ADMIN_TOKEN"):
        require(candidate["services"]["backend"]["environment"].get(key) ==
                cfg["services"]["backend"]["environment"].get(key), f"Unexpected change to {key}.")
    run(sys.executable, "scripts/deploy.py", "check", cwd=stage)
    compose("build", *SERVICES, cwd=stage, project=temp_project)
    (stage/".env").unlink()
    if (stage/"tls").is_dir():
        shutil.rmtree(stage/"tls")
    prior = json.loads(CURRENT.read_text()) if CURRENT.exists() else {}
    prior.pop("previous", None)
    if prior.get("sha256")==release["sha256"]:
        prior = {}
    state = dict(project=project, old=old, new=new, run=stamp, files=files, images=images,
                 prior=prior, reverse=reverse,
                 existed=[name for name in files if (ROOT/name).exists()], release=release,
                 phase="backup", saved={}, candidate={})
    for service in SERVICES:
        state["saved"][service] = "ember-rollback-"+service+":"+stamp
        run("docker", "tag", images[service], state["saved"][service])
        state["candidate"][service] = temp_project+"-"+service
        run("docker", "image", "inspect", state["candidate"][service], capture=True)
    check_running(project, old, images)
    control = STORE/"control"
    control.mkdir(exist_ok=True)
    require(not control.is_symlink(), "Unexpected socket directory.")
    control.chmod(0o755)
    GATE.parent.mkdir(exist_ok=True)
    require(not GATE.parent.is_symlink(), "Gate directory must not be a symlink.")
    GATE.parent.chmod(0o755)
    require(not GATE.exists(), "An existing maintenance flag requires review.")
    require((ROOT/".env").read_bytes() == (work/"settings"/".env").read_bytes(), "Settings changed during build.")
    write_json(work/"metadata.json", state)
    write_json(PENDING, state)
    try:
        compose("stop", "frontend", "backend", project=project)
        copy_volume(work, state, cfg["services"]["maintenance"]["environment"]["AEGIS_BACKUP_KEY"])
        GATE.touch()
        state["phase"] = "swap"
        write_json(PENDING, state)
        for name in files:
            if name in state["existed"]:
                (ROOT/name).replace(work/"previous"/name)
            (stage/name).replace(ROOT/name)
        print("Migrating the verified copy and checking both services.", flush=True)
        start(project, new, state["candidate"])
        state["phase"] = "verified"
        write_json(PENDING, state)
        commit(state)
    except BaseException:
        recover()
        raise
    print("Upgrade verified. Previous images, volume and backup retained.", flush=True)


def recover():
    if PENDING.exists():
        state = json.loads(PENDING.read_text())
        if state["phase"] == "verified":
            commit(state)
        else:
            rollback(state)


def schedule(preview, remove):
    """Opt-in per-user timer. Do not edit system units or the user's crontab."""
    name = "emberwatch-upgrade-" + hashlib.sha256(os.fsencode(ROOT)).hexdigest()[:12]
    units = Path(os.environ.get("XDG_CONFIG_HOME", Path.home()/".config"))/"systemd/user"
    service, timer = (units/(name+ext) for ext in (".service", ".timer"))
    marker = "# Generated by Emberwatch for " + str(ROOT)
    require(re.fullmatch(r"/[a-zA-Z0-9_./-]+", str(ROOT)), "Use a simple absolute installation path for scheduling.")
    for path in (service, timer):
        require(not path.is_symlink() and (not path.exists() or path.read_text().startswith(marker+"\n")),
                "A conflicting user unit exists.")
    ctl = ("systemctl", "--user")
    if remove:
        if timer.exists():
            run(*ctl, "disable", "--now", timer.name)
        timer.unlink(missing_ok=True)
        service.unlink(missing_ok=True)
        run(*ctl, "daemon-reload")
        return
    require(not PENDING.exists() and CURRENT.exists(), "Complete a manual upgrade first.")
    run(*ctl, "show", "--property=Version", capture=True)
    units.mkdir(parents=True, exist_ok=True)
    service.write_text(marker+f"""
[Unit]
Description=Check Emberwatch releases and upgrade this installation
[Service]
Type=oneshot
WorkingDirectory={ROOT}
ExecStart=/usr/bin/env python3 scripts/upgrade.py{" --prerelease" if preview else ""}
UMask=0077
""")
    timer.write_text(marker+"""
[Unit]
Description=Check for Emberwatch releases at 03:00 local time
[Timer]
OnCalendar=*-*-* 03:00:00
Persistent=false
[Install]
WantedBy=timers.target
""")
    run(*ctl, "daemon-reload")
    run(*ctl, "enable", "--now", timer.name)
    print(f"Daily check enabled at 03:00 local time. Check systemctl --user status {timer.name}")


def enable_ui():
    """Explicitly provision the Linux manager under the existing Docker operator."""
    require(re.fullmatch(r"/[a-zA-Z0-9_./-]+", str(ROOT)), "Use a simple absolute installation path.")
    require((ROOT/"scripts/upgrade_manager.py").is_file(), "Install an update-capable release first.")
    cfg = config()
    check_running(cfg["name"], cfg["volumes"]["observation-data"]["name"])
    require((ROOT.stat().st_uid == os.getuid()) and not ROOT.stat().st_mode & 0o022,
            "Use a private installation owned by the deployment account.")
    suffix = hashlib.sha256(os.fsencode(ROOT)).hexdigest()[:12]
    units = Path(os.environ.get("XDG_CONFIG_HOME", Path.home()/".config"))/"systemd/user"
    old_timer = units/f"emberwatch-upgrade-{suffix}.timer"
    require(not old_timer.exists(), "Remove the legacy CLI timer with --remove-timer before enabling UI scheduling.")
    system = os.getuid() == 0
    ctl = ["systemctl"] if system else ["systemctl","--user"]
    if system:
        units = Path("/etc/systemd/system")
    units.mkdir(parents=True,exist_ok=True)
    unit = units/f"emberwatch-manager-{suffix}.service"
    marker = "# Emberwatch update manager for "+str(ROOT)
    require(not unit.is_symlink() and (not unit.exists() or unit.read_text().startswith(marker+"\n")),
            "A conflicting system service exists.")
    run(*ctl,"show","--property=Version",capture=True)
    host = STORE/"host"
    host.mkdir(exist_ok=True)
    for script in ("upgrade.py","upgrade_manager.py"):
        tmp = host/(script+".new")
        shutil.copyfile(ROOT/"scripts"/script,tmp)
        tmp.replace(host/script)
    unit.write_text(marker+f"""
[Unit]
Description=Emberwatch local update manager
After=docker.service network-online.target
[Service]
Type=simple
WorkingDirectory={ROOT}
Environment=COMPOSE_PROJECT_NAME={cfg["name"]}
ExecStart=/usr/bin/env python3 -u {host}/upgrade_manager.py
UMask=0077
Restart=on-failure
RestartSec=10
[Install]
WantedBy={"multi-user.target" if system else "default.target"}
""")
    run(*ctl,"daemon-reload")
    run(*ctl,"enable",unit.name)
    run(*ctl,"restart",unit.name)
    print("Manager installed. Open Settings > Updates. Service:",unit.name)


def main():
    import fcntl
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prerelease", action="store_true", help="Include evaluation builds")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--enable-ui", action="store_true", help="Install the Linux Settings update manager")
    mode.add_argument("--daily", action="store_true", help="Schedule a daily 03:00 check with user systemd")
    mode.add_argument("--remove-timer", action="store_true", help="Remove this installation's daily check")
    mode.add_argument("--check", action="store_true", help="Only report release availability")
    args = parser.parse_args()
    os.umask(0o077)
    require(not (ROOT/"upgrade-gate").is_symlink(), "Gate directory must be local.")
    require((ROOT/".env").is_file() and (PENDING.exists() or (ROOT/"scripts/deploy.py").is_file()),
            "Run from your existing Emberwatch ZIP installation.")
    STORE.mkdir(mode=0o700, exist_ok=True)
    require(not STORE.is_symlink() and STORE.stat().st_mode & 0o077 == 0, "Secure .ember-upgrades with mode 700.")
    with (STORE/"lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.daily:
            require(not (STORE/"host/upgrade_manager.py").exists(), "Use Settings to schedule updates.")
        if args.daily or args.remove_timer:
            schedule(args.prerelease, args.remove_timer)
            return
        if PENDING.exists():
            require(not args.check, "Interrupted upgrade. Rerun without --check to recover.")
            recover()
            return
        if args.enable_ui and (ROOT/"scripts/upgrade_manager.py").is_file() and CURRENT.exists():
            enable_ui()
            return
        release = latest(args.prerelease)
        if CURRENT.exists():
            prior = json.loads(CURRENT.read_text())
            if prior["sha256"] == release["sha256"]:
                if args.enable_ui:
                    enable_ui()
                print("Already installed", prior["tag"])
                return
            require((release["published"], release["id"]) > (prior["published"], prior["id"])
                    and release["tag"] != prior["tag"], "Refusing a downgrade or replaced release.")
        print("Available", release["tag"], release["sha256"], flush=True)
        if not args.check:
            signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
            upgrade(release)
            if args.enable_ui:
                enable_ui()


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"Upgrade stopped: {exc}")
