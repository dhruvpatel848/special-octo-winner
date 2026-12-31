"""One Linux host only. Kernel lease over the actual database directory."""
import os
from pathlib import Path
import sys
from urllib.request import urlopen

WAITING = Path("/tmp/waiting")


def start():
    import fcntl
    sys.path.insert(0, "/app/backend")
    import storage

    name = os.environ["EMBER_INSTANCE"]
    if (name not in {"backend", "standby"} or storage.ROOT != Path("/data")
            or os.environ.get("EMBER_GCP_DISPATCH") != "off"
            or os.environ.get("ENABLE_LEGACY_HOST_WRITES") != "0"
            or os.environ.get("DEFENCE_SANDBOX") != "0"):
        raise RuntimeError("HA requires a single observation volume and disabled writes")
    os.umask(0o077)
    WAITING.touch()
    lease = os.open(storage.ROOT, os.O_DIRECTORY | os.O_RDONLY)
    # Errors other than contention must stop startup. The kernel releases this
    # descriptor on process exit, including a crash during migration.
    fcntl.flock(lease, fcntl.LOCK_EX)
    os.set_inheritable(lease, True)
    WAITING.unlink()
    storage.migrate()
    # Nginx may inspect only this marker, never the database or integration keys.
    directory = Path("/home/aegis")
    directory.chmod(0o711)
    marker = directory / "standby"
    if name == "standby":
        marker.touch()
    else:
        marker.unlink(missing_ok=True)
    os.execv(sys.executable, [sys.executable, "-m", "uvicorn", "app.main:app",
                              "--host", "0.0.0.0", "--port", "8000", "--no-access-log"])


if __name__ == "__main__":
    if sys.argv[1:] == ["check"]:
        if not WAITING.exists():
            with urlopen("http://127.0.0.1:8000/readyz", timeout=3):
                pass
    else:
        start()
