"""Run backend tests with throwaway PostgreSQL databases. Set PG_BIN to the server binary directory."""
import os
import secrets
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

import psycopg


def run():
    binaries = Path(os.environ["PG_BIN"]).resolve()
    backend = Path(__file__).resolve().parents[1] / "backend"
    with tempfile.TemporaryDirectory(prefix="emberwatch-test-") as tmp:
        root = Path(tmp)
        data = root / "cluster"
        password = secrets.token_hex(32)
        secret = root / "init.pw"
        secret.write_text(password, encoding="ascii")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        subprocess.run([binaries/("initdb.exe" if os.name=="nt" else "initdb"), "-D", data, "-U", "runner", "--no-locale",
                        "-E", "UTF8", "-A", "scram-sha-256", "--pwfile", secret], check=True)
        secret.unlink()
        control = [binaries/("pg_ctl.exe" if os.name=="nt" else "pg_ctl"), "-D", data, "-w"]
        subprocess.run([*control, "-l", root/"server.log", "-o", f"-p {port} -h 127.0.0.1", "start"], check=True)
        try:
            base = f"postgresql://runner:{password}@127.0.0.1:{port}/"
            with psycopg.connect(base+"postgres", autocommit=True) as db:
                db.execute("CREATE DATABASE ledger")
                db.execute("CREATE DATABASE pilot")
            env = dict(os.environ, DEFENCE_TEST_POSTGRES_DSN=base+"ledger",
                       GCP_PILOT_IO_TEST_POSTGRES_DSN=base+"pilot")
            return subprocess.call([sys.executable, "-m", "pytest", *sys.argv[1:]], cwd=backend, env=env)
        finally:
            subprocess.run([*control, "-m", "fast", "stop"], check=True)


if __name__ == "__main__":
    raise SystemExit(run())
