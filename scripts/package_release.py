"""Assemble the single-host observation distribution from reviewed source paths."""
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "scripts/observation-files.txt"


def build():
    paths = MANIFEST.read_text(encoding="utf8").splitlines()
    if len(set(paths)) != len(paths):
        raise ValueError("Duplicate release entry")
    files = {}
    for path in paths:
        src = ROOT / path
        if (src.resolve() != src.absolute() or src.resolve().relative_to(ROOT).as_posix() != path
                or path in {"backend/app/seed.py", "backend/app/scenarios.py"}
                or (src.suffix not in {".py", ".md", ".tsx", ".ts", ".css", ".svg"}
                    and path not in {".env.example", "docker-compose.yml", "scripts/ha/docker-compose.ha.yml", "backend/requirements.txt",
                                     "backend/Dockerfile", "backend/Dockerfile.dockerignore",
                                     "frontend/.dockerignore", "frontend/Dockerfile", "frontend/nginx.conf", "frontend/start-nginx.sh",
                                     "frontend/index.html", "frontend/package.json", "frontend/package-lock.json",
                                     "frontend/tsconfig.json", "frontend/tsconfig.app.json", "frontend/tsconfig.node.json"})):
            raise ValueError(f"Unexpected release entry {path}")
        data = src.read_bytes()
        if path == ".env.example":
            for key in ("EMBER_ADMIN_EMAIL", "AEGIS_ADMIN_TOKEN", "AEGIS_INTEGRATION_KEY",
                        "AEGIS_BACKUP_KEY", "EMBER_SMTP_PASSWORD", "EMBER_SMTP_USER", "EMBER_SMTP_FROM", "EMBER_SMTP_HOST"):
                if [line for line in data.decode().splitlines() if line.strip().startswith(key)] != [key + "="]:
                    raise ValueError(f"Expected blank {key}")
        files["README.md" if path == "ORG_SETUP.md" else path] = data
    target = ROOT / "release/Emberwatch-observation.zip"
    target.parent.mkdir(exist_ok=True)
    with ZipFile(target, "w", ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    digest = sha256(target.read_bytes()).hexdigest()
    target.with_suffix(".zip.sha256").write_text(f"{digest}  {target.name}\n", encoding="ascii")
    print(target, len(files), digest)


if __name__ == "__main__":
    build()
