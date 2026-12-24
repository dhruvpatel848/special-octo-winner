"""Runtime configuration. All values can be overridden with environment variables or backend/.env."""
from __future__ import annotations

import os
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
ROOT_DIR = BACKEND_DIR.parent
SANDBOX_DIR = ROOT_DIR / "sandbox"


def _load_dotenv() -> None:
    env_file = BACKEND_DIR / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv()


class Settings:
    data_dir: Path = Path(os.environ.get("CYBER_DATA_DIR", BACKEND_DIR / "data"))
    db_url: str
    checkpoint_db: Path

    anthropic_api_key: str = os.environ.get("ANTHROPIC_API_KEY", "")
    anthropic_model: str = os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-5-5")
    ollama_url: str = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
    ollama_model: str = os.environ.get("OLLAMA_MODEL", "llama3.1")
    # auto | claude | ollama | offline
    llm_mode: str = os.environ.get("LLM_MODE", "auto")
    llm_timeout_s: float = float(os.environ.get("LLM_TIMEOUT_S", "25"))

    # live = real telemetry/detection/response on this machine (default) | synthetic = fictional enterprise demo
    data_source: str = os.environ.get("DATA_SOURCE", "live")
    legacy_host_writes: bool = os.environ.get("ENABLE_LEGACY_HOST_WRITES") == "1"

    # local | synthetic
    sandbox_mode: str = os.environ.get("SANDBOX_MODE", "local")
    sandbox_host: str = os.environ.get("SANDBOX_HOST", "127.0.0.1")
    sandbox_base_port: int = int(os.environ.get("SANDBOX_BASE_PORT", "8711"))
    # When sandbox services run as separate containers (docker compose) the backend
    # does not own their processes; it reaches them over HTTP only.
    sandbox_external: bool = os.environ.get("SANDBOX_EXTERNAL", "0") == "1"

    # Multiplier on presentation pacing. 5.0 makes a 1x demo last ~3-4 minutes (spec: 3-5 min);
    # higher simulation speeds divide it down. Tests run at high speed and are barely affected.
    demo_pacing: float = float(os.environ.get("DEMO_PACING", "5.0"))

    # Read-only GCP discovery. auto = on when GOOGLE_APPLICATION_CREDENTIALS points to a key file.
    gcp_discovery: str = os.environ.get("GCP_DISCOVERY", "auto")  # auto | 1 | 0
    # auto = your gcloud login if one is active, else the service-account key
    gcp_auth: str = os.environ.get("GCP_AUTH", "auto")  # auto | gcloud | service_account
    gcp_max_projects: int = int(os.environ.get("GCP_MAX_PROJECTS", "25"))
    gcp_project_ids: str = os.environ.get("GCP_PROJECT_IDS", "")  # default: key's project_id
    gcp_timeout_s: float = float(os.environ.get("GCP_TIMEOUT_S", "20"))

    cors_origins: list[str] = [
        origin.strip()
        for origin in os.environ.get(
            "CORS_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173",
        ).split(",")
        if origin.strip() and origin.strip() != "*"
    ]

    def __init__(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_url = os.environ.get("DATABASE_URL", f"sqlite:///{(self.data_dir / 'cyberdefense.db').as_posix()}")
        self.checkpoint_db = Path(os.environ.get("CHECKPOINT_DB", self.data_dir / "checkpoints.db"))
        self.sandbox_runtime = Path(os.environ.get("SANDBOX_RUNTIME", SANDBOX_DIR / "runtime"))
        self.sandbox_runtime.mkdir(parents=True, exist_ok=True)


settings = Settings()
