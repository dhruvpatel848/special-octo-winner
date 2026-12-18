import os
import shutil
import sys
import tempfile
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix="cyber-test-")
os.environ["CYBER_DATA_DIR"] = _TMP
os.environ["SANDBOX_RUNTIME"] = str(Path(_TMP) / "sandbox")
os.environ["SANDBOX_BASE_PORT"] = os.environ.get("TEST_SANDBOX_BASE_PORT", "8781")
os.environ["LLM_MODE"] = "offline"
os.environ["DATA_SOURCE"] = "synthetic"  # scenario tests target the synthetic enterprise; live-host units are in test_live_host.py
os.environ.setdefault("DEMO_PACING", "1")
os.environ["GCP_DISCOVERY"] = "0"  # never call real cloud APIs from tests
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture(scope="session")
def client():
    from app.main import app
    with TestClient(app) as c:
        yield c
    shutil.rmtree(_TMP, ignore_errors=True)
