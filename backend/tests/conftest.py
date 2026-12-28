import os
import shutil
import sys
import tempfile
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix="cyber-test-")
os.environ["CYBER_DATA_DIR"] = _TMP
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP) / "cyberdefense.db").as_posix()
os.environ["CHECKPOINT_DB"] = str(Path(_TMP) / "checkpoints.db")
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


def pytest_sessionfinish(session, exitstatus):
    # Windows cannot remove SQLite files while connections remain open.
    workflow = sys.modules.get("app.workflow")
    if workflow and workflow.manager is not None:
        workflow.manager.conn.close()
    snapshots = sys.modules.get("app.read_snapshot")
    if snapshots:
        snapshots.assets.close()
        snapshots.alerts.close()
    db = sys.modules.get("app.db")
    if db:
        db.engine.dispose()
    shutil.rmtree(_TMP)
