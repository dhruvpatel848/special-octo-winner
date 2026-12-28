"""Unit tests for live-host mode: IP classification, path scoping, policy decisions and correlation.
No emulation is run and nothing on the machine is changed."""
import os
import tempfile
from types import SimpleNamespace

import pytest

from app.host import detect, policy_live, probe


def _pols(**params):
    ids = [f"HP-{i:03d}" for i in range(1, 12)]
    return {pid: SimpleNamespace(enabled=True, params=params.get(pid, {})) for pid in ids}


@pytest.fixture
def policies(monkeypatch):
    monkeypatch.setattr(policy_live, "_on", lambda: _pols(**{"HP-004": {"min_confidence": 0.7, "min_sources": 2},
                                                             "HP-008": {"allow": ["wl-ops-portal"]}}))


def test_classify_ip():
    assert probe.classify_ip("203.0.113.66") == "documentation"
    assert probe.classify_ip("10.1.2.3") == "lan"
    assert probe.classify_ip("127.0.0.1") == "loopback"
    assert probe.classify_ip("8.8.8.8") == "internet"


def test_user_writable_scope():
    assert probe.in_user_writable(os.path.join(tempfile.gettempdir(), "x", "implant.py"))
    assert not probe.in_user_writable(r"C:\Windows\System32\svchost.exe")


def test_path_scope_respects_boundaries(tmp_path, monkeypatch):
    root = tmp_path / "Temp"
    monkeypatch.setattr(probe, "user_writable_roots", lambda: [root])
    assert probe.in_user_writable(str(root / "child"))
    assert not probe.in_user_writable(str(tmp_path / "TempOther" / "child"))
    assert not probe.in_user_writable(str(root / ".." / "outside"))
    assert not probe.in_user_writable(str(root))
    assert not probe.in_user_writable("relative/file")
    if os.name != "nt":
        assert not probe.in_user_writable(str(tmp_path / "temp" / "child"))


def test_never_kill_protected_or_platform(policies):
    lsass = next((p for p in probe.process_table().values() if p["name"].lower() == "lsass.exe"), None)
    if lsass:
        assert policy_live.evaluate({"type": "kill_process", "pid": lsass["pid"], "target": "lsass"})["decision"] == "deny"
    own = policy_live.evaluate({"type": "kill_process", "pid": os.getpid(), "target": "self", "untrusted": True})
    assert own["decision"] == "deny" and "HP-002" in own["policies"]


def test_kill_requires_approval_and_evidence(policies):
    strong = {"confidence": 0.95, "independent_sources": 3}
    weak = {"confidence": 0.4, "independent_sources": 1}
    a = {"type": "kill_process", "pid": 999999, "target": "PID 999999", "untrusted": True}
    assert policy_live.evaluate(a, strong)["decision"] == "require_approval"
    assert policy_live.evaluate(a, weak)["decision"] == "deny"


def test_quarantine_and_network_scope(policies):
    assert policy_live.evaluate({"type": "quarantine_file", "target": r"C:\Windows\System32\drivers\etc\hosts"})["decision"] == "deny"
    ok = policy_live.evaluate({"type": "quarantine_file", "target": os.path.join(tempfile.gettempdir(), "a.py")})
    assert ok["decision"] == "allow"
    blk = policy_live.evaluate({"type": "block_ip", "target": "203.0.113.66"}, {"confidence": 0.9, "independent_sources": 3})
    assert blk["decision"] == ("allow" if probe.is_admin() else "recommend_only")
    assert policy_live.evaluate({"type": "restart_service", "asset_id": "srv-other"})["decision"] == "deny"


def test_correlate_confidence_and_sources():
    f = [detect._f("HD-001", "1", "high", 0.75, "h", {"pids": [1]}, {}, "process"),
         detect._f("HD-003", "2", "critical", 0.9, "ip-203.0.113.66", {"pids": [1], "ips": ["203.0.113.66"]}, {}, "network"),
         detect._f("HD-005", "3", "critical", 0.95, "wl", {"files": ["index.html"]}, {}, "fim")]
    inc = detect.correlate(f, {1: {"pid": 1, "ppid": 0, "name": "x", "cmdline": []}})
    assert inc["independent_sources"] == 3 and inc["confidence"] > 0.85
    assert inc["root_pids"] == [1] and inc["c2_ips"] == ["203.0.113.66"] and inc["severity"] == "critical"
