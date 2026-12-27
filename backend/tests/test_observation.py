def test_read_only_observation_skips_unenrolled_workload(monkeypatch):
    from app.host import detect, probe, sync, workload
    monkeypatch.setattr(sync.settings, "legacy_host_writes", False)
    monkeypatch.setattr(probe, "host_identity", lambda: {
        "hostname": "runtime", "os": "Linux", "macs": [], "primary_ip": None,
        "python": "3", "cpus": 1, "memory_gb": 1, "admin": False,
    })
    monkeypatch.setattr(sync, "_posture", {})
    monkeypatch.setattr(probe, "sockets", lambda *, strict=False: [])
    monkeypatch.setattr(probe, "process_table", dict)
    monkeypatch.setattr(probe, "platform_pids", set)
    monkeypatch.setattr(probe, "autoruns", list)
    monkeypatch.setattr(detect, "ioc_watchlist", lambda: {"paths": [], "ips": []})
    def forbidden(*args):
        raise AssertionError("No legacy workload is enrolled")
    for method in ("pid", "health", "config_state", "fim_diff"):
        monkeypatch.setattr(workload, method, forbidden)
    assert workload.ASSET_ID not in sync.topology()["nodes"]
    assert not sync.posture_findings({}, [])
    assert not detect.evaluate(detect.collect())

