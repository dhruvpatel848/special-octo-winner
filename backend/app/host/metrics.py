"""1 Hz host metrics sampler (psutil). Streams to WebSocket topic `metrics` and keeps a 15-minute ring buffer."""
from __future__ import annotations

import collections
import threading
import time
from typing import Any

import psutil

from ..events import bus

HISTORY = collections.deque(maxlen=900)
_lock = threading.Lock()
_started = False


def _sample(prev: dict[str, Any] | None) -> dict[str, Any]:
    t = time.time()
    net = psutil.net_io_counters()
    disk = psutil.disk_io_counters()
    try:
        conns = psutil.net_connections(kind="tcp")
    except psutil.AccessDenied:
        conns = []
    est = sum(1 for c in conns if c.status == psutil.CONN_ESTABLISHED)
    listen = sum(1 for c in conns if c.status == psutil.CONN_LISTEN)
    syn = sum(1 for c in conns if c.status == psutil.CONN_SYN_SENT)
    cur = {"t": t, "rx": net.bytes_recv, "tx": net.bytes_sent, "dr": disk.read_bytes if disk else 0, "dw": disk.write_bytes if disk else 0}
    out = {
        "t": round(t, 3), "cpu": psutil.cpu_percent(interval=None), "mem": psutil.virtual_memory().percent,
        "procs": len(psutil.pids()), "established": est, "listening": listen, "syn_sent": syn,
        "rx_kbps": 0.0, "tx_kbps": 0.0, "disk_r_kbps": 0.0, "disk_w_kbps": 0.0,
    }
    if prev:
        dt = max(0.001, t - prev["t"])
        out["rx_kbps"] = round((cur["rx"] - prev["rx"]) / 1024 / dt, 1)
        out["tx_kbps"] = round((cur["tx"] - prev["tx"]) / 1024 / dt, 1)
        out["disk_r_kbps"] = round((cur["dr"] - prev["dr"]) / 1024 / dt, 1)
        out["disk_w_kbps"] = round((cur["dw"] - prev["dw"]) / 1024 / dt, 1)
    return out, cur


def _loop() -> None:
    psutil.cpu_percent(interval=None)
    prev = None
    while True:
        try:
            s, prev = _sample(prev)
            with _lock:
                HISTORY.append(s)
            bus.publish("metrics", s)
        except Exception:
            pass
        time.sleep(1.0)


def start() -> None:
    global _started
    if _started:
        return
    _started = True
    threading.Thread(target=_loop, name="host-metrics", daemon=True).start()


def history(seconds: int = 300) -> list[dict[str, Any]]:
    cutoff = time.time() - seconds
    with _lock:
        return [s for s in HISTORY if s["t"] >= cutoff]
