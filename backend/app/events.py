"""Event bus: persists audit events / evidence to SQLite and fans them out to WebSocket clients."""
from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import uuid
from typing import Any

from fastapi import WebSocket

from .db import AuditEvent, Evidence, dumps, session_scope, utcnow


class EventBus:
    def __init__(self) -> None:
        self.clients: dict[WebSocket, Any] = {}
        self.loop: asyncio.AbstractEventLoop | None = None
        self.lock = threading.Lock()
        self.seq = 0

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop

    async def connect(self, ws: WebSocket, principal=None) -> None:
        await ws.accept()
        self.clients[ws] = principal

    def disconnect(self, ws: WebSocket) -> None:
        self.clients.pop(ws, None)

    async def _broadcast(self, msg: str) -> None:
        from .access import access
        from .resource_access import resolve
        async def deliver(ws, principal):
            try:
                if principal is not None and (await asyncio.to_thread(access.authenticate, ws) != principal
                                              or await asyncio.to_thread(resolve,principal) is not None):
                    if ws in self.clients:
                        self.disconnect(ws)
                        await asyncio.wait_for(ws.close(code=1008),timeout=2)
                    return
                if ws in self.clients:
                    await asyncio.wait_for(ws.send_text(msg),timeout=2)
            except Exception:
                self.disconnect(ws)
                try:
                    await asyncio.wait_for(ws.close(code=1013),timeout=1)
                except Exception:
                    pass
        await asyncio.gather(*(deliver(ws,user) for ws,user in list(self.clients.items())))

    def publish(self, topic: str, data: dict[str, Any]) -> None:
        """Thread-safe publish of a transient (non-persisted) message."""
        with self.lock:
            self.seq += 1
            seq = self.seq
        msg = json.dumps({"topic": topic, "seq": seq, "ts": utcnow().isoformat() + "Z", "data": data}, default=str)
        if self.loop and self.loop.is_running():
            asyncio.run_coroutine_threadsafe(self._broadcast(msg), self.loop)

    # -------------------------------------------------------------- persisted helpers
    def audit(self, message: str, *, kind: str = "system", mission_id: str | None = None, agent: str | None = None,
              stage: str | None = None, execution: str = "system", data: dict[str, Any] | None = None) -> dict[str, Any]:
        with session_scope() as s:
            ev = AuditEvent(mission_id=mission_id, kind=kind, agent=agent, stage=stage, message=message,
                            execution=execution, data=json.loads(dumps(data or {})), ts=utcnow())
            s.add(ev)
            s.flush()
            out = ev.to_dict()
        self.publish("audit", out)
        return out

    def evidence(self, title: str, *, mission_id: str | None, stage: str, execution: str, result: str = "info",
                 asset_id: str | None = None, data: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = json.loads(dumps(data or {}))
        digest = hashlib.sha256(dumps({"title": title, "stage": stage, "data": payload}).encode()).hexdigest()
        with session_scope() as s:
            ev = Evidence(id=f"EV-{uuid.uuid4().hex[:10]}", mission_id=mission_id, stage=stage, title=title,
                          execution=execution, result=result, asset_id=asset_id, data=payload, sha256=digest, ts=utcnow())
            s.add(ev)
            s.flush()
            out = ev.to_dict()
        self.publish("evidence", out)
        return out


bus = EventBus()
