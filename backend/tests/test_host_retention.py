from contextlib import contextmanager

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import TelemetryEvent, utcnow
from app.host import sync


def test_host_trim_preserves_external_evidence(monkeypatch):
    engine = create_engine("sqlite://")
    TelemetryEvent.__table__.create(engine)

    @contextmanager
    def scope():
        with Session(engine) as db, db.begin():
            yield db

    monkeypatch.setattr(sync, "session_scope", scope)
    with scope() as db:
        for i, (source, parser) in enumerate([
            ("gcp_logs","gcp_logs"), ("netconn","psutil"), ("edr",None),
            ("process","external"), ("process","process"), ("autoruns","winreg"),
            ("socket_inventory","psutil")
        ]):
            db.add(TelemetryEvent(ts=utcnow(), source=source, parser=parser, event_type=str(i)))
    with pytest.raises(ValueError):
        sync.trim_telemetry(0)
    sync.trim_telemetry(2)
    sync.trim_telemetry(2)
    with scope() as db:
        assert sorted(t.event_type for t in db.query(TelemetryEvent)) == ["0","2","3","5","6"]
