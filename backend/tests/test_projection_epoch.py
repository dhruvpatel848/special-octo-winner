import sqlite3
from contextlib import closing
from sqlalchemy import create_engine
from app import read_snapshot


def test_telemetry_projection_backfills_and_tracks_transactions():
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE projection_epoch(name TEXT PRIMARY KEY,epoch INTEGER)")
        db.execute("CREATE TABLE telemetry(id INTEGER PRIMARY KEY,source TEXT,parsed INTEGER)")
        db.executemany("INSERT INTO telemetry VALUES(?,?,?)",[(1,"edr",1),(2,"edr",1),(3,"dns",0)])
        read_snapshot.install_telemetry_counts(db)
        read_snapshot.install_telemetry_counts(db)
        db.commit()

        def verify():
            assert sorted(db.execute("SELECT * FROM telemetry_counts")) == sorted(db.execute(
                "SELECT source,parsed,count(*) FROM telemetry GROUP BY source,parsed"))

        verify()
        db.execute("UPDATE telemetry SET source='dns',parsed=0 WHERE id=1")
        db.execute("INSERT INTO telemetry VALUES(4,'edr',0)")
        db.execute("DELETE FROM telemetry WHERE id=2")
        verify()
        db.rollback()
        verify()
        db.execute("DROP TRIGGER telemetry_v1_INSERT")
        db.execute("INSERT INTO telemetry VALUES(5,'dns',1)")
        assert not db.execute(read_snapshot.COUNTERS_READY).fetchone()[0]
        read_snapshot.install_telemetry_counts(db)
        assert db.execute(read_snapshot.COUNTERS_READY).fetchone()[0]
        verify()
        db.execute("DELETE FROM telemetry")
        verify()


def test_alert_snapshot_invalidation(tmp_path,monkeypatch):
    path=tmp_path/"epochs.db"
    monkeypatch.setattr(read_snapshot,"engine",create_engine("sqlite:///"+path.as_posix()))
    view=read_snapshot.ReadSnapshot("alerts")
    with closing(sqlite3.connect(path)) as db:
        for table in ("assets","alerts","cloud_finding_assets","vulnerabilities","business_services","telemetry"):
            db.execute(f"CREATE TABLE {table}(id INTEGER PRIMARY KEY,hostname TEXT,ts INTEGER)")
        read_snapshot.install_revisions(db)
        read_snapshot.install_revisions(db)
        db.execute("INSERT INTO assets VALUES(1,'server',0)")
        db.commit()
        count=[]
        def render():
            count.append(1)
            return len(count)
        try:
            assert view.response(render).body==b"1"
            db.execute("UPDATE assets SET ts=2")
            db.execute("INSERT INTO telemetry(id) VALUES(3)")
            db.commit()
            assert view.response(render).body==b"1"
            for i,sql in enumerate(("UPDATE assets SET hostname='renamed'","INSERT INTO alerts(id) VALUES(2)",
                                    "INSERT INTO cloud_finding_assets(id) VALUES(1)","DELETE FROM alerts",
                                    "DELETE FROM assets"),2):
                db.execute(sql)
                db.commit()
                assert view.response(render).body==str(i).encode()
        finally:
            view.close()
