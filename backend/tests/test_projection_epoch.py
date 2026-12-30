import sqlite3
from contextlib import closing
from sqlalchemy import create_engine
from app import read_snapshot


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
