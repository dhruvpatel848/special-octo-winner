from sqlalchemy import create_engine, event

from app import seed


def test_mission_poll_during_reset(tmp_path, monkeypatch):
    engine = create_engine("sqlite:///" + (tmp_path / "reset.db").as_posix())
    monkeypatch.setattr(seed, "engine", engine)
    observed = []
    try:
        with engine.connect() as reader:
            reader.exec_driver_sql("PRAGMA journal_mode=WAL")
            seed.Base.metadata.create_all(engine)

            @event.listens_for(engine, "after_cursor_execute")
            def poll(connection, cursor, statement, parameters, context, many):
                if statement.strip().lower() == "drop table missions":
                    observed.append(reader.exec_driver_sql("SELECT count(*) FROM missions").scalar())

            seed.reset_database(full=True)
            assert observed == [0]
            assert reader.exec_driver_sql("SELECT count(*) FROM missions").scalar() == 0
    finally:
        engine.dispose()
