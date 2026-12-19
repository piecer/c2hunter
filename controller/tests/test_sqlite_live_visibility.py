"""A LIVE assignment is not observable until reservation commits."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from threading import Event, get_ident

import pytest
from fastapi.testclient import TestClient
from test_durable_pipeline import AGENT_HEADERS
from test_live_delivery_http import CONFIG, JOBS, Session

from c2hunter_controller.repositories import SQLiteRepository


@contextmanager
def _pending_reservation(repo, monkeypatch):
    lock = repo._lock
    active = repo.list_active_live_jobs
    save = repo._save_job_parts
    entered, written, reading = Event(), Event(), Event()
    reader = []
    proposed = []

    class ObservedLock:
        def __enter__(self):
            if reader == [get_ident()]:
                reading.set()
            return lock.__enter__()

        def __exit__(self, *args):
            return lock.__exit__(*args)

    def after_authorization():
        if reader:  # The creating request checks compatibility through this method too.
            return active()
        reader.append(get_ident())
        entered.set()
        assert written.wait(10)
        try:
            return active()
        finally:
            # An unfenced reader can return while the INSERT is still pending.
            reading.set()

    def before_ledger(job):
        save(job)
        assert repo.connection.in_transaction
        proposed.append(job["id"])
        written.set()
        assert reading.wait(10)

    with monkeypatch.context() as guard:
        guard.setattr(repo, "_lock", ObservedLock())
        guard.setattr(repo, "list_active_live_jobs", after_authorization)
        guard.setattr(repo, "_save_job_parts", before_ledger)
        yield entered, proposed


def test_legacy_sensor_never_receives_rolled_back_assignment(tmp_path, monkeypatch):
    db = tmp_path / "jobs.db"
    with closing(SQLiteRepository(db)) as repo:
        live = Session(repo, monkeypatch)
        with closing(live.client), closing(TestClient(live.app)) as agent:
            assert live.client.post(f"{JOBS}/{live.job}/cancel", json={}).status_code == 200
            repo.connection.execute(
                "CREATE TEMP TRIGGER reject_key BEFORE INSERT ON idempotency "
                "BEGIN SELECT RAISE(ABORT, 'late reservation failure'); END"
            )
            with _pending_reservation(repo, monkeypatch) as (entered, proposed):
                with ThreadPoolExecutor(1) as pool:
                    poll = pool.submit(agent.get, CONFIG, headers=AGENT_HEADERS)
                    assert entered.wait(10)
                    with pytest.raises(sqlite3.IntegrityError, match="late reservation failure"):
                        live.create(idempotency_key="retry")
                    response = poll.result(timeout=10)
            (failed,) = proposed
            assert not repo.connection.in_transaction
            with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as observer:
                assert not observer.execute(
                    "SELECT 1 FROM objects WHERE kind='job' AND id=?", (failed,)
                ).fetchone()
            assert response.status_code == 200
            assert response.json()["capture_jobs"] == []
            repo.connection.execute("DROP TRIGGER reject_key")
            committed = live.create(idempotency_key="retry")
            assert committed != failed
            assert live.create(idempotency_key="retry") == committed
            jobs = agent.get(CONFIG, headers=AGENT_HEADERS).json()["capture_jobs"]
            assert [job["job_id"] for job in jobs] == [committed]
