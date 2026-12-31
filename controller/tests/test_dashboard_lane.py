"""Bounded dashboard admission and real PostgreSQL read isolation."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime
from threading import Event
from unittest.mock import Mock

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.pq import TransactionStatus

from c2hunter_controller import _dashboard_storage as storage
from c2hunter_controller.api_errors import ApiError
from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.dashboard_read import _dashboard_snapshot
from c2hunter_controller.repositories import MemoryRepository
from tests import test_postgres_schema_lifecycle as lifecycle
from tests.test_candidate_workflow_extraction import decision

database = lifecycle.database
NOW = datetime(2026, 1, 1, tzinfo=UTC)


def test_dashboard_opt_in_is_postgres_only(monkeypatch):
    monkeypatch.delenv("C2HUNTER_DASHBOARD_READ_ISOLATION", raising=False)
    assert Settings(environment="test").dashboard_read_isolation is False
    monkeypatch.setenv("C2HUNTER_DASHBOARD_READ_ISOLATION", "true")
    config = Settings(environment="test")
    assert config.dashboard_read_isolation is True
    app = create_app(config, MemoryRepository())
    assert app.state.lifecycle.dashboard is None
    with TestClient(app) as client:
        assert client.get("/api/v1/dashboard").status_code == 200


def test_dashboard_lane_drains_waiters_and_only_closes_the_final_lease(monkeypatch):
    from c2hunter_controller.dashboard_lane import DashboardLane

    primary, reader = Mock(), Mock()
    lane = DashboardLane(primary, reader)
    with lane.session() as session:
        assert session is reader
    reader.close.assert_called_once_with()
    reader.close.reset_mock()
    one, two = lane.activate(), lane.activate()
    lane.stop(two)
    reader.close.assert_not_called()
    waiting = Event()
    original = lane._condition.wait

    def wait(timeout=None):
        waiting.set()
        return original(timeout)

    monkeypatch.setattr(lane._condition, "wait", wait)

    def acquire():
        with lane.session():
            pytest.fail("busy or draining reader was lent out")

    with ThreadPoolExecutor(2) as pool:
        with lane.session() as session:
            assert session is reader
            waiter = pool.submit(acquire)
            assert waiting.wait(2)
            stop = pool.submit(lane.stop, one)
            with pytest.raises(ApiError, match="DASHBOARD_BUSY"):
                waiter.result(timeout=2)
            with pytest.raises(ApiError, match="DASHBOARD_BUSY"):
                acquire()
            with pytest.raises(ApiError, match="DASHBOARD_BUSY"):
                lane.activate()
            assert not stop.done()
            reader.close.assert_not_called()
        stop.result(timeout=2)
    lane.stop(one)
    reader.close.assert_called_once_with()
    primary.close.assert_not_called()
    with lane.session() as session:
        assert session is reader
    assert reader.close.call_count == 2
    primary.close.assert_not_called()


def test_dashboard_lane_timeout_capacity_and_error_release(monkeypatch):
    from c2hunter_controller import dashboard_lane

    primary, reader = Mock(), Mock()
    lane = dashboard_lane.DashboardLane(primary, reader)
    lease = lane.activate()
    with lane.session():
        with monkeypatch.context() as patch:
            patch.setattr(dashboard_lane, "WAIT_SECONDS", 0.01)
            with pytest.raises(ApiError) as error, lane.session():
                pytest.fail("timeout ignored")
            assert error.value.status == 503 and error.value.code == "DASHBOARD_BUSY"
            assert lane._waiting == 0
        with monkeypatch.context() as patch:
            patch.setattr(dashboard_lane, "MAX_WAITERS", 0)
            patch.setattr(lane._condition, "wait", lambda *_: pytest.fail("queue overflow"))
            with pytest.raises(ApiError, match="DASHBOARD_BUSY"), lane.session():
                pytest.fail("overload ignored")
    with pytest.raises(ValueError, match="invalid row"), lane.session():
        raise ValueError("invalid row")
    with lane.session() as session:
        assert session is reader
    lane.stop(lease)
    primary.close.assert_not_called()


def test_failed_cleanup_never_hands_the_next_borrower_an_unclean_reader():
    from c2hunter_controller.dashboard_lane import DashboardLane

    reader = Mock()
    reader.close.side_effect = [RuntimeError("first close"), RuntimeError("retry"), None, None]
    lane = DashboardLane(Mock(), reader)
    lease = lane.activate()
    with pytest.raises(ValueError, match="primary"), lane.session():
        raise ValueError("primary")
    with pytest.raises(RuntimeError, match="retry"), lane.session():
        pytest.fail("reader with failed rollback and close was handed out")
    with lane.session() as session:
        assert session is reader and reader.close.call_count == 3
    lane.stop(lease)


@pytest.fixture
def pg(database):
    dsn, _ = database
    with closing(lifecycle.repository(dsn)) as repo:
        repo.initialize_schema()
        repo.upsert_sensor({"sensor_id": "s1", "status": "ONLINE"})
        repo.save_job({"id": "job", "status": "COMPLETED"})
        repo.save_candidates("job", [{"id": "candidate", "candidate_ip": "192.0.2.1"}])
        repo.save_candidate_decision(decision("d"))
        yield repo


def enabled(repo):
    return create_app(Settings(environment="test", dashboard_read_isolation=True), repo)


def test_postgres_dashboard_reuses_one_reader_and_preserves_borrowed_transaction(pg):
    primary = pg.connection
    disabled = create_app(Settings(environment="test", dashboard_read_isolation=False), pg)
    with TestClient(disabled) as standard:
        assert disabled.state.lifecycle.dashboard is None
        assert standard.get("/api/v1/dashboard").status_code == 200
    app = enabled(pg)
    lane = app.state.lifecycle.dashboard
    assert lane is not None
    with TestClient(app) as api:
        assert lane._reader._connection is None
        assert api.get("/api/v1/dashboard").status_code == 200
        with lane.session() as session:
            connection = session.connection
            assert connection is not primary
            assert connection.info.transaction_status == TransactionStatus.IDLE
            assert _dashboard_snapshot(session, NOW) == _dashboard_snapshot(pg, NOW)
        assert api.get("/api/v1/dashboard").status_code == 200
        with lane.session() as session:
            assert session.connection is connection
        connection.close()
        assert api.get("/api/v1/dashboard").status_code == 200
        with lane.session() as session:
            replacement = session.connection
            assert replacement is not connection
        primary.execute("UPDATE candidate_records SET data=data || '{\"excluded\":true}'::jsonb")
        try:
            # Only an explicit primary read borrows the pending transaction.
            assert pg.query_dashboard(NOW)["candidates"]["total"] == 0
            with lane.session() as session:
                assert session is not pg
                assert session.query_dashboard(NOW)["candidates"]["total"] == 1
            assert pg.query_dashboard(NOW)["candidates"]["total"] == 0
            assert primary.info.transaction_status == TransactionStatus.INTRANS
        finally:
            primary.rollback()
        assert api.get("/api/v1/dashboard").json()["candidates"]["total"] == 1
    assert replacement.closed and not primary.closed
    assert pg.get_sensor("s1")["status"] == "ONLINE"


def test_dashboard_request_never_borrows_another_threads_pending_transaction(pg, monkeypatch):
    from c2hunter_controller import dashboard_lane

    app = enabled(pg)
    with TestClient(app) as client, ThreadPoolExecutor(1) as pool:
        lane = app.state.lifecycle.dashboard
        monkeypatch.setattr(dashboard_lane, "WAIT_SECONDS", 0.02)
        primary = pg.connection
        primary.execute("UPDATE candidate_records SET data=data || '{\"excluded\":true}'::jsonb")
        try:
            assert pg.query_dashboard(NOW)["candidates"]["total"] == 0
            response = pool.submit(client.get, "/api/v1/dashboard").result(timeout=3)
            assert response.json()["candidates"]["total"] == 1
            with lane.session() as reader:
                assert reader is not pg
                busy = pool.submit(client.get, "/api/v1/dashboard").result(timeout=3)
                assert busy.status_code == 503
            assert primary.info.transaction_status == TransactionStatus.INTRANS
            assert pg.query_dashboard(NOW)["candidates"]["total"] == 0
        finally:
            primary.rollback()
        assert pg.query_dashboard(NOW)["candidates"]["total"] == 1


def test_opted_in_http_without_lifespan_does_not_leak_a_session_or_pending_writes(pg):
    app = enabled(pg)
    primary = pg.connection
    with closing(TestClient(app)) as api:
        primary.execute("UPDATE candidate_records SET data=data || '{\"excluded\":true}'::jsonb")
        try:
            assert api.get("/api/v1/dashboard").json()["candidates"]["total"] == 1
            assert app.state.lifecycle.dashboard._reader._connection is None
            assert pg.query_dashboard(NOW)["candidates"]["total"] == 0
        finally:
            primary.rollback()


def test_dashboard_admission_is_independent_of_a_busy_writer(pg, monkeypatch):
    from c2hunter_controller import dashboard_lane

    app = enabled(pg)
    with TestClient(app) as client, ThreadPoolExecutor(1) as pool:
        lane = app.state.lifecycle.dashboard
        monkeypatch.setattr(dashboard_lane, "WAIT_SECONDS", 0.02)
        with pg._lock:
            response = pool.submit(client.get, "/api/v1/dashboard").result(timeout=2)
            assert response.status_code == 200
        with lane.session():
            busy = client.get("/api/v1/dashboard")
            assert busy.status_code == 503 and busy.headers["Retry-After"] == "1"
        assert client.get("/api/v1/dashboard").status_code == 200


def test_postgres_dashboard_isolation_and_snapshot(pg, monkeypatch):
    expected = pg.query_dashboard(NOW)
    app = enabled(pg)
    entered, release = Event(), Event()
    original = storage.postgres_job_fields
    observed = []

    def pause(cursor, fields):
        yield from original(cursor, fields)
        cursor.execute(
            "SELECT current_setting('transaction_isolation'),"
            "current_setting('transaction_read_only')"
        )
        observed.append((cursor.connection, cursor.fetchone()))
        entered.set()
        assert release.wait(8)

    def change():
        assert pg.get_sensor("s1")["status"] == "ONLINE"
        pg.save_candidate_decision(decision("e", verdict="FALSE_POSITIVE"))
        pg.save_candidates("job", [{"id": "candidate", "candidate_ip": "192.0.2.2"}])

    with TestClient(app) as client, ThreadPoolExecutor(2) as pool:
        lane = app.state.lifecycle.dashboard
        assert lane is not None
        with monkeypatch.context() as patch:
            patch.setattr(storage, "postgres_job_fields", pause)
            task = pool.submit(client.get, "/api/v1/dashboard")
            try:
                assert entered.wait(5)
                pool.submit(change).result(timeout=3)
            finally:
                release.set()
            response = task.result(timeout=4)
        connection, mode = observed[0]
        assert mode == ("repeatable read", "on") and connection is not pg.connection
        assert response.status_code == 200
        body = response.json()
        assert body["candidates"] == expected["candidates"]
        assert body["priority_candidates"][0]["candidate_ip"] == "192.0.2.1"
        assert client.get("/api/v1/dashboard").json()["candidates"]["false_positive"] == 1
        with monkeypatch.context() as patch:
            patch.setattr(
                lane._reader, "query_dashboard", Mock(side_effect=psycopg.OperationalError())
            )
            failed = client.get("/api/v1/dashboard")
            assert failed.status_code == 503 and connection.closed
        assert client.get("/api/v1/dashboard").status_code == 200
