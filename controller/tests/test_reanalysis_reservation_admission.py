"""Winner-only lifecycle admission; real Memory/SQLite and optional real PostgreSQL."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier, Event
from typing import Any

import publication_fixtures
import pytest

from c2hunter_controller.auth_job_context import bind_job_audit
from c2hunter_controller.auth_models import Actor, AuthError
from c2hunter_controller.auth_store import AuthStore
from c2hunter_controller.production import PostgresRepository
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from tests import test_postgres_historical_ownership as driver_fixtures

REQUEST_ID = "00000000-0000-0000-0000-000000000001"
pg_driver = driver_fixtures.pg
adapter = publication_fixtures.publication_adapter


def _job(job_id: str = "00000000-0000-0000-0000-000000000002") -> dict[str, Any]:
    return {
        "id": job_id,
        "idempotency_key": "reservation-key",
        "status": "ANALYZING",
        "flow_records": [{"packet_count": 3, "payload_hash": "preserved"}],
        "payload_signatures": [{"id": "signature"}],
    }


@pytest.fixture
def repository(adapter):
    return adapter


def _domain_rows(repo):
    if isinstance(repo, MemoryRepository):
        return {"jobs": list(repo.jobs), "ledger": list(repo.idempotency_keys)}
    if isinstance(repo, SQLiteRepository):
        with closing(sqlite3.connect(f"{Path(repo._path).as_uri()}?mode=ro", uri=True)) as db:
            return {
                table: db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for table in (
                    "objects",
                    "job_flow_records",
                    "job_payload_signatures",
                    "idempotency",
                )
            }
    import psycopg

    with psycopg.connect(repo.database_url, autocommit=True) as db:
        return {
            table: db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in (
                "controller_objects",
                "job_flow_record_chunks",
                "job_flow_records",
                "job_payload_signatures",
                "job_idempotency",
                "audit_events",
            )
        }


def _security(tmp_path: Path):
    path = tmp_path / "auth.sqlite3"
    store = AuthStore(sqlite_path=path)
    store.initialize()
    actor = Actor()
    intent = store.record_event(
        actor, "http.operation", "/api/v1/analysis-jobs", "started", request_id=REQUEST_ID
    )
    return store, path, actor, intent


def _auth_rows(path: Path):
    # Independent driver proves that reserve committed before domain publication.
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
        return {
            "links": db.execute(
                "SELECT resource_id FROM auth_job_links ORDER BY resource_id"
            ).fetchall(),
            "started": db.execute(
                "SELECT job_id FROM auth_audit "
                "WHERE action='job.lifecycle' AND outcome='started' ORDER BY job_id"
            ).fetchall(),
        }


def test_winner_callback_commits_auth_before_any_domain_publication(repository, tmp_path):
    store, auth_path, actor, intent = _security(tmp_path)
    job = _job()
    calls = []
    before = _domain_rows(repository)
    with bind_job_audit(store, actor, REQUEST_ID, intent) as context:

        def admit():
            assert _domain_rows(repository) == before
            assert repository.get_job(job["id"]) is None
            assert repository.get_job_by_idempotency(job["idempotency_key"]) is None
            if isinstance(repository, PostgresRepository):
                with repository.connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT job_id FROM job_idempotency WHERE idempotency_key=%s",
                        (job["idempotency_key"],),
                    )
                    assert cursor.fetchone() == (job["id"],)
            context.reserve("analysis", job["id"])
            assert _auth_rows(auth_path) == {
                "links": [(job["id"],)],
                "started": [(job["id"],)],
            }
            calls.append(job["id"])
            return object()  # Callback return value is intentionally ignored.

        saved, created = repository.create_job(job, before_create=admit)
    assert created is True and saved == job
    assert calls == [job["id"]]
    assert repository.get_job(job["id"]) == job


def test_postgres_adapter_calls_auth_after_tentative_claim_before_parts(pg_driver, tmp_path):
    """Execute the real adapter against the existing driver model, not a PG server."""
    from psycopg.pq import TransactionStatus

    repo, connection = pg_driver
    job = _job()
    connection.rows = {"INSERT INTO job_idempotency": [(job["id"],)]}
    store, auth_path, actor, intent = _security(tmp_path)
    calls = []
    with bind_job_audit(store, actor, REQUEST_ID, intent) as context:

        def admit():
            assert connection.info.transaction_status == TransactionStatus.INTRANS
            assert any("INSERT INTO job_idempotency" in query for query in connection.queries)
            assert not any("INSERT INTO controller_objects" in q for q in connection.queries)
            assert not any("job_flow_record" in q for q in connection.queries)
            assert connection.events == []  # Tentative claim has not committed.
            context.reserve("analysis", job["id"])
            assert _auth_rows(auth_path) == {
                "links": [(job["id"],)],
                "started": [(job["id"],)],
            }
            calls.append(job["id"])

        assert repo.create_job(job, before_create=admit) == (job, True)
    assert calls == [job["id"]]
    assert [event[0] for event in connection.events] == ["commit"]
    assert any("INSERT INTO controller_objects" in query for query in connection.queries)


def test_duplicate_never_calls_auth_or_publishes_losing_child(repository, tmp_path):
    store, auth_path, actor, intent = _security(tmp_path)
    winner = _job()
    with bind_job_audit(store, actor, REQUEST_ID, intent) as context:
        assert repository.create_job(
            winner, before_create=lambda: context.reserve("analysis", winner["id"])
        ) == (winner, True)
    before = _auth_rows(auth_path)
    loser = _job("00000000-0000-0000-0000-000000000003")

    def forbidden():
        pytest.fail("idempotency loser called its admission callback")

    assert repository.create_job(loser, before_create=forbidden) == (winner, False)
    assert repository.get_job(loser["id"]) is None
    assert _auth_rows(auth_path) == before


def test_auth_callback_refusal_leaves_no_domain_parts_and_releases_writer(
    repository, tmp_path, monkeypatch
):
    store, auth_path, actor, intent = _security(tmp_path)
    job = _job()
    refusal = AuthError("SECURITY_UNAVAILABLE")
    before = _domain_rows(repository)

    def refuse(*args, **kwargs):
        raise refusal

    monkeypatch.setattr(store, "reserve_job", refuse)
    with bind_job_audit(store, actor, REQUEST_ID, intent) as context:
        with pytest.raises(AuthError) as caught:
            repository.create_job(job, before_create=lambda: context.reserve("analysis", job["id"]))
    assert caught.value is refusal
    assert _domain_rows(repository) == before
    assert repository.get_job(job["id"]) is None
    assert repository.get_job_by_idempotency(job["idempotency_key"]) is None
    assert repository.list_jobs() == []
    assert _auth_rows(auth_path) == {"links": [], "started": []}
    if isinstance(repository, SQLiteRepository):
        assert not repository.connection.in_transaction
    elif isinstance(repository, PostgresRepository):
        from psycopg.pq import TransactionStatus

        assert repository.connection.info.transaction_status == TransactionStatus.IDLE
    # Omitted/explicit-None callbacks retain the existing default behavior and
    # successful use from another thread proves the admission fence was released.
    with ThreadPoolExecutor(max_workers=1) as pool:
        assert pool.submit(repository.create_job, job, before_create=None).result(5) == (job, True)


def test_same_key_concurrent_admission_calls_only_winner_callback(repository, tmp_path):
    store, auth_path, actor, intent = _security(tmp_path)
    first = repository
    if isinstance(first, MemoryRepository):
        second = first
    elif isinstance(first, SQLiteRepository):
        second = first.for_background_worker()
    else:
        second = PostgresRepository(first.database_url, first.blob_store)
    ready = Barrier(2)
    admitted = Event()
    contender_entered = Event()
    winner = _job()
    loser = _job("00000000-0000-0000-0000-000000000003")
    callbacks = []

    def create(repo, job, is_winner):
        with bind_job_audit(store, actor, REQUEST_ID, intent) as context:

            def admit():
                callbacks.append(job["id"])
                context.reserve("analysis", job["id"])
                admitted.set()
                assert contender_entered.wait(5)

            ready.wait(5)
            if not is_winner:
                assert admitted.wait(5)
                contender_entered.set()
            return repo.create_job(job, before_create=admit)

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            winner_result = pool.submit(create, first, winner, True)
            loser_result = pool.submit(create, second, loser, False)
            assert winner_result.result(10) == (winner, True)
            assert loser_result.result(10) == (winner, False)
        assert callbacks == [winner["id"]]
        assert _auth_rows(auth_path) == {
            "links": [(winner["id"],)],
            "started": [(winner["id"],)],
        }
        assert first.get_job(loser["id"]) is None
        assert first.get_job(winner["id"]) == winner
        assert len(first.list_jobs()) == 1
    finally:
        if second is not first:
            second.close()


@pytest.mark.parametrize("winning_route", ["ordinary", "reanalyze"])
def test_authenticated_cross_route_race_registers_and_queues_only_winner(
    repository, tmp_path, monkeypatch, winning_route
):
    from fastapi.testclient import TestClient
    from test_account_auth_http import ORIGIN, PASSWORD, login
    from test_analysis_job_api import payload, synthetic_flows

    from c2hunter_controller.app import create_app
    from c2hunter_controller.config import Settings
    from c2hunter_controller.jobs import build_job
    from c2hunter_controller.schemas import AnalysisJobCreate

    store, auth_path, _, _ = _security(tmp_path)
    store.bootstrap("admin", PASSWORD)
    repository.upsert_sensor({"sensor_id": "s1"})
    parent = build_job(
        AnalysisJobCreate.model_validate(payload(key="parent", flows=synthetic_flows()))
    )
    parent["status"] = "COMPLETED"
    repository.create_job(parent)
    if isinstance(repository, MemoryRepository):
        peer = repository
    elif isinstance(repository, SQLiteRepository):
        peer = repository.for_background_worker()
    else:
        peer = PostgresRepository(repository.database_url, repository.blob_store)
    settings = Settings(
        environment="test",
        account_auth_enabled=True,
        api_auth_required=True,
        auth_public_origin=ORIGIN,
        inline_flow_records_enabled=False,
    )
    apps = {
        "ordinary": create_app(settings, repository, auth_store=store),
        "reanalyze": create_app(settings, peer, auth_store=store),
    }
    ready = Barrier(2)
    admitted = Event()
    contender_entered = Event()
    proposed = {}

    def intercept(original):
        def checked(job, *, before_create=None):
            route = "reanalyze" if job.get("parent_job_id") else "ordinary"
            proposed[route] = job["id"]
            assert before_create is not None, "reserve_analysis must defer lifecycle reservation"
            ready.wait(10)
            if route == winning_route:

                def admit():
                    before_create()
                    admitted.set()
                    assert contender_entered.wait(10)

                return original(job, before_create=admit)
            assert admitted.wait(10)
            contender_entered.set()
            return original(job, before_create=before_create)

        return checked

    for repo in (repository,) if peer is repository else (repository, peer):
        monkeypatch.setattr(repo, "create_job", intercept(repo.create_job))
    try:
        with (
            TestClient(apps["ordinary"], base_url=ORIGIN) as ordinary,
            TestClient(apps["reanalyze"], base_url=ORIGIN) as reanalyze,
        ):
            login(ordinary)
            login(reanalyze)
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = {
                    "ordinary": pool.submit(
                        ordinary.post, "/api/v1/analysis-jobs", json=payload(key="race-key")
                    ),
                    "reanalyze": pool.submit(
                        reanalyze.post,
                        f"/api/v1/analysis-jobs/{parent['id']}/reanalyze",
                        json={"idempotency_key": "race-key", "traffic_selection": {}},
                    ),
                }
                results = {route: future.result(20) for route, future in futures.items()}
            losing_route = "reanalyze" if winning_route == "ordinary" else "ordinary"
            assert results[winning_route].status_code == 201, results[winning_route].text
            assert results[losing_route].status_code == 409, results[losing_route].text
            assert (
                results[losing_route].json()["error"]["code"]
                == "REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT"
            )
            winner_id = results[winning_route].json()["id"]
            assert winner_id == proposed[winning_route]
            assert _auth_rows(auth_path) == {
                "links": [(winner_id,)],
                "started": [(winner_id,)],
            }
            assert repository.get_job(proposed[losing_route]) is None
            jobs = repository.list_jobs()
            assert {job["id"] for job in jobs} == {parent["id"], winner_id}
            queued = [message for app in apps.values() for message in app.state.queue.jobs]
            assert [message["id"] for message in queued] == [winner_id]
            assert not apps[losing_route].state.queue.jobs
    finally:
        if peer is not repository:
            peer.close()
