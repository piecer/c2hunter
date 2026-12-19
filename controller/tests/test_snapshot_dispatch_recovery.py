"""Committed LIVE and child snapshots survive queue refusal and ambiguous delivery."""

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Event

import pytest
from fastapi.testclient import TestClient
from publication_fixtures import publication_adapter  # noqa: F401
from test_c2_capture_completeness import finish_analysis
from test_controller_queueing import FakeRedis, redis_queue
from test_live_delivery_http import JOBS, Session

from c2hunter_controller import app as application
from c2hunter_controller.config import Settings
from c2hunter_controller.local_analysis_runtime import LocalWorkerQueue
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import SQLiteRepository


@pytest.fixture
def capture(adapter, monkeypatch):
    session = Session(adapter, monkeypatch)
    with closing(session.client):
        session.negotiate()
        assert session.open().status_code == 202
        assert session.end(2).status_code == 202
        assert session.send(session.body(1)).status_code == 202
        assert session.due(0)
        yield session


def _read_committed(repo, job_id):
    assert repo._lock.acquire(blocking=False), "queue called under repository lock"
    repo._lock.release()
    if isinstance(repo, SQLiteRepository):
        uri = repo.local_runtime_database_path.as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as reader:
            row = reader.execute(
                "SELECT j.data,f.data,s.data FROM objects j "
                "JOIN job_flow_records f ON j.id=f.job_id "
                "JOIN job_payload_signatures s ON j.id=s.job_id WHERE j.kind='job' AND j.id=?",
                (job_id,),
            ).fetchone()
            return {
                **json.loads(row[0]),
                "flow_records": json.loads(row[1]),
                "payload_signatures": json.loads(row[2]),
            }
    with closing(repo.for_background_worker()) as reader:
        return reader.get_job(job_id)


def _assert_private(response):
    assert response.status_code in (200, 201), response.text
    for marker in (
        "message_id",
        "lease_token",
        "analysis-job:",
        "snapshot-v1:",
        "ANALYSIS_ENQUEUE_PENDING",
    ):
        assert marker not in response.text


def _interrupt(capture, monkeypatch, action, lost_reply):
    attempts = []
    enqueue = capture.queue.enqueue

    def fail(envelope):
        with ThreadPoolExecutor(max_workers=1) as pool:
            saved = pool.submit(_read_committed, capture.repo, envelope["id"]).result(5)
        attempts.append((envelope, saved))
        if lost_reply:
            enqueue(envelope)
        raise OSError("controlled unconfirmed dispatch")

    with monkeypatch.context() as patch:
        patch.setattr(capture.queue, "enqueue", fail)
        action()
    ((envelope, saved),) = attempts
    assert saved["status"] == "ANALYZING"
    assert saved["processing"]["phase"] == "ANALYSIS_ENQUEUE_PENDING"
    assert saved["flow_records"] == envelope["payload"]["flow_records"]
    assert saved["dataset_id"] == envelope["payload"]["dataset_id"]
    assert "enqueued" not in saved["transitions"][-1]["reason"]
    return saved


def _assert_once(capture, saved, monkeypatch):
    job_id = saved["id"]
    assert _read_committed(capture.repo, job_id)["processing"]["phase"] == "ANALYSIS_QUEUED"
    (envelope,) = capture.queue.jobs
    assert envelope["id"] == job_id and envelope["message_id"] == f"analysis-job:{job_id}"
    for key in ("dataset_id", "flow_records", "capture_delivery", "payload_signatures"):
        assert envelope["payload"][key] == saved[key]
    assert not capture.due(40)
    _assert_private(capture.client.get(f"{JOBS}/{job_id}"))
    _assert_private(capture.client.get(JOBS))
    finish_analysis(capture.app, capture.client, capture.queue, job_id, monkeypatch)
    assert not capture.due(41)
    assert len(capture.queue.jobs) == 1


@pytest.mark.parametrize("lost_reply", [False, True])
def test_original_live_post_reconciles_before_scheduler(capture, monkeypatch, lost_reply):
    saved = _interrupt(capture, monkeypatch, lambda: capture.due(13), lost_reply)
    assert capture.create() == saved["id"]
    _assert_once(capture, saved, monkeypatch)


@pytest.mark.parametrize("lost_reply", [False, True])
def test_live_due_recovers_only_the_frozen_snapshot(capture, monkeypatch, lost_reply):
    saved = _interrupt(capture, monkeypatch, lambda: capture.due(13), lost_reply)
    assert saved["flow_count"] == 1
    assert capture.send(capture.body(2)).json()["accepted"]
    assert not capture.repo.list_active_live_jobs()
    _assert_private(capture.client.get(f"{JOBS}/{capture.job}"))
    assert capture.due(30)
    _assert_once(capture, saved, monkeypatch)


def test_live_pending_survives_reopen(tmp_path, monkeypatch):
    path = tmp_path / "dispatch.db"
    with closing(SQLiteRepository(path)) as repo:
        live = Session(repo, monkeypatch)
        with closing(live.client):
            assert live.due(0)
            saved = _interrupt(live, monkeypatch, lambda: live.due(13), False)
    with closing(SQLiteRepository(path)) as reopened:
        app = application.create_app(Settings(environment="test", _env_file=None), reopened)
        assert app.state.process_due_live_jobs_once()
        assert not app.state.process_due_live_jobs_once()
        (item,) = app.state.queue.jobs
        assert item["payload"]["dataset_id"] == saved["dataset_id"]


@pytest.mark.parametrize("refresh", [True, False])
@pytest.mark.parametrize("retry", ["tick", "replay", "reservation"])
@pytest.mark.parametrize("lost_reply", [False, True])
def test_child_retried_from_saved_snapshot(capture, monkeypatch, refresh, retry, lost_reply):
    assert capture.due(13)
    finish_analysis(capture.app, capture.client, capture.queue, capture.job, monkeypatch)
    capture.queue.jobs.clear()
    assert capture.send(capture.body(2)).json()["accepted"]
    path = f"{JOBS}/{capture.job}/reanalyze"
    body = {"idempotency_key": "snapshot-child", "refresh_live_delivery": refresh}
    admitted = []
    reserve = capture.repo.create_job

    def observe(job, **kwargs):
        result = reserve(job, **kwargs)
        admitted.append(_read_committed(capture.repo, result[0]["id"]))
        return result

    def request():
        response = capture.client.post(path, json=body)
        _assert_private(response)
        assert response.json()["id"] == admitted[0]["id"]

    with monkeypatch.context() as patch:
        patch.setattr(capture.repo, "create_job", observe)
        saved = _interrupt(capture, monkeypatch, request, lost_reply)
    assert admitted == [saved]
    assert saved["flow_count"] == (2 if refresh else 1)
    assert saved["capture_delivery"]["dataset_id"] == saved["dataset_id"]
    if retry == "tick":
        assert capture.due(30)
    elif retry == "reservation":
        with monkeypatch.context() as patch:
            patch.setattr(capture.repo, "get_job_by_idempotency", lambda key: None)
            request()
    else:
        monkeypatch.setattr(capture.flows, "read_delivery", lambda ref: pytest.fail("reselection"))
        request()
    request()
    _assert_once(capture, saved, monkeypatch)


def test_failed_memory_copy_does_not_consume_dedupe_id(capture, monkeypatch):
    from c2hunter_controller import queueing

    def fault(value):
        raise OSError("copy refused before handoff")

    with monkeypatch.context() as patch:
        patch.setattr(queueing, "deepcopy", fault)
        assert capture.due(13)
    assert not capture.queue.jobs
    assert capture.due(30)
    assert [item["id"] for item in capture.queue.jobs] == [capture.job]


def test_started_after_lost_reply_retires_pending_before_terminal_ack(
    capture, monkeypatch, tmp_path
):
    from c2hunter_worker.analysis import execute_analysis
    from c2hunter_worker.runtime import Worker

    saved = _interrupt(capture, monkeypatch, lambda: capture.due(13), True)
    job_id = saved["id"]
    bridge = LocalWorkerQueue()
    worker = Worker(queue=bridge, execute=execute_analysis, health_path=tmp_path / "health.json")
    result = worker._execute_job(capture.queue.jobs.pop())
    assert result["status"] == "COMPLETED"
    event = bridge.results.get_nowait()
    assert event["event"] == "ANALYSIS_STARTED"
    capture.queue.results.append(event)
    acks = []
    monkeypatch.setattr(capture.queue, "ack_result", acks.append)
    assert capture.app.state.process_results_once()
    assert acks == [event["receipt"]]
    assert capture.repo.get_job_summary(job_id)["processing"]["phase"] == "ANALYSIS_RUNNING"
    assert not capture.due(30)
    capture.queue.results.append({**result, "receipt": "done"})
    assert capture.app.state.process_results_once()
    assert acks == [event["receipt"], "done"]
    assert _read_committed(capture.repo, job_id)["status"] == "COMPLETED"
    assert not capture.due(31) and not capture.queue.jobs


def test_redis_retry_uses_only_metadata_and_same_worker_claim(capture, monkeypatch):
    _interrupt(capture, monkeypatch, lambda: capture.due(13), False)
    client = FakeRedis()
    queue = redis_queue(client)
    app = application.create_app(
        Settings(environment="test", _env_file=None), capture.repo, queue=queue
    )
    monkeypatch.setattr(capture.repo, "get_job", lambda key: pytest.fail("payload hydration"))

    def lose(*args):
        client.calls.append(("eval", args))
        raise OSError("unconfirmed Redis reply")

    with monkeypatch.context() as patch:
        patch.setattr(client, "eval", lose)
        assert not app.state.process_due_live_jobs_once()
    assert app.state.process_due_live_jobs_once()
    assert not app.state.process_due_live_jobs_once()
    first, retry = [args for method, args in client.calls if method == "eval"]
    assert first == retry
    item = json.loads(first[-1])
    current = capture.repo.get_job_summary(capture.job)
    assert item == {
        "id": capture.job,
        "message_id": f"analysis-job:{capture.job}",
        "preparation_attempt": 1,
        "preparation_lease_token": current["processing"]["lease_token"],
    }
    queue.ack_result(json.dumps({"job_id": capture.job, "status": "COMPLETED"}))
    assert ("delete", (first[2],)) in client.pipeline_value.calls


@pytest.mark.parametrize("outcome", ["cancel", "delete", "dataset", "terminal"])
def test_unconfirmed_delivery_cannot_revive_changed_job(capture, monkeypatch, outcome):
    saved = _interrupt(capture, monkeypatch, lambda: capture.due(13), outcome == "terminal")
    job_id = saved["id"]
    repo = capture.repo
    if outcome == "cancel":
        response = capture.client.post(f"{JOBS}/{job_id}/cancel", json={})
        _assert_private(response)
        assert response.json()["status"] == "CANCELLED"
    elif outcome == "delete":
        assert repo.delete_job(job_id)
    elif outcome == "dataset":
        repo.save_job_metadata({**saved, "dataset_id": "another"})
    else:
        finish_analysis(capture.app, capture.client, capture.queue, job_id, monkeypatch)
    expected = repo.get_job(job_id)
    monkeypatch.setattr(capture.queue, "enqueue", lambda item: pytest.fail("stale dispatch"))
    assert not capture.due(30)
    assert repo.get_job(job_id) == expected


def test_confirmation_cannot_overwrite_racing_cancellation(capture, monkeypatch):
    enqueue = capture.queue.enqueue
    cancelled = []

    def accept_then_cancel(item):
        enqueue(item)
        response = capture.client.post(f"{JOBS}/{capture.job}/cancel", json={})
        cancelled.append(response.json()["status"])

    monkeypatch.setattr(capture.queue, "enqueue", accept_then_cancel)
    assert capture.due(13)
    assert cancelled == ["CANCELLED"]
    assert _read_committed(capture.repo, capture.job)["status"] == "CANCELLED"
    assert not capture.due(30)


def test_tick_bounded_fair_and_no_history_hydration(capture, monkeypatch):
    assert capture.due(13)
    finish_analysis(capture.app, capture.client, capture.queue, capture.job, monkeypatch)
    capture.queue.jobs.clear()
    repo = capture.repo
    repo.save_job({"id": "legacy", "mode": "LIVE", "status": "ANALYZING"})
    path = f"{JOBS}/{capture.job}/reanalyze"
    pending = set()
    attempted = []

    def refuse(item):
        attempted.append(item["id"])
        raise OSError("backlog")

    with monkeypatch.context() as patch:
        patch.setattr(capture.queue, "enqueue", refuse)
        for i in range(9):
            response = capture.client.post(path, json={"idempotency_key": f"backlog-{i}"})
            assert response.status_code == 201, response.text
            pending.add(response.json()["id"])
        assert len(pending) == 9 and pending == set(attempted)
        attempted.clear()
        read = repo.get_job
        hydrated = []

        def track(key):
            hydrated.append(key)
            return read(key)

        patch.setattr(repo, "list_jobs", lambda: pytest.fail("history scan"))
        patch.setattr(repo, "get_job", track)
        assert not capture.due(30)
        assert len(attempted) == 8 and attempted == hydrated
        assert not capture.due(31)
        assert set(attempted) == pending and attempted == hydrated
    for tick in range(3):
        capture.due(32 + tick)
    assert len(capture.queue.jobs) == 9
    assert {item["id"] for item in capture.queue.jobs} == pending


def test_local_restart_routes_pending_only_through_due_tick(tmp_path, monkeypatch):
    path = tmp_path / "pending.db"
    with closing(SQLiteRepository(path)) as repo:
        live = Session(repo, monkeypatch)
        with closing(live.client):
            assert live.due(0)
            saved = _interrupt(live, monkeypatch, lambda: live.due(13), False)
    queue = MemoryControllerQueue()
    enqueue = queue.enqueue
    calls = []
    finished = Event()

    def record(item):
        calls.append(item["message_id"])
        enqueue(item)

    monkeypatch.setattr(queue, "enqueue", record)
    with closing(SQLiteRepository(path)) as reopened:
        app = application.create_app(
            Settings(environment="test", _env_file=None),
            reopened,
            queue=queue,
            local_analysis_worker_health_path=tmp_path / "health.json",
        )
        runtime = app.state.local_analysis_runtime
        publish = runtime.publish

        def observe(result):
            publish(result)
            if result["status"] == "COMPLETED":
                finished.set()

        monkeypatch.setattr(runtime, "publish", observe)
        with TestClient(app) as client:
            assert finished.wait(5)
            response = client.get(f"{JOBS}/{saved['id']}")
            _assert_private(response)
            assert response.json()["status"] == "COMPLETED"
            assert response.json()["dataset_id"] == saved["dataset_id"]
        assert not runtime.thread.is_alive()
    assert calls == [f"analysis-job:{saved['id']}"]


@pytest.mark.parametrize("fault", ["read", "changed"])
def test_local_handoff_checks_current_snapshot_without_losing_envelope(
    tmp_path, monkeypatch, fault
):
    with closing(SQLiteRepository(tmp_path / "handoff.db")) as repo:
        live = Session(repo, monkeypatch)
        with closing(live.client):
            assert live.due(0) and live.due(13)
        app = application.create_app(
            Settings(environment="test", _env_file=None),
            repo,
            queue=live.queue,
            local_analysis_worker_health_path=tmp_path / "health.json",
        )
        runtime = app.state.local_analysis_runtime
        try:
            if fault == "read":

                def fail(key):
                    raise OSError("temporary read failure")

                with monkeypatch.context() as patch:
                    patch.setattr(repo, "get_job_summary", fail)
                    runtime._step()
                assert runtime.last_error and len(live.queue.jobs) == 1
                runtime._step()
                assert runtime.bridge.jobs.get_nowait()["id"] == live.job
            else:
                job = repo.get_job_summary(live.job)
                assert job is not None
                repo.save_job_metadata({**job, "dataset_id": "changed"})
                runtime._step()
                assert runtime.bridge.jobs.empty() and not runtime.inflight
            assert not live.queue.jobs
        finally:
            runtime.coordinator.shutdown(wait=True)


def test_sqlite_snapshot_and_child_rollback_leave_no_dispatch(tmp_path, monkeypatch):
    path = tmp_path / "atomic.db"
    with closing(SQLiteRepository(path)) as repo:
        live = Session(repo, monkeypatch)
        with closing(live.client):
            assert live.due(0)
            before = _read_committed(repo, live.job)
            repo.connection.execute(
                "CREATE TEMP TRIGGER abort_snapshot AFTER UPDATE ON job_flow_records "
                "BEGIN SELECT RAISE(ABORT, 'freeze fault'); END"
            )
            with pytest.raises(sqlite3.IntegrityError, match="freeze fault"):
                live.due(13)
            assert _read_committed(repo, live.job) == before
            assert not repo.connection.in_transaction and not live.queue.jobs
            repo.connection.execute("DROP TRIGGER abort_snapshot")
            assert live.due(14)
            finish_analysis(live.app, live.client, live.queue, live.job, monkeypatch)
            live.queue.jobs.clear()
            repo.connection.execute(
                "CREATE TEMP TRIGGER abort_child AFTER INSERT ON idempotency "
                "BEGIN SELECT RAISE(ABORT, 'child fault'); END"
            )
            route = f"{JOBS}/{live.job}/reanalyze"
            body = {"idempotency_key": "child-fault"}
            with pytest.raises(sqlite3.IntegrityError, match="child fault"):
                live.client.post(route, json=body)
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as reader:
                assert reader.execute("SELECT id FROM objects WHERE kind='job'").fetchall() == [
                    (live.job,)
                ]
                assert reader.execute("SELECT job_id FROM idempotency").fetchall() == [(live.job,)]
            assert not repo.connection.in_transaction
            assert not live.due(30) and not live.queue.jobs
            repo.connection.execute("DROP TRIGGER abort_child")
            child = live.client.post(route, json=body)
            assert child.status_code == 201
            assert [entry["id"] for entry in live.queue.jobs] == [child.json()["id"]]
