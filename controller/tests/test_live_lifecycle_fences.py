"""HTTP lifecycle operations against a real scheduler, worker and repository adapters."""

import hashlib
import sqlite3
from contextlib import closing
from copy import deepcopy
from datetime import timedelta
from unittest.mock import Mock

import publication_fixtures
import pytest
from fastapi.testclient import TestClient
from test_c2_capture_completeness import finish_analysis
from test_capture_publication import sql_snapshot
from test_durable_pipeline import AGENT_HEADERS, AGENT_TOKEN, flow, sensor
from test_live_delivery_http import BATCH, END, JOBS, START, Session

from c2hunter_controller import analysis_dispatch
from c2hunter_controller.production import PostgresRepository
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from c2hunter_controller.schemas import FlowRecord

adapter = publication_fixtures.publication_adapter


@pytest.fixture
def session(adapter, monkeypatch):
    live = Session(adapter, monkeypatch)
    with closing(live.client):
        yield live


def uploading(live):
    live.negotiate()
    assert live.open().status_code == 202
    assert live.send(live.body(1)).status_code == 202
    assert live.end(1).status_code == 202
    assert live.due(0)
    assert live.repo.get_job_summary(live.job)["status"] == "UPLOADING"


def after_first_summary(live, monkeypatch, callback):
    read = live.repo.get_job_summary
    seen = []

    def interleave(job_id):
        summary = read(job_id)
        if job_id == live.job and not seen:
            seen.append(summary["status"])
            callback()
        return summary

    monkeypatch.setattr(live.repo, "get_job_summary", interleave)
    return seen


@pytest.mark.parametrize("action", ["patch", "cancel", "patch-after-result", "cancel-after-result"])
def test_action_across_capture_publication(session, monkeypatch, action):
    live = session
    uploading(live)
    path = f"{JOBS}/{live.job}"
    published = []

    def publish():
        assert live.due(3)
        if action.endswith("after-result"):
            finish_analysis(live.app, live.client, live.queue, live.job, monkeypatch)
        published.append(live.repo.get_job(live.job))

    with monkeypatch.context() as patch:
        seen = after_first_summary(live, patch, publish)
        if action.startswith("patch"):
            response = live.client.patch(path, json={"name": "renamed"})
        else:
            response = live.client.post(path + "/cancel", json={"reason": "user stop"})
    assert seen == ["UPLOADING"]
    (winner,) = published
    assert winner["capture_delivery"]["status"] == "COMPLETE"
    assert response.status_code == (409 if action == "cancel-after-result" else 200)
    with closing(live.repo.for_background_worker()) as reader:
        saved = reader.get_job(live.job)
    assert (
        saved["dataset_id"] == winner["dataset_id"] == live.queue.jobs[0]["payload"]["dataset_id"]
    )
    assert saved["capture_delivery"] == winner["capture_delivery"]
    assert saved["flow_count"] == saved["packet_count"] == 1
    assert saved["flow_records"] == winner["flow_records"]
    assert saved["payload_signatures"] == winner["payload_signatures"]
    assert not live.due(30)
    if action == "cancel-after-result":
        assert saved == winner
        return
    public = live.client.get(path).json()
    assert response.json()["status"] == public["status"] == saved["status"]
    assert response.json()["dataset_id"] == public["dataset_id"] == winner["dataset_id"]
    if action == "cancel":
        assert saved["status"] == "CANCELLED"
        assert saved["transitions"][:-1] == winner["transitions"]
        assert saved["transitions"][-1]["from_status"] == "ANALYZING"
        assert saved["transitions"][-1]["reason"] == "user stop"
        assert live.client.post(path + "/cancel", json={}).status_code == 200
        assert live.repo.get_job(live.job) == saved
    else:
        assert saved["status"] == winner["status"]
        assert saved["transitions"] == winner["transitions"]
        assert saved["name"] == "renamed"
        assert saved["metadata_updates"][-1]["changes"] == {
            "name": {"from": winner["name"], "to": "renamed"}
        }


def test_patch_does_not_resurrect_deleted_terminal_job(session, monkeypatch):
    live = session
    path = f"{JOBS}/{live.job}"
    assert live.client.post(path + "/cancel", json={}).status_code == 200

    def delete():
        assert live.client.delete(path).status_code == 204

    seen = after_first_summary(live, monkeypatch, delete)
    response = live.client.patch(path, json={"description": "too late"})
    assert seen == ["CANCELLED"]
    assert response.status_code == 404
    with closing(live.repo.for_background_worker()) as reader:
        assert reader.get_job(live.job) is None
        assert reader.get_job_by_idempotency("job-1") is None


def test_parallel_edits_merge_history_from_current_value(session, monkeypatch):
    live = session
    path = f"{JOBS}/{live.job}"

    def first_edit():
        response = live.client.patch(path, json={"name": "peer", "description": "kept"})
        assert response.status_code == 200

    seen = after_first_summary(live, monkeypatch, first_edit)
    response = live.client.patch(path, json={"name": "final"})
    assert seen == ["CAPTURING"] and response.status_code == 200
    saved = live.repo.get_job_summary(live.job)
    assert (saved["description"], saved["name"]) == ("kept", "final")
    first, second = saved["metadata_updates"]
    assert first["changes"]["name"]["to"] == "peer"
    assert second["changes"] == {"name": {"from": "peer", "to": "final"}}


@pytest.mark.parametrize("action", ["cancel", "patch"])
def test_action_precommit_failure_leaves_initial_job_and_audit(session, monkeypatch, action):
    live = session
    uploading(live)
    path = f"{JOBS}/{live.job}"

    def snapshot():
        if isinstance(live.repo, MemoryRepository):
            return live.repo.get_job(live.job)
        return sql_snapshot(live.repo)

    initial = snapshot()
    save = live.repo.save_job_metadata
    fired = []

    def interrupt(job):
        # Memory publishes on assignment; SQL must still be borrowing after DML.
        if not isinstance(live.repo, MemoryRepository):
            save(job)
        fired.append(job["id"])
        assert snapshot() == initial
        raise RuntimeError("before outer commit")

    def request():
        if action == "cancel":
            return live.client.post(path + "/cancel", json={})
        return live.client.patch(path, json={"name": "reviewed"})

    with monkeypatch.context() as patch:
        patch.setattr(live.repo, "save_job_metadata", interrupt)
        with pytest.raises(RuntimeError, match="before outer commit"):
            request()
    assert fired == [live.job]
    assert snapshot() == initial
    assert request().status_code == 200
    updated = snapshot()
    assert updated != initial
    if isinstance(live.repo, PostgresRepository):
        assert len(updated[-1]) == len(initial[-1]) + 1


@pytest.mark.parametrize("status", ["FAILED", "COMPLETED"])
def test_result_read_before_patch_keeps_analyst_history(session, monkeypatch, status):
    live = session
    uploading(live)
    assert live.due(3)
    path = f"{JOBS}/{live.job}"

    method = "complete_job_with_candidates" if status == "COMPLETED" else "transition_job_terminal"
    commit = getattr(live.repo, method)
    seen = []

    def edit(job, *args):
        seen.append(job["status"])
        response = live.client.patch(path, json={"name": "revised", "description": "reviewed"})
        assert response.status_code == 200
        return commit(job, *args)

    monkeypatch.setattr(live.repo, method, edit)
    if status == "COMPLETED":
        finish_analysis(live.app, live.client, live.queue, live.job, monkeypatch)
    else:
        live.queue.results.append({"receipt": live.job, "job_id": live.job, "status": "FAILED"})
        assert live.app.state.process_results_once()
    assert seen == [status]
    with closing(live.repo.for_background_worker()) as reader:
        saved = reader.get_job(live.job)
    assert saved["status"] == status
    assert (saved["name"], saved["description"]) == ("revised", "reviewed")
    assert saved["metadata_updates"][0]["changes"]["name"]["to"] == "revised"
    assert saved["capture_delivery"]["dataset_id"] == saved["dataset_id"]


def rerun(live, key, refresh=False):
    return live.client.post(
        f"{JOBS}/{live.job}/reanalyze",
        json={"idempotency_key": key, "refresh_live_delivery": refresh},
    )


@pytest.mark.parametrize("phase", ["CAPTURING", "UPLOADING", "CANCELLED"])
def test_reanalysis_never_reserves_a_live_placeholder(session, monkeypatch, phase):
    live = session
    if phase != "CAPTURING":
        uploading(live)
    if phase == "CANCELLED":
        assert live.client.post(f"{JOBS}/{live.job}/cancel", json={}).status_code == 200
    assert live.repo.get_job_summary(live.job)["status"] == phase
    reserve = Mock(wraps=live.repo.create_job)
    with monkeypatch.context() as patch:
        patch.setattr(live.repo, "create_job", reserve)
        assert rerun(live, "refresh", True).status_code == 409
        assert rerun(live, "retry").status_code == 409
    reserve.assert_not_called()
    assert not live.queue.jobs
    assert live.repo.get_job_by_idempotency("retry") is None
    if phase == "UPLOADING":
        assert live.due(3)
        assert_child_matches_publication(live, rerun(live, "retry"))


def assert_child_matches_publication(live, response):
    assert response.status_code == 201, response.text
    with closing(live.repo.for_background_worker()) as reader:
        parent = reader.get_job(live.job)
        child = reader.get_job(response.json()["id"])
    assert child["dataset_id"] == parent["dataset_id"] == parent["capture_delivery"]["dataset_id"]
    assert child["capture_delivery"] == parent["capture_delivery"]
    assert child["flow_count"] == parent["flow_count"] == 1
    assert [FlowRecord.model_validate(row) for row in child["flow_records"]] == [
        FlowRecord.model_validate(row) for row in parent["flow_records"]
    ]


def test_sqlite_publication_cannot_enter_between_summary_and_parts(tmp_path, monkeypatch):
    database = tmp_path / "read-gap.db"
    with closing(SQLiteRepository(database)) as repo:
        live = Session(repo, monkeypatch)
        with closing(live.client):
            uploading(live)
            blocked = []

            def attempt_publication():
                with closing(sqlite3.connect(database, timeout=0)) as peer:
                    try:
                        peer.execute("BEGIN IMMEDIATE")
                    except sqlite3.OperationalError as exc:
                        blocked.append(exc.sqlite_errorcode)
                    else:
                        peer.rollback()
                        assert live.due(3)

            with monkeypatch.context() as patch:
                seen = after_first_summary(live, patch, attempt_publication)
                result = rerun(live, "read-gap")
            assert seen == ["UPLOADING"]
            assert result.status_code == 409
            assert blocked == [sqlite3.SQLITE_BUSY]
            assert not repo.connection.in_transaction
            assert repo.get_job_by_idempotency("read-gap") is None
            assert live.due(3)
            assert_child_matches_publication(live, rerun(live, "read-gap"))


def test_reanalysis_requires_coherent_frozen_delivery_and_parts(session, monkeypatch):
    live = session
    live.negotiate()
    assert live.open().status_code == 202
    assert live.send(live.body(1)).status_code == 202
    assert live.end(2).status_code == 202
    assert live.due(0) and live.due(13)
    finish_analysis(live.app, live.client, live.queue, live.job, monkeypatch)
    assert live.send(live.body(2)).json()["accepted"]
    parent = live.repo.get_job(live.job)
    delivery = parent["capture_delivery"]
    reserve = Mock(wraps=live.repo.create_job)
    with monkeypatch.context() as patch:
        patch.setattr(live.repo, "create_job", reserve)
        corruptions = (
            {"capture_delivery": {**delivery, "dataset_id": "wrong"}},
            {"capture_delivery": {**delivery, "revision": delivery["revision"] + 1}},
            {"flow_records": []},
            {"packet_count": 0},
        )
        outcomes = []
        for index, changes in enumerate(corruptions):
            live.repo.save_job({**deepcopy(parent), **changes})
            ordinary = rerun(live, f"ordinary-{index}")
            refresh = rerun(live, f"refresh-{index}", True)
            outcomes.append((ordinary.status_code, refresh.status_code))
        assert outcomes == [(409, 409)] * len(corruptions)
    reserve.assert_not_called()
    live.repo.save_job(parent)
    assert_child_matches_publication(live, rerun(live, "ordinary"))
    refreshed = rerun(live, "refresh", True)
    assert refreshed.status_code == 201 and refreshed.json()["flow_count"] == 2


@pytest.mark.parametrize("terminal", ["COMPLETED", "PARTIALLY_COMPLETED", "FAILED", "CANCELLED"])
def test_legacy_terminal_live_after_analysis_started_remains_readable(session, terminal):
    live = session
    assert live.due(0) and live.due(3)
    old = live.repo.get_job(live.job)
    assert old["transitions"][-1]["to_status"] == "ANALYZING"
    old.pop("capture_delivery")
    old.pop("source_type")
    old["status"] = terminal
    live.repo.save_job(old)
    result = rerun(live, "pre-delivery")
    assert result.status_code == 201
    assert result.json()["dataset_id"] == old["dataset_id"]
    assert "capture_delivery" not in result.json()


def limited_job(live):
    live.repo.upsert_sensor({"sensor_id": "s2"})
    live.repo.save_sensor_credential(
        {"sensor_id": "s2", "token_hash": hashlib.sha256(AGENT_TOKEN.encode()).hexdigest()}
    )
    registered = live.client.post(
        "/api/v1/sensors/register", json={**sensor(), "sensor_id": "s2"}, headers=AGENT_HEADERS
    )
    assert registered.status_code == 201
    live.job = live.create(
        idempotency_key="limited",
        sensor_ids=["s1", "s2"],
        capture={"directions": ["OUTBOUND"], "max_packets": 2},
    )
    live.now = START + timedelta(seconds=2)


def heartbeat(live, sensor_id):
    return live.client.post(
        f"/api/v1/sensors/{sensor_id}/heartbeat",
        headers=AGENT_HEADERS,
        json={
            "reported_at": live.now.isoformat(),
            "status": "ONLINE",
            "cpu_percent": 0,
            "memory_percent": 0,
            "disk_percent": 0,
            "active_job_ids": [],
            "completed_capture_jobs": [{"job_id": live.job, "stop_reason": "MAX_PACKETS"}],
            "received_packets": 1,
            "dropped_packets": 0,
            "pending_bytes": 0,
        },
    )


def test_heartbeat_interleaved_with_peer_preserves_both_completions(session, monkeypatch):
    live = session
    limited_job(live)
    replies = []

    def peer():
        replies.append(heartbeat(live, "s2").status_code)

    seen = after_first_summary(live, monkeypatch, peer)
    replies.append(heartbeat(live, "s1").status_code)
    assert seen == ["CAPTURING"] and replies == [200, 200]
    with closing(live.repo.for_background_worker()) as reader:
        job = reader.get_job(live.job)
    assert job["capture_completions"] == {
        sid: {"stop_reason": "MAX_PACKETS", "reported_at": live.now.isoformat()}
        for sid in ("s1", "s2")
    }
    assert job["status"] == "UPLOADING"
    assert job["end_time"] == job["capture_stopped_at"] == live.now.isoformat()
    assert job["capture"]["requested_end_time"] == END.isoformat()
    assert heartbeat(live, "s1").status_code == 200
    assert live.repo.get_job(live.job) == job


def test_repeated_active_cas_loss_is_retryable_not_success(session, monkeypatch):
    live = session
    limited_job(live)
    refuse = Mock(return_value=None)
    with monkeypatch.context() as patch:
        patch.setattr(analysis_dispatch, "transition_capture", refuse)
        response = heartbeat(live, "s1")
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "1"
    assert 1 < refuse.call_count <= 5
    assert not live.repo.get_job(live.job).get("capture_completions")
    assert heartbeat(live, "s1").status_code == 200
    assert set(live.repo.get_job(live.job)["capture_completions"]) == {"s1"}


def test_heartbeat_losing_to_cancel_remains_a_late_noop(session, monkeypatch):
    live = session
    limited_job(live)
    winner = []

    def cancel():
        assert live.client.post(f"{JOBS}/{live.job}/cancel", json={}).status_code == 200
        winner.append(live.repo.get_job(live.job))

    seen = after_first_summary(live, monkeypatch, cancel)
    assert heartbeat(live, "s1").status_code == 200
    assert seen == ["CAPTURING"] and winner == [live.repo.get_job(live.job)]
    assert winner[0]["status"] == "CANCELLED"


def test_heartbeat_cannot_move_to_a_rebound_capture(session, monkeypatch):
    live = session
    limited_job(live)

    def rebind():
        old = live.repo.get_job_summary(live.job)
        live.repo.save_job_metadata({**old, "dataset_id": "replacement"})

    seen = after_first_summary(live, monkeypatch, rebind)
    reply = heartbeat(live, "s1")
    assert seen == ["CAPTURING"] and reply.status_code == 409
    assert reply.json()["error"]["code"] == "CAPTURE_CHANGED"
    assert not live.repo.get_job_summary(live.job).get("capture_completions")


def test_legacy_absent_source_type_reaches_dispatch_and_completion(session, monkeypatch):
    live = session
    job = live.repo.get_job(live.job)
    assert job.pop("source_type") == "SENSOR_CAPTURE"
    live.repo.save_job(job)
    row = {**flow(), "timestamp": (START + timedelta(seconds=1)).isoformat()}
    batch = live.client.post(
        BATCH, headers=AGENT_HEADERS, json={"batch_id": "legacy-observation", "records": [row]}
    )
    assert batch.status_code == 202
    assert live.due(0) and live.repo.get_job_summary(live.job)["status"] == "UPLOADING"
    assert live.due(3)
    assert not live.due(300)
    (envelope,) = live.queue.jobs
    queued = envelope["payload"]
    assert queued["status"] == "ANALYZING" and queued["flow_count"] == 1
    assert queued["source_type"] == "SENSOR_CAPTURE"
    assert queued["dataset_id"] != job["dataset_id"]
    assert queued["capture_delivery"]["status"] == "UNCONFIRMED"
    finished = finish_analysis(live.app, live.client, live.queue, live.job, monkeypatch)
    assert finished["capture_delivery"] == queued["capture_delivery"]
    assert_child_matches_publication(live, rerun(live, "legacy-child"))


def test_explicit_non_sensor_source_never_falls_back_to_legacy(session):
    live = session
    before = live.repo.get_job(live.job)
    for value in (None, "", "PCAP_UPLOAD"):
        for phase in ("CAPTURING", "UPLOADING"):
            invalid = {**before, "source_type": value, "status": phase}
            live.repo.save_job(invalid)
            assert not live.due(300)
            assert live.repo.get_job(live.job) == invalid
    assert not live.queue.jobs


@pytest.mark.parametrize("refresh", [False, True])
def test_maximum_name_retains_reanalysis_suffix(session, monkeypatch, refresh):
    live = session
    name = "가" * 200
    path = f"{JOBS}/{live.job}"
    assert live.client.patch(path, json={"name": name}).status_code == 200
    live.negotiate()
    assert live.open().status_code == 202
    assert live.end(1).status_code == 202
    assert live.due(0) and live.due(13)
    finish_analysis(live.app, live.client, live.queue, live.job, monkeypatch)
    assert live.send(live.body(1)).json()["accepted"]
    params = {"idempotency_key": "named-child", "refresh_live_delivery": refresh}
    with closing(TestClient(live.app, raise_server_exceptions=False)) as client:
        result = client.post(path + "/reanalyze", json=params)
    assert result.status_code == 201, result.text
    child = live.repo.get_job(result.json()["id"])
    assert len(child["name"]) == 200
    assert child["name"] == result.json()["name"] == name[:190] + "-reanalyze"
    assert child["flow_count"] == int(refresh)
    assert live.repo.get_job_summary(live.job)["name"] == name
    assert rerun(live, "named-child", refresh).json()["id"] == child["id"]
