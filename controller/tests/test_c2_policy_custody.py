"""A completed worker result must describe the same frozen inputs as the admitted job."""

import json
from contextlib import closing

import pytest
from c2hunter_analysis.policy_trace import build_policy_trace, signature_digest
from c2hunter_worker.analysis import execute_analysis
from c2hunter_worker.runtime import Worker
from fastapi.testclient import TestClient
from test_analysis_job_api import payload, synthetic_flows
from test_analysis_jobs_router import Harness, ordinary
from test_c2_policy_pipeline import policy_job
from test_result_publication import Delivery

from c2hunter_controller.app import create_app
from c2hunter_controller.c2_evaluation_publication import replay_publication
from c2hunter_controller.config import Settings
from c2hunter_controller.local_analysis_runtime import LocalWorkerQueue
from c2hunter_controller.policy_publication import actual_publication, admit_policy
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import SQLiteRepository
from c2hunter_controller.schemas import FlowRecord
from c2hunter_controller.storage import MemoryFlowStore

JOBS = "/api/v1/analysis-jobs"
PIN = "c2_policy_signature_digest"
TRACE = "c2_policy_trace"
COVERAGE = "c2_policy_coverage"
PEER = "203.0.113.44"
SIGNATURE = {
    "id": "synthetic",
    "name": "example",
    "enabled": True,
    "created_at": "2026-07-01T00:00:00Z",
    "payload_hash": "7" * 64,
}


def _historical_app(repo, queue):
    store = MemoryFlowStore()
    row = FlowRecord.model_validate(
        dict(
            synthetic_flows()[0],
            direction="UNKNOWN",
            destination_ip=PEER,
            protocol="UDP",
            destination_port=443,
            payload_hash=SIGNATURE["payload_hash"],
        )
    )
    assert store.ingest_batch("s1", "sample", [row.model_dump(mode="json")]) == (True, 1)
    repo.upsert_sensor({"sensor_id": "s1"})
    repo.save_payload_signature(SIGNATURE)
    settings = Settings(
        environment="test", inline_flow_records_enabled=False, candidate_auto_enrichment_limit=0
    )
    return create_app(settings, repo, flow_store=store, queue=queue)


@pytest.mark.parametrize(
    "field,change",
    [
        ("control", None),
        ("start_time", "2026-07-20T00:00:01+00:00"),
        ("end_time", "2026-07-20T00:09:59+00:00"),
        ("sensor_ids", ["s2"]),
        ("internal_networks", ["192.0.2.0/24"]),
        ("payload_signatures", []),
        ("payload_signatures", [{**SIGNATURE, "version": 2}]),
        ("payload_signatures", None),
    ],
)
def test_queued_snapshot_is_admitted_without_loading_detached_rows(tmp_path, field, change):
    db = tmp_path / "queued.sqlite"
    queue = MemoryControllerQueue()
    acks = []
    body = payload(key=field)
    body["analysis"]["c2_policy_version"] = "service-v1"
    with closing(SQLiteRepository(db)) as repo:
        app = _historical_app(repo, queue)
        with closing(TestClient(app)) as client:
            created = client.post(JOBS, json=body)
            assert created.status_code == 201 and PIN not in created.text
            job_id = created.json()["id"]
            envelope = queue.jobs.pop()
            dispatched = envelope["payload"]
            assert dispatched["payload_signatures"] == [SIGNATURE]
            expected = execute_analysis(dispatched)
            assert [row["score"] for row in expected["candidates"]] == [80]
            # Leave every controller-generated digest untouched, even if the list disappears.
            if field != "control":
                if change is None:
                    del dispatched[field]
                else:
                    dispatched[field] = change
            bridge = LocalWorkerQueue()
            worker = Worker(queue=bridge, execute=execute_analysis, health_path=tmp_path / "health")
            result = worker._execute_job(envelope)
            assert result["status"] == "COMPLETED"
            queue.results.append(bridge.results.get_nowait())
            assert app.state.process_results_once()
            queue.results.append(json.loads(json.dumps({**result, "receipt": job_id})))
            queue.ack_result = lambda receipt: acks.append((receipt, repo.get_job_summary(receipt)))
            statements = []
            repo.connection.set_trace_callback(statements.append)
            assert app.state.process_results_once()
            repo.connection.set_trace_callback(None)
            assert not any(
                "job_flow_records" in q or "job_payload_signatures" in q for q in statements
            )
            app.state.wait_for_candidate_enrichment()
            detail = client.get(f"{JOBS}/{job_id}")
            assert detail.status_code == 200 and PIN not in detail.text and TRACE not in detail.text
    with closing(SQLiteRepository(db)) as reader:
        saved = reader.get_job(job_id)
        assert saved and saved["payload_signatures"] == [SIGNATURE]
        assert execute_analysis(saved) == expected
        rows = reader.get_candidates(job_id)
        ((receipt, summary),) = acks
        assert receipt == job_id and "payload_signatures" not in summary
        assert summary["status"] == saved["status"] == detail.json()["status"]
        actual = actual_publication(saved, rows, PEER)
        if field == "control":
            assert saved["status"] == "COMPLETED" and actual["score"] == 80
            assert [row["score"] for row in rows] == [80]
            assert detail.json()[COVERAGE] == saved[COVERAGE]
        else:
            assert saved["status"] == "FAILED" and saved["error_code"] == "INVALID_C2_RESULT"
            assert not rows and actual["status"] == "UNKNOWN"
            assert {TRACE, COVERAGE, "candidate_selection"}.isdisjoint(saved)
        assert summary[PIN] == saved[PIN] and saved[PIN] not in detail.text


@pytest.mark.parametrize(
    "signatures",
    [
        None,
        {},
        [None],
        [{"id": False}],
        [{**SIGNATURE, "enabled": 1}],
        [{**SIGNATURE, "version": [1]}],
        [{**SIGNATURE, "description": "x" * 4097}],
        [{**SIGNATURE, "payload_entropy": float("nan")}],
        [SIGNATURE] * 65537,
        [{**SIGNATURE, "description": "x" * 4096}] * 256,
    ],
)
def test_malformed_signature_snapshot_fails_before_reservation(signatures):
    h = Harness()
    h.calls.signatures.return_value = signatures
    with closing(TestClient(h.app, raise_server_exceptions=False)) as client:
        reply = client.post(JOBS, json=ordinary("invalid", c2_policy_version="service-v1"))
        assert reply.status_code == 409
        assert reply.json()["code"] == "C2_POLICY_SNAPSHOT_INVALID"
        assert reply.json()["message"] == "Unsupported saved C2 policy snapshot"
    h.calls.reserve.assert_not_called()
    assert h.repo.get_job_by_idempotency("invalid") is None
    with pytest.raises(ValueError):
        signature_digest(signatures)


def test_durable_admission_never_guesses_detached_signatures_are_empty(tmp_path):
    job = policy_job()
    job.update(
        status="ANALYZING",
        transitions=[],
        candidate_count=0,
        idempotency_key="unbound",
        payload_signatures=[SIGNATURE],
    )
    matched = execute_analysis(job)
    mismatch = execute_analysis({**job, "payload_signatures": []})
    assert matched[TRACE]["binding"] != mismatch[TRACE]["binding"]
    delivery = Delivery()
    delivery.result["result"] = mismatch
    with closing(SQLiteRepository(tmp_path / "unbound.db")) as repo:
        repo.save_job(job)
        summary = repo.get_job_summary(job["id"])
        assert summary and PIN not in summary and "payload_signatures" not in summary
        settings = Settings(environment="test", candidate_auto_enrichment_limit=0)
        app = create_app(settings, repo, queue=delivery)
        assert app.state.process_results_once() and delivery.acked == ["delivery-1"]
        app.state.wait_for_candidate_enrichment()
        stored = repo.get_job_summary(job["id"])
        assert stored and stored["status"] == "FAILED"
        assert stored["error_code"] == "INVALID_C2_RESULT" and TRACE not in stored
        assert repo.get_candidates(job["id"]) == []

    # The offline publisher owns the attached inputs and can pin them before storage.
    assert replay_publication(job, matched)["status"] == "COMPLETED"
    assert replay_publication(job, mismatch)["status"] == "FAILED"
    assert PIN not in job and job["payload_signatures"] == [SIGNATURE]


def test_only_service_admissions_pin_even_an_empty_list():
    h = Harness()
    h.calls.signatures.return_value = []
    for version in ("legacy", "service-v1"):
        reply = h.client.post(JOBS, json=ordinary(version, c2_policy_version=version))
        assert reply.status_code == 201
        saved = h.repo.get_job_summary(reply.json()["public"])
        assert saved
        if version == "legacy":
            assert PIN not in saved
        else:
            assert saved[PIN] == signature_digest([])


@pytest.mark.parametrize(
    "field,value",
    [
        ("start_time", None),
        ("end_time", "bad"),
        ("internal_networks", "10.0.0.0/8"),
        ("internal_networks", [False]),
        ("sensor_ids", None),
        ("sensor_ids", [{}]),
        ("payload_signatures", False),
    ],
)
def test_explicit_malformed_scope_never_becomes_a_snapshot(field, value):
    job = policy_job()
    job[field] = value
    with pytest.raises(ValueError):
        build_policy_trace(job, [], [], [], set())


def test_producer_ignores_echoed_pin_and_admission_requires_saved_pin_for_bound_requests():
    job = policy_job()
    result = execute_analysis(job)
    assert execute_analysis({**job, PIN: signature_digest([SIGNATURE])}) == result
    job["c2_policy_binding"] = "frozen"
    selection = result["candidate_selection"]
    rows = result["candidates"]
    for invalid in ({}, {PIN: None}, {PIN: signature_digest([SIGNATURE])}):
        with pytest.raises(ValueError):
            admit_policy({**job, **invalid}, result, rows, selection)
    job[PIN] = signature_digest([])
    assert admit_policy(job, result, rows, selection)[TRACE] == result[TRACE]
    job["payload_signatures"] = [SIGNATURE]
    with pytest.raises(ValueError):
        admit_policy(job, result, rows, selection)
