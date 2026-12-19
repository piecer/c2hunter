"""S02 capture-delivery evidence must be distinct from analysis success."""

from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_durable_pipeline import AGENT_HEADERS, job_payload, register_sensor
from test_network_source_coverage import native, packets

from c2hunter_controller import app as app_module
from c2hunter_controller.config import Settings
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import SQLiteRepository
from c2hunter_controller.schemas import DDoSAttackReport, FlowRecord
from c2hunter_controller.storage import MemoryFlowStore


@pytest.fixture
def repository(tmp_path):
    repo = SQLiteRepository(tmp_path / "jobs.sqlite3")
    try:
        yield repo
    finally:
        repo.connection.close()


def finish_analysis(application, client, queue, identity, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "sensor/worker/src"))
    from c2hunter_worker.analysis import execute_analysis

    result = execute_analysis(application.state.repository.get_job(identity))
    queue.results.append(
        {"receipt": identity, "job_id": identity, "status": "COMPLETED", "result": result}
    )
    acknowledgements = []
    original_ack = queue.ack_result

    def record_ack(receipt):
        acknowledgements.append(receipt)
        original_ack(receipt)

    with monkeypatch.context() as patch:
        patch.setattr(queue, "ack_result", record_ack)
        assert application.state.process_results_once() is True
    assert acknowledgements == [identity]
    public = client.get(f"/api/v1/analysis-jobs/{identity}")
    assert public.status_code == 200, public.text
    assert public.json()["status"] == "COMPLETED"
    return public.json()


def run_legacy_capture(repository, monkeypatch, *, module="c2", nonempty=False, mode="LIVE"):
    now = datetime(2026, 12, 17, 12, tzinfo=UTC)
    clock = [now]
    monkeypatch.setattr(app_module, "_now", lambda: clock[0])

    queue = MemoryControllerQueue()
    application = app_module.create_app(
        Settings(
            environment="test",
            _env_file=None,
            inline_flow_records_enabled=False,
            flow_ingestion_grace_seconds=60,
        ),
        repository,
        flow_store=MemoryFlowStore(),
        queue=queue,
    )
    # No ASGI background runtime: drive the same registered production owners explicitly.
    client = TestClient(application)
    register_sensor(client)
    rows = (
        [
            FlowRecord.model_validate(row).model_dump(mode="json")
            for row in native().records(*packets(), start_time=now)
        ]
        if nonempty
        else []
    )
    if rows:
        ingested = client.post(
            "/api/v1/sensors/s1/flow-batches",
            json={"batch_id": "observed-packets", "records": rows},
            headers=AGENT_HEADERS,
        )
        assert ingested.status_code == 202, ingested.text
    payload = job_payload()
    payload["analysis"]["module"] = module
    payload["capture"]["directions"] = ["OUTBOUND", "INBOUND"]
    payload.update(
        mode=mode,
        start_time=now.isoformat(),
        end_time=(now + timedelta(seconds=10)).isoformat(),
    )
    created = client.post("/api/v1/analysis-jobs", json=payload)
    assert created.status_code == 201, created.text
    identity = created.json()["id"]
    if mode == "LIVE":
        assert queue.jobs == []
        clock[0] = now + timedelta(seconds=10)
        assert application.state.process_due_live_jobs_once() is True
        uploading = repository.get_job(identity)
        assert uploading is not None and uploading["status"] == "UPLOADING"
        assert application.state.process_due_live_jobs_once() is False
        assert queue.jobs == []
        clock[0] = now + timedelta(seconds=70)
        assert application.state.process_due_live_jobs_once() is True
    assert len(queue.jobs) == 1
    queued = queue.jobs[0]["payload"]
    assert queued["id"] == identity
    assert queued["flow_records"] == rows
    completed = finish_analysis(application, client, queue, identity, monkeypatch)
    return application, client, queue, queued, completed


def test_legacy_sensor_analysis_success_retains_unconfirmed_capture(repository, monkeypatch):
    """Worker success is independent of whether the empty dataset is complete."""
    _, _, _, queued, completed = run_legacy_capture(repository, monkeypatch)
    expected = {
        "version": "capture-delivery-v1",
        "scope": "FLOW_DATASET",
        "status": "UNCONFIRMED",
        "reason": "TERMINAL_RECEIPT_UNAVAILABLE",
        "dataset_id": queued["dataset_id"],
    }
    assert completed.get("capture_delivery") == expected
    assert queued["capture_delivery"] == expected
    persisted = repository.get_job(completed["id"])
    assert persisted is not None and persisted["capture_delivery"] == expected
    assert completed["capture_incomplete"] is True
    assert any("LIVE_CAPTURE_DELIVERY_UNCONFIRMED" in item for item in completed["warnings"])


def test_reanalysis_keeps_delivery_provenance_and_only_its_warning(repository, monkeypatch):
    application, client, queue, _, completed = run_legacy_capture(repository, monkeypatch)
    identity = completed["id"]
    source = repository.get_job(identity)
    source["warnings"].append("unrelated attempt warning")
    repository.save_job_metadata(source)
    original = deepcopy(repository.get_job(identity))
    expected = original["capture_delivery"]
    warning = completed["warnings"][0]
    for generation in range(2):
        created = client.post(
            f"/api/v1/analysis-jobs/{identity}/reanalyze",
            json={"idempotency_key": f"delivery-child-{generation}"},
        )
        assert created.status_code == 201, created.text
        identity = created.json()["id"]
        child = repository.get_job(identity)
        assert child.get("capture_delivery") == expected
        assert child["dataset_id"] == original["dataset_id"]
        assert child["capture_incomplete"] is True
        assert child["warnings"] == [warning]
        public = finish_analysis(application, client, queue, identity, monkeypatch)
        assert public["capture_delivery"] == expected
        assert public["warnings"] == [warning]
    assert repository.get_job(original["id"]) == original


@pytest.mark.parametrize("module", ["network_anomaly", "ddos_attack"])
@pytest.mark.parametrize("nonempty", [False, True])
def test_live_report_preserves_observations_but_not_complete_coverage(
    repository, monkeypatch, module, nonempty
):
    _, _, _, queued, completed = run_legacy_capture(
        repository, monkeypatch, module=module, nonempty=nonempty
    )
    report = completed[module]
    assert "PARTIAL_CAPTURE" in report["warnings"]
    assert report["summary"]["coverage_complete"] is False
    assert report["summary"]["counts_are_lower_bounds"] is True
    assert completed["flow_count"] == len(queued["flow_records"])
    assert bool(completed["flow_count"]) is nonempty
    if module == "ddos_attack":
        DDoSAttackReport.model_validate(report)
    else:
        assert report["summary"]["scanned_records"] == len(queued["flow_records"])
        assert bool(report["issues"]) is nonempty


@pytest.mark.parametrize("module", ["c2", "network_anomaly", "ddos_attack"])
def test_historical_snapshot_does_not_claim_live_delivery(repository, monkeypatch, module):
    _, _, _, queued, completed = run_legacy_capture(
        repository, monkeypatch, module=module, nonempty=True, mode="HISTORICAL"
    )
    for job in (queued, completed):
        assert "capture_delivery" not in job
        assert "capture_incomplete" not in job
        assert not any(
            "LIVE_CAPTURE_DELIVERY_UNCONFIRMED" in warning for warning in job.get("warnings", [])
        )


def test_late_batch_and_legacy_completion_cannot_upgrade_frozen_capture(repository, monkeypatch):
    application, client, _, _, completed = run_legacy_capture(repository, monkeypatch)
    identity = completed["id"]
    before = deepcopy(repository.get_job(identity))
    now = datetime.fromisoformat(before["start_time"])
    rows = [
        FlowRecord.model_validate(row).model_dump(mode="json")
        for row in native().records(*packets(), start_time=now)
    ]
    ingested = client.post(
        "/api/v1/sensors/s1/flow-batches",
        json={"batch_id": "late-packets", "records": rows},
        headers=AGENT_HEADERS,
    )
    assert ingested.status_code == 202, ingested.text
    response = client.post(
        "/api/v1/sensors/s1/heartbeat",
        headers=AGENT_HEADERS,
        json={
            "reported_at": (now + timedelta(seconds=75)).isoformat(),
            "status": "ONLINE",
            "cpu_percent": 0,
            "memory_percent": 0,
            "disk_percent": 0,
            "active_job_ids": [],
            "completed_capture_jobs": [{"job_id": identity, "stop_reason": "MAX_PACKETS"}],
            "received_packets": len(rows),
            "dropped_packets": 0,
            "pending_bytes": 0,
        },
    )
    assert response.status_code == 200, response.text
    assert application.state.process_due_live_jobs_once() is False
    assert repository.get_job(identity) == before
    assert client.get(f"/api/v1/analysis-jobs/{identity}").json() == completed


def test_reanalysis_coverage_is_detached_and_warning_is_deduplicated(repository, monkeypatch):
    from c2hunter_controller.reanalysis_service import _propagate_coverage

    _, _, _, _, completed = run_legacy_capture(repository, monkeypatch)
    before = deepcopy(completed)
    child = {"dataset_id": completed["dataset_id"], "analysis": {"module": "c2"}}
    _propagate_coverage(completed, child, "c2")
    _propagate_coverage(completed, child, "c2")
    assert child["warnings"] == completed["warnings"]
    assert child["warnings"] is not completed["warnings"]
    assert child["capture_delivery"] is not completed["capture_delivery"]
    child["capture_delivery"]["status"] = "test-only-mutation"
    child["warnings"].clear()
    assert completed == before


@pytest.mark.parametrize("source", ["inline", "pcap"])
def test_non_flowstore_sources_do_not_acquire_live_delivery_qualifier(repository, source):
    application = app_module.create_app(Settings(environment="test", _env_file=None), repository)
    client = TestClient(application)
    register_sensor(client)
    if source == "inline":
        payload = job_payload()
        payload["mode"] = "LIVE"
        payload["flow_records"] = [
            FlowRecord.model_validate(row).model_dump(mode="json")
            for row in native().records(
                *packets(), start_time=datetime.fromisoformat(payload["start_time"])
            )
        ]
        response = client.post("/api/v1/analysis-jobs", json=payload)
    else:
        response = client.post(
            "/api/v1/pcap-analysis-jobs?name=coverage-control&filename=coverage.pcap",
            content=native().capture(*packets()),
            headers={"content-type": "application/vnd.tcpdump.pcap"},
        )
    assert response.status_code == 201, response.text
    job = repository.get_job(response.json()["id"])
    assert job is not None and job["status"] == "COMPLETED"
    assert "capture_delivery" not in job
    assert "capture_incomplete" not in job
    assert not any(
        "LIVE_CAPTURE_DELIVERY_UNCONFIRMED" in warning for warning in job.get("warnings", [])
    )
