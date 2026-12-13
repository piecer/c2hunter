"""The factory selects and wires resources rather than declaring endpoints."""

import ast
import inspect
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from test_candidate_enrichment_failures import settings_payload
from test_ddos_attack_api import ddos_payload
from test_pcap_export_queue import _job as export_job
from test_result_publication import Delivery

from c2hunter_controller import app as assembly
from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import MemoryRepository

NOW = datetime(2099, 1, 1, tzinfo=UTC)


def test_analysis_and_provider_policies_are_owned_outside_assembly():
    state = create_app(Settings(environment="test"), MemoryRepository()).state
    assert state.integration_settings.__module__ == "c2hunter_controller.integration_policy"
    assert (
        state.process_pcap_preparations_once.__module__ == "c2hunter_controller.analysis_dispatch"
    )


def test_factory_is_composition_only():
    source = inspect.getsource(create_app)
    body = ast.parse(source).body[0]
    assert not [
        n.name
        for n in ast.walk(body)
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
        and n is not body
        and n.decorator_list
    ]
    assert body.end_lineno is not None
    assert body.end_lineno - body.lineno + 1 <= 300


def test_late_clock_supplies_missing_integration_timestamp(monkeypatch):
    repo = MemoryRepository()
    repo.save_integration_settings({"version": 1}, expected_version=0)
    app = create_app(Settings(environment="test"), repo)
    with TestClient(app) as client:
        clock = Mock()
        clock.now.return_value = NOW
        monkeypatch.setattr(assembly, "datetime", clock)
        response = client.get("/api/v1/integration-settings")
        assert response.status_code == 200
        assert response.json()["updated_at"] == NOW.isoformat()
        clock.now.assert_called_once_with(UTC)
        assert repo.get_integration_settings() == {"version": 1}


@pytest.mark.parametrize("fail_on", [1, 2, None])
def test_late_settings_clock_and_actor_run_between_staging_and_save(monkeypatch, fail_on):
    repo = MemoryRepository()
    app = create_app(
        Settings(
            environment="test",
            candidate_auto_enrichment_workers=1,
            candidate_auto_enrichment_queue_capacity=2,
        ),
        repo,
    )
    owner = app.state.lifecycle.results.enrichment
    original = owner.executor
    pools, events = [], []

    def stage(**kwargs):
        events.append("stage")
        pool = ThreadPoolExecutor(**kwargs)
        pools.append(pool)
        return pool

    def now(tz):
        events.append(tz)
        if events.count(UTC) == fail_on:
            raise RuntimeError("timestamp unavailable")
        return NOW

    def actor(request):
        events.append("actor")
        return "operator"

    save = Mock(wraps=repo.save_integration_settings)
    with TestClient(app, raise_server_exceptions=False) as client:
        before = repo.get_integration_settings()
        assert before is not None
        payload = settings_payload(client, candidate_auto_enrichment_queue_capacity=3)
        monkeypatch.setattr(assembly, "ThreadPoolExecutor", stage)
        monkeypatch.setattr(assembly, "datetime", Mock(now=now))
        monkeypatch.setattr(assembly, "_request_actor", actor)
        monkeypatch.setattr(repo, "save_integration_settings", save)
        response = client.put("/api/v1/integration-settings", json=payload)
        assert len(pools) == 1
        stored = repo.get_integration_settings()
        assert stored is not None
        if fail_on is not None:
            assert (response.status_code, response.text) == (500, "Internal Server Error")
            save.assert_not_called()
            assert stored == before
            assert owner.executor is original and not original._shutdown
            assert owner.snapshot() == {"workers": 1, "queue_capacity": 2}
            assert pools[0]._shutdown
        else:
            assert response.status_code == 200
            save.assert_called_once_with(stored, before["version"])
            assert stored["updated_at"] == NOW.isoformat()
            assert stored["updated_by"] == "operator"
            assert owner.executor is pools[0] and original._shutdown
            assert owner.snapshot() == {"workers": 1, "queue_capacity": 3}
        assert events == (["stage", UTC] if fail_on == 1 else ["stage", UTC, "actor", UTC])
    assert original._shutdown and pools[0]._shutdown


def test_readiness_is_independent_of_late_enrichment_repository_type(monkeypatch):
    class WorkerRepository(MemoryRepository):
        pass

    repo = WorkerRepository()
    app = create_app(Settings(environment="test"), repo)
    with TestClient(app, raise_server_exceptions=False) as client:
        monkeypatch.setattr(assembly, "PostgresRepository", WorkerRepository)
        monkeypatch.setattr(repo, "ready", Mock(side_effect=[False, True]))
        for expected in (False, True):
            response = client.get("/api/v1/ready")
            assert response.status_code == (200 if expected else 503)
            assert response.json()["dependencies"] == {
                "repository": expected,
                "flow_store": True,
                "queue": True,
            }


def test_late_clock_failure_does_not_ack_an_undated_start_event(monkeypatch):
    repo = MemoryRepository()
    repo.save_job({"id": "job", "status": "ANALYZING", "processing": {"phase": "ANALYSIS_QUEUED"}})
    queue = Delivery()
    queue.result.update(status="EVENT", event="ANALYSIS_STARTED")
    app = create_app(Settings(environment="test"), repo, queue=queue)
    with TestClient(app):
        clock = Mock()
        clock.now.side_effect = [RuntimeError("start time unavailable"), NOW]
        monkeypatch.setattr(assembly, "datetime", clock)
        with pytest.raises(RuntimeError, match="start time unavailable"):
            app.state.process_results_once()
        assert queue.acked == []
        queued = repo.get_job_summary("job")
        assert queued and queued["processing"]["phase"] == "ANALYSIS_QUEUED"
        assert app.state.process_results_once()
        assert queue.acked == ["delivery-1"]
        running = repo.get_job_summary("job")
        assert running and running["processing"]["phase_started_at"] == NOW.isoformat()


def test_late_clock_supplies_missing_terminal_processing_timestamp(monkeypatch):
    repo = MemoryRepository()
    repo.save_job({"id": "job", "status": "ANALYZING", "processing": {}, "transitions": []})
    queue = Delivery()
    queue.result["status"] = "FAILED"
    app = create_app(Settings(environment="test"), repo, queue=queue)
    transition = assembly.StateMachine.transition

    def undated_transition(machine, job, target, reason):
        transition(machine, job, target, reason)
        del job["completed_at"]

    with TestClient(app):
        monkeypatch.setattr(assembly.StateMachine, "transition", undated_transition)
        clock = Mock()
        clock.now.return_value = NOW
        monkeypatch.setattr(assembly, "datetime", clock)
        assert app.state.process_results_once()
        failed = repo.get_job_summary("job")
        assert failed and failed["processing"]["updated_at"] == NOW.isoformat()
        assert queue.acked == ["delivery-1"]


def test_due_live_job_uses_late_clock_and_end_time_parser(monkeypatch):
    repo = MemoryRepository()
    repo.save_job(
        {
            "id": "live",
            "mode": "LIVE",
            "status": "CAPTURING",
            "end_time": NOW.isoformat(),
            "transitions": [],
        }
    )
    app = create_app(Settings(environment="test"), repo)
    with TestClient(app):
        clock = Mock(wraps=datetime)
        clock.now.return_value = NOW
        monkeypatch.setattr(assembly, "datetime", clock)
        assert app.state.process_due_live_jobs_once()
        clock.now.assert_called_once_with(UTC)
        clock.fromisoformat.assert_called_once_with(NOW.isoformat())
        live = repo.get_job_summary("live")
        assert live and live["status"] == "UPLOADING"


@pytest.mark.parametrize(
    ("path", "command"),
    [
        ("/api/v1/candidates/c/verdicts", {"verdict": "CONFIRMED_C2"}),
        ("/api/v1/candidate-bulk-operations", {"command": "CONFIRMED_C2", "candidate_ids": ["c"]}),
    ],
)
def test_late_actor_owns_candidate_decision_and_action(monkeypatch, path, command):
    repo = MemoryRepository()
    repo.save_job({"id": "job"})
    repo.save_candidates("job", [{"id": "c", "candidate_ip": "203.0.113.1"}])
    app = create_app(Settings(environment="test"), repo)
    with TestClient(app) as client:
        monkeypatch.setattr(assembly, "_request_actor", lambda request: "operator")
        response = client.post(path, json={**command, "confidence": "HIGH", "note": "reviewed"})
        assert response.status_code == 200
        assert repo.list_candidate_decisions("c")[0]["created_by"] == "operator"
        assert repo.list_candidate_actions("c")[0]["created_by"] == "operator"


def test_late_actor_controls_export_visibility(monkeypatch):
    repo = MemoryRepository()
    path = "/api/v1/pcap-exports/e"
    job = export_job("e")
    job.update(candidate_id=None, cancellation_requested=False, status_url=path)
    repo.enqueue_pcap_export_job(job, capacity=1, per_principal_limit=1)
    app = create_app(Settings(environment="test"), repo)
    with TestClient(app) as client:
        assert client.get(path).status_code == 404
        monkeypatch.setattr(assembly, "_request_actor", lambda request: job["principal_scope"])
        response = client.get(path)
        assert response.status_code == 200
        assert "principal_scope" not in response.json()


def test_late_actor_is_recorded_on_job_reference_selection(monkeypatch):
    repo = MemoryRepository()
    repo.upsert_sensor({"sensor_id": "s1"})
    app = create_app(Settings(environment="test"), repo)
    with TestClient(app) as client:
        normal = client.post("/api/v1/analysis-jobs", json=ddos_payload("normal")).json()
        reference = {"job_id": normal["id"], "dataset_id": normal["dataset_id"]}
        monkeypatch.setattr(assembly, "_request_actor", lambda request: "operator")
        response = client.post(
            "/api/v1/analysis-jobs",
            json={**ddos_payload("analysis"), "ddos_normal_reference": reference},
        )
        assert response.status_code == 201
        saved = repo.get_job(response.json()["id"])
        assert saved and saved["ddos_reference_snapshot"]["reference"]["selected_by"] == "operator"


@pytest.mark.parametrize(("method", "payload"), [("GET", None), ("PATCH", {"name": "renamed"})])
def test_late_public_job_projection_for_detail_and_actions(monkeypatch, method, payload):
    repo = MemoryRepository()
    repo.save_job({"id": "job", "name": "original", "receipt": "private"})
    app = create_app(Settings(environment="test"), repo)
    with TestClient(app) as client:
        project = assembly._public_job
        monkeypatch.setattr(
            assembly, "_public_job", lambda job: {**project(job), "projected": True}
        )
        response = client.request(method, "/api/v1/analysis-jobs/job", json=payload)
        assert response.status_code == 200
        body = response.json()
        assert body.get("projected") is True
        assert body["name"] == ("original" if payload is None else "renamed")
        assert "receipt" not in body
