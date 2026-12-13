"""Job responses and metadata resolve application hooks at the original call site."""

from datetime import UTC, datetime, timedelta, timezone
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from test_analysis_job_api import payload, synthetic_flows
from test_analysis_jobs_router import JOBS, PCAPS, capture
from test_ddos_attack_api import ddos_payload

from c2hunter_controller import app as assembly
from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import MemoryRepository

ZONE = timezone(timedelta(hours=1))
NOW = datetime(2099, 1, 1, tzinfo=UTC)


def test_patch_clock_failure_precedes_save(monkeypatch):
    repo = MemoryRepository()
    repo.save_job({"id": "job", "name": "old"})
    app = assembly.create_app(Settings(environment="test"), repo)
    save = Mock(wraps=repo.save_job_metadata)
    clock = Mock()
    clock.now.side_effect = RuntimeError("no timestamp")
    with TestClient(app, raise_server_exceptions=False) as client:
        monkeypatch.setattr(assembly, "datetime", clock)
        monkeypatch.setattr(repo, "save_job_metadata", save)
        assert client.patch(f"{JOBS}/job", json={"name": "old"}).status_code == 200
        assert client.patch(f"{JOBS}/job", json={"name": "new"}).status_code == 500
        clock.now.assert_called_once_with(UTC)
        save.assert_not_called()
        stored = repo.get_job_summary("job")
        assert stored and stored["name"] == "old"


def test_patch_binds_after_timestamp_before_save(monkeypatch):
    repo = MemoryRepository()
    repo.save_job({"id": "job", "name": "old", "receipt": "private"})
    app = assembly.create_app(Settings(environment="test"), repo)
    save = repo.save_job_metadata
    project = assembly._public_job
    clock = Mock()
    wrong = Mock(side_effect=AssertionError("wrong projector"))

    def now(zone):
        monkeypatch.setattr(assembly, "_public_job", project)
        return NOW.astimezone(zone)

    def persist(job):
        monkeypatch.setattr(assembly, "_public_job", wrong)
        return save(job)

    with TestClient(app, raise_server_exceptions=False) as client:
        monkeypatch.setattr(assembly, "_public_job", wrong)
        monkeypatch.setattr(assembly, "datetime", clock)
        monkeypatch.setattr(assembly, "UTC", ZONE)
        monkeypatch.setattr(repo, "save_job_metadata", persist)
        clock.now.side_effect = now
        response = client.patch(f"{JOBS}/job", json={"name": "new"})
        assert response.status_code == 200
        assert response.json()["updated_at"] == NOW.astimezone(ZONE).isoformat()
        stored = repo.get_job_summary("job")
        assert stored and response.json()["name"] == stored["name"] == "new"
        assert "receipt" not in response.json()
        wrong.assert_not_called()


@pytest.mark.parametrize("route", ["ordinary", "binary", "reanalyze"])
def test_inline_projection_either_side_of_execution(monkeypatch, route):
    repo = MemoryRepository()
    repo.upsert_sensor({"sensor_id": "s1"})
    app = assembly.create_app(Settings(environment="test"), repo)
    project, calculate = assembly._public_job, assembly.calculate
    reserve = repo.create_job
    events = []

    def install(label):
        def projection(job):
            events.append(label)
            return project(job)

        monkeypatch.setattr(assembly, "_public_job", projection)

    def create(job):
        result = reserve(job)
        install("reserved")
        return result

    def execute(*args, **kwargs):
        events.append("execute")
        install("executing")
        return calculate(*args, **kwargs)

    with TestClient(app) as client:
        data = payload(flows=synthetic_flows())
        path = JOBS
        if route == "reanalyze":
            parent = client.post(path, json=data)
            assert parent.status_code == 201
            path += f"/{parent.json()['id']}/reanalyze"
            data = {"idempotency_key": "child"}
        install("entry")
        monkeypatch.setattr(repo, "create_job", create)
        monkeypatch.setattr(assembly, "calculate", execute)
        if route == "binary":
            response = client.post(
                PCAPS,
                params={"name": "upload", "filename": "wire.pcap"},
                content=capture(),
                headers={"content-type": "application/octet-stream"},
            )
        else:
            response = client.post(path, json=data)
        assert response.status_code == 201
        assert response.json()["status"] == "COMPLETED"
        assert "flow_records" not in response.json()
        assert events == ["execute", "executing" if route == "ordinary" else "reserved"]


def test_reference_timestamp_resolved_after_actor_and_not_on_replay(monkeypatch):
    repo = MemoryRepository()
    repo.upsert_sensor({"sensor_id": "s1"})
    app = assembly.create_app(Settings(environment="test"), repo)
    clock = Mock()
    clock.now.side_effect = NOW.astimezone

    def actor(request):
        monkeypatch.setattr(assembly, "datetime", clock)
        monkeypatch.setattr(assembly, "UTC", ZONE)
        return "reviewer"

    with TestClient(app) as client:
        normal = client.post(JOBS, json=ddos_payload("normal")).json()
        data = ddos_payload("selected")
        data["ddos_normal_reference"] = {"job_id": normal["id"], "dataset_id": normal["dataset_id"]}
        monkeypatch.setattr(assembly, "_request_actor", actor)
        response = client.post(JOBS, json=data)
        assert response.status_code == 201
        key = response.json()["id"]
        assert client.post(JOBS, json=data).json()["id"] == key
        saved = repo.get_job(key)
        assert saved
        selected = saved["ddos_reference_snapshot"]["reference"]
        assert selected["selected_by"] == "reviewer"
        assert selected["selected_at"] == NOW.astimezone(ZONE).isoformat()
        clock.now.assert_called_once_with(ZONE)


@pytest.mark.parametrize("module", ["c2", "ddos_attack"])
def test_upload_clock_distinguishes_early_replay_from_reservation_loss(monkeypatch, module):
    repo = MemoryRepository()
    app = assembly.create_app(Settings(environment="test"), repo)
    clock = Mock()
    stored_at = NOW + timedelta(minutes=1)
    # Only a bound request replays before allocating another slot timestamp.
    times = [NOW, stored_at] if module == "ddos_attack" else [NOW, NOW, stored_at]
    clock.now.side_effect = times
    data = {
        "idempotency_key": "upload",
        "name": "upload",
        "filename": "wire.pcap",
        "analysis_module": module,
        "analysis": {"module": module},
        "internal_networks": ["10.0.0.0/8"],
    }
    with TestClient(app) as client:
        monkeypatch.setattr(assembly, "datetime", clock)
        slot = client.post(f"{PCAPS}/initiate", json=data)
        assert slot.status_code == 201
        assert slot.json()["processing"]["phase_started_at"] == NOW.isoformat()
        retry = client.post(f"{PCAPS}/initiate", json=data)
        assert retry.json()["id"] == slot.json()["id"]
        for _ in range(2):
            uploaded = client.put(
                f"{PCAPS}/{slot.json()['id']}/capture",
                content=capture(),
                headers={"content-type": "application/octet-stream"},
            )
            assert uploaded.status_code == 202
            assert uploaded.json()["processing"]["phase_started_at"] == stored_at.isoformat()
        assert clock.now.call_count == len(times)
