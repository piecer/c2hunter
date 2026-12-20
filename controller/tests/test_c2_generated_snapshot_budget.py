"""Reserve the final service-policy scope, not just the metadata at initiation."""

import struct
from contextlib import closing
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from c2hunter_analysis.policy_trace import validate_policy_snapshot
from fastapi.testclient import TestClient
from test_analysis_jobs_router import BINARY, PCAPS, capture
from test_c2_address_admission import SERVICE, _publish
from test_durable_pipeline import job_payload
from test_live_admission_and_stop import complete
from test_live_capture_scope import ScopedSession
from test_live_delivery_http import END, JOBS, START
from test_single_host_mode_api import creation_request

from c2hunter_controller import app, jobs
from c2hunter_controller.config import Settings
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from c2hunter_controller.schemas import AllowlistCreate
from c2hunter_controller.storage import MemoryFlowStore

LIMIT = 2**20
FIELDS = (
    "id",
    "dataset_id",
    "created_at",
    "analysis",
    "sensor_ids",
    "internal_networks",
    "start_time",
    "end_time",
    "allowlist",
)


def _units(value):
    if isinstance(value, dict):
        return 1 + sum(map(_units, value.values()))
    if isinstance(value, list):
        return 1 + sum(map(_units, value))
    return 1 + (len(value) if isinstance(value, str) else 0)


def _cost(job):
    return _units({key: job[key] for key in FIELDS})


def _rules(job, extra=0):
    # Every entry fits the settings contract; vary the very last unit independently.
    assert not job["allowlist"]
    template = AllowlistCreate(type="DOMAIN_SUFFIX", value="0000.example.test", description="ok")
    rows = [
        dict(template.model_dump(mode="json"), value=f"{i:04}.example.test", id=f"rule-{i}")
        for i in range(1024)
    ]
    width, remainder = divmod(LIMIT + extra - _cost(dict(job, allowlist=rows)), len(rows))
    for i, rule in enumerate(rows):
        rule["description"] += "x" * (width + (i < remainder))
        AllowlistCreate.model_validate({k: v for k, v in rule.items() if k != "id"})
    assert _cost(dict(job, allowlist=rows)) == LIMIT + extra
    return rows


@pytest.fixture
def fixed_creation(monkeypatch):
    # Keep the generated creation-clock width fixed between the pilot and boundary run.
    def build(*args, **kwargs):
        job = jobs.build_job(*args, **kwargs)
        job["created_at"] = datetime(2026, 1, 1, 0, 0, 0, 1, UTC).isoformat()
        return job

    monkeypatch.setattr(app, "build_job", build)


@pytest.mark.parametrize("sqlite, micros", [(False, 0), (True, 123456)])
def test_staged_reserves_prepared_identity_and_fractional_times(
    fixed_creation, monkeypatch, tmp_path, sqlite, micros
):
    clock = datetime(2026, 1, 1, microsecond=micros, tzinfo=UTC)
    monkeypatch.setattr(app, "_now", lambda: clock)
    settings = Settings(
        environment="test", inline_flow_records_enabled=False, candidate_auto_enrichment_limit=0
    )
    store, queue = MemoryFlowStore(), MemoryControllerQueue()
    with closing(SQLiteRepository(tmp_path / "jobs") if sqlite else MemoryRepository()) as repo:
        application = app.create_app(settings, repo, flow_store=store, queue=queue)
        with closing(TestClient(application)) as client:
            _exercise_staged((repo, store, queue, client), tmp_path)


def _exercise_staged(stored, tmp_path):
    repo, _, queue, client = stored
    path, body = creation_request("PCAP_UPLOAD", key="pilot", analysis=SERVICE)
    data = bytearray(capture())
    struct.pack_into("<I", data, 28, 123456)

    def prepare(uid):
        put = client.put(f"{PCAPS}/{uid}/capture", headers=BINARY, content=bytes(data))
        assert put.status_code == 202 and client.app.state.process_pcap_preparations_once()
        assert len(queue.jobs) == 1
        envelope = queue.jobs.pop()
        assert envelope["id"] == uid
        return envelope

    # Measure the actual longest staged scope with a real upload, not a replica of the guard.
    pilot = client.post(path, json=body)
    assert pilot.status_code == 201
    uid = pilot.json()["id"]
    pending = repo.get_job(uid)
    prepared = prepare(uid)["payload"]
    assert _cost(pending) < _cost(prepared)
    assert prepared["start_time"].endswith(".123456Z")
    assert prepared["end_time"].endswith(".123457Z")
    body["idempotency_key"] = "edge"
    for rules in (_rules(pending), _rules(prepared, 1)):
        with (
            patch.object(repo, "list_allowlist", return_value=rules),
            patch.object(repo, "create_job", wraps=repo.create_job) as reserve,
        ):
            denied = client.post(path, json=body)
            assert denied.status_code == 409
            assert denied.json()["error"]["code"] == "C2_POLICY_SNAPSHOT_INVALID"
            assert "example.test" not in denied.text
            reserve.assert_not_called()
            assert repo.get_job_by_idempotency("edge") is None and not queue.jobs
    rules = _rules(prepared)
    with patch.object(repo, "list_allowlist", return_value=rules):
        accepted = client.post(path, json=body)
    assert accepted.status_code == 201
    uid = accepted.json()["id"]
    assert repo.get_job(uid)["sensor_ids"] == ["pcap-upload:pending"]
    envelope = prepare(uid)
    final = envelope["payload"]
    assert final["allowlist"] == rules and _cost(final) == LIMIT
    validate_policy_snapshot(final)
    answer, saved = _publish(stored, envelope, tmp_path)
    assert answer["status"] == saved["status"] == "COMPLETED"
    assert saved["c2_policy_trace"]["binding"] == answer["result"]["c2_policy_trace"]["binding"]
    with patch.object(repo, "list_allowlist", side_effect=AssertionError("mutable policy")):
        retry = client.post(path, json=body)
        assert retry.status_code == 201 and retry.json()["id"] == uid and not queue.jobs


@pytest.mark.parametrize("limit", ["max_packets", "max_bytes"])
def test_early_capture_completion_reserves_controller_clock_precision(
    fixed_creation, monkeypatch, tmp_path, limit
):
    # In-process synthetic session. A whole-second deadline can become a fractional stop.
    with closing(MemoryRepository()) as repo:
        live = ScopedSession(repo, monkeypatch)
        with closing(live.client):
            assert live.client.post(f"{JOBS}/{live.job}/cancel", json={}).status_code == 200
            request = dict(
                job_payload(),
                mode="LIVE",
                start_time=START.isoformat(),
                end_time=END.isoformat(),
                capture={"directions": ["OUTBOUND"], limit: 1},
                idempotency_key="pilot",
                analysis=SERVICE,
            )
            pilot = live.client.post(JOBS, json=request)
            assert pilot.status_code == 201
            uid = pilot.json()["id"]
            waiting = repo.get_job(uid)
            assert waiting is not None
            assert live.client.post(f"{JOBS}/{uid}/cancel", json={}).status_code == 200
            live.now = START + timedelta(seconds=1, microseconds=2)
            expected = dict(waiting, end_time=live.now.isoformat())
            assert _cost(expected) > _cost(waiting)
            request["idempotency_key"] = "limit"
            with patch.object(repo, "list_allowlist", return_value=_rules(expected, 1)):
                denied = live.client.post(JOBS, json=request)
                assert denied.status_code == 409
                assert denied.json()["error"]["code"] == "C2_POLICY_SNAPSHOT_INVALID"
                assert repo.get_job_by_idempotency("limit") is None
            with patch.object(repo, "list_allowlist", return_value=_rules(expected)):
                created = live.client.post(JOBS, json=request)
            assert created.status_code == 201
            live.job = created.json()["id"]
            complete(live, "s1", live.now, limit.upper())
            assert live.due(13)
            (envelope,) = live.queue.jobs
            assert envelope["payload"]["end_time"] == expected["end_time"]
            assert _cost(envelope["payload"]) == LIMIT
            stored = repo, live.flows, live.queue, live.client
            answer, saved = _publish(stored, envelope, tmp_path)
            assert answer["status"] == saved["status"] == "COMPLETED"


@pytest.mark.parametrize("mode, inline", [("HISTORICAL", False), ("LIVE", False), ("LIVE", True)])
def test_unchanged_scope_can_use_the_entire_budget(fixed_creation, mode, inline):
    settings = Settings(environment="test", inline_flow_records_enabled=inline)
    with closing(MemoryRepository()) as repo:
        repo.upsert_sensor({"sensor_id": "s1"})
        queue = MemoryControllerQueue()
        application = app.create_app(settings, repo, flow_store=MemoryFlowStore(), queue=queue)
        with closing(TestClient(application)) as client:
            body = dict(job_payload(), mode=mode, analysis=SERVICE)
            if inline or mode == "HISTORICAL":
                body["capture"] = {"max_packets": 1}
            pilot = client.post(JOBS, json=body)
            assert pilot.status_code == 201
            raw = repo.get_job(pilot.json()["id"])
            assert raw is not None
            with patch.object(repo, "list_allowlist", return_value=_rules(raw)):
                reply = client.post(JOBS, json=dict(body, idempotency_key="at-limit"))
            assert reply.status_code == 201
            saved = repo.get_job(reply.json()["id"])
            assert _cost(saved) == LIMIT
            validate_policy_snapshot(saved)
            for growth in (1, -1, True, 0.5):
                with pytest.raises(ValueError, match="invalid C2 policy trace"):
                    validate_policy_snapshot(saved, scope_growth=growth)
