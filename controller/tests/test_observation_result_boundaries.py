"""Staged C2 result custody through the worker, terminal write and candidate APIs."""

import json
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from c2hunter_worker.analysis import execute_analysis
from c2hunter_worker.runtime import Worker
from fastapi.testclient import TestClient
from test_analysis_history_pcap_api import _pcap

from c2hunter_controller.app import create_app
from c2hunter_controller.c2_result_admission import admit_c2_result
from c2hunter_controller.candidate_read import _candidate_list_projection, _public_candidate
from c2hunter_controller.config import Settings
from c2hunter_controller.local_analysis_runtime import LocalWorkerQueue
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository

PCAP = "/api/v1/pcap-analysis-jobs"
JOBS = "/api/v1/analysis-jobs"
SUMMARY = "c2_observations"
RESERVED = ("c2_observation", "c2_observation_version", "expected_c2_observations", SUMMARY)
MARKER = "synthetic-private-field"


@pytest.fixture(params=["memory", "sqlite"])
def repo(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Any]:
    with closing(
        MemoryRepository() if request.param == "memory" else SQLiteRepository(tmp_path / "jobs.db")
    ) as repository:
        yield repository


@pytest.fixture
def staged(repo: Any, tmp_path: Path) -> Iterator[Any]:
    queue = MemoryControllerQueue()
    config = Settings(environment="test", c2_observations_enabled=True)
    app = create_app(config, repo, queue=queue)
    with closing(TestClient(app)) as client:
        request = {
            "name": "synthetic",
            "filename": "offline.pcap",
            "idempotency_key": "staged-observations",
            "internal_networks": ["10.0.0.0/8"],
            "analysis_module": "c2",
            "analysis": {"module": "c2", "minimum_candidate_score": 0},
        }
        job_id = client.post(f"{PCAP}/initiate", json=request).json()["id"]
        upload = client.put(
            f"{PCAP}/{job_id}/capture",
            content=_pcap(),
            headers={"content-type": "application/vnd.tcpdump.pcap"},
        )
        assert upload.status_code == 202 and app.state.process_pcap_preparations_once()
        bridge = LocalWorkerQueue()
        worker = Worker(queue=bridge, execute=execute_analysis, health_path=tmp_path / "health")
        result = worker._execute_job(queue.jobs.pop(0))
        assert result["status"] == "COMPLETED" and result["result"]["candidates"]
        queue.results.append(bridge.results.get_nowait())
        assert app.state.process_results_once()
        running = repo.get_job_summary(job_id)
        assert running["processing"]["phase"] == "ANALYSIS_RUNNING"
        assert result["result"][SUMMARY] == running["expected_c2_observations"]
        yield app.state, client, queue, json.loads(json.dumps({**result, "receipt": job_id}))
        app.state.wait_for_candidate_enrichment()


def assert_failed(job: dict[str, Any]) -> None:
    assert job["status"] == job["processing"]["phase"] == "FAILED"
    assert job["error_code"] == "INVALID_C2_RESULT"
    assert job["processing"]["updated_at"] == job["processing"]["phase_started_at"]
    assert job["processing"]["updated_at"] == job["completed_at"] == job["updated_at"]
    assert SUMMARY not in job and "candidate_selection" not in job


@pytest.mark.parametrize("mutation", ["missing", "boolean"])
def test_invalid_result_fails_before_ack(
    repo: Any, staged: Any, monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    state, client, queue, result = staged
    job_id = result["job_id"]
    if mutation == "missing":
        del result["result"][SUMMARY]
    else:
        result["result"][SUMMARY]["headers"] = False
    acks = []
    monkeypatch.setattr(
        queue, "ack_result", lambda key: acks.append((key, repo.get_job_summary(key)))
    )
    monkeypatch.setattr(repo, "complete_job_with_candidates", lambda *_: pytest.fail("success"))

    def fail_write(*_: Any) -> None:
        raise RuntimeError("terminal write failed")

    with monkeypatch.context() as fault:
        fault.setattr(repo, "transition_job_terminal", fail_write)
        queue.results.append(result)
        with pytest.raises(RuntimeError, match="terminal write failed"):
            state.process_results_once()
    assert not acks and repo.get_job_summary(job_id)["processing"]["phase"] == "ANALYSIS_RUNNING"
    queue.results.append(result)
    assert state.process_results_once()
    assert [key for key, _ in acks] == [job_id]
    assert_failed(acks[0][1])
    assert_failed(client.get(f"{JOBS}/{job_id}").json())
    assert not repo.get_candidates(job_id)


def assert_private_fields_absent(value: Any) -> None:
    text = json.dumps(value)
    leaked = [key for key in (*RESERVED, MARKER) if f'"{key}"' in text]
    assert not leaked
    assert text.count(MARKER) == 0


@pytest.mark.parametrize("key", [*RESERVED, "all"])
@pytest.mark.parametrize("nested", [False, True], ids=["top", "evidence"])
def test_misplaced_worker_fields_refuse_the_entire_result(
    repo: Any, staged: Any, key: str, nested: bool
) -> None:
    state, client, queue, result = staged
    job_id = result["job_id"]
    candidate = result["result"]["candidates"][0]
    fields = dict.fromkeys(RESERVED, MARKER) if key == "all" else {key: None}
    if nested:
        candidate["evidence"].append({"metrics": {"series": [fields]}})
    else:
        candidate.update(fields)
    queue.results.append(result)
    assert state.process_results_once()
    assert_failed(repo.get_job_summary(job_id))
    assert not repo.get_candidates(job_id)
    for path in (f"{JOBS}/{job_id}", f"{JOBS}/{job_id}/candidates", "/api/v1/candidates"):
        response = client.get(path)
        assert response.status_code == 200
        assert_private_fields_absent(response.json())


def test_worker_control_and_preexisting_candidate_projections(repo: Any, staged: Any) -> None:
    state, client, queue, result = staged
    job_id = result["job_id"]
    assert_private_fields_absent(result["result"]["candidates"])
    queue.results.append(result)
    assert state.process_results_once()
    state.wait_for_candidate_enrichment()
    detail = client.get(f"{JOBS}/{job_id}").json()
    assert detail["status"] == detail["processing"]["phase"] == "COMPLETED"
    assert detail[SUMMARY] == result["result"][SUMMARY]
    assert detail["candidate_selection"] == result["result"]["candidate_selection"]
    candidates = repo.get_candidates(job_id)
    candidate = candidates[0]
    assert candidate["score"] == result["result"]["candidates"][0]["score"]
    # Simulate an old stored row without passing through the new worker admission fence.
    fields = dict.fromkeys(RESERVED, MARKER)
    candidate.update(fields)
    candidate["extra"] = {"keep": True, "values": [{**fields, "visible": 1}]}
    candidate["evidence"].append({"metrics": {**fields, "visible": 2}})
    repo.save_candidates(job_id, candidates)
    cid = candidate["id"]
    for base in (f"{JOBS}/{job_id}/candidates", "/api/v1/candidates"):
        for suffix in ("", "?sort=ti_priority", f"/{cid}"):
            response = client.get(base + suffix)
            assert response.status_code == 200
            body = response.json()
            assert_private_fields_absent(body)
            row = body if suffix.startswith("/") else body["items"][0]
            assert row["id"] == cid
            assert row["extra"] == {"keep": True, "values": [{"visible": 1}]}
            assert row["evidence"][-1] == {"metrics": {"visible": 2}}
    assert_private_fields_absent(client.get("/api/v1/dashboard").json())
    assert repo.get_candidates(job_id)[0]["extra"] == candidate["extra"]


def test_nested_candidate_privacy_precedes_coercion_and_selection() -> None:
    fields = dict.fromkeys(RESERVED, MARKER)
    candidate = {"score": 1, "hosts": (fields,), "evidence": ({"metrics": fields},)}
    for row in (_public_candidate(candidate, {"id": "job"}), _candidate_list_projection(candidate)):
        assert_private_fields_absent(row)
    assert candidate["hosts"] == (fields,) and fields[SUMMARY] == MARKER
    with pytest.raises(ValueError):
        admit_c2_result({"minimum_candidate_score": 50}, {"candidates": [candidate]}, "job")


def test_malformed_nesting_cannot_exhaust_the_candidate_privacy_check() -> None:
    cyclic: list[Any] = []
    cyclic.append(cyclic)
    deep: Any = {SUMMARY: MARKER}
    for _ in range(1200):
        deep = [deep]
    for value in (deep, cyclic):
        candidate = {"score": 1, "extra": value, "keep": True}
        with pytest.raises(ValueError):
            admit_c2_result({}, {"candidates": [candidate]}, "job")
        projected = _public_candidate(candidate, {"id": "job"})
        assert projected["keep"]
        assert_private_fields_absent(projected)
