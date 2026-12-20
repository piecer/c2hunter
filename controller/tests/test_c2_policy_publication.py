"""Real staged PCAP bytes, worker execution, winning publication and durable readback."""

import json
from contextlib import closing
from copy import deepcopy

import pytest
from c2hunter_worker.analysis import execute_analysis
from c2hunter_worker.runtime import Worker
from fastapi.testclient import TestClient
from test_analysis_history_pcap_api import _pcap
from test_c2_policy_pipeline import policy_job
from test_https_beacon_pipeline import both_paths, request
from test_result_publication import Delivery

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.local_analysis_runtime import LocalWorkerQueue
from c2hunter_controller.policy_publication import pin_policy_signatures
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository

PCAP = "/api/v1/pcap-analysis-jobs"
JOBS = "/api/v1/analysis-jobs"
TRACE = "c2_policy_trace"
COVERAGE = "c2_policy_coverage"


@pytest.mark.parametrize("limit", [1, 2])
@pytest.mark.parametrize("minimum", [0, 100])
def test_same_report_for_inline_and_json_worker_including_empty_selection(limit, minimum):
    job = policy_job(
        peers=("203.0.113.4", "203.0.113.5"), max_candidates=limit, minimum_candidate_score=minimum
    )
    original = deepcopy(job)
    inline, remote = both_paths(job, execute_analysis)
    assert len(inline) == (limit if minimum == 0 else 0)
    assert TRACE in remote and COVERAGE not in remote
    wire = json.loads(json.dumps(execute_analysis(original), allow_nan=False))
    assert wire[TRACE] == remote[TRACE] == job[TRACE]
    assert COVERAGE in job
    assert len(json.dumps(wire[TRACE], separators=(",", ":")).encode()) <= 512 * 1024
    assert TRACE not in json.dumps(remote["candidates"])


@pytest.mark.parametrize("problem", ["stale", "unexpected", "foreign", "coverage", "counts"])
def test_incompatible_result_is_terminal_without_partial_publication(problem):
    with closing(MemoryRepository()) as repo:
        job = policy_job()
        job.update(status="ANALYZING", idempotency_key="policy-test", transitions=[])
        if problem == "unexpected":
            del job["analysis"]["c2_policy_version"]
        job["payload_signatures"] = []
        pin_policy_signatures(job)
        repo.save_job(job)
        delivery = Delivery()
        result = execute_analysis(job)
        if problem == "stale":
            result = execute_analysis(request())
        if problem == "unexpected":
            result[TRACE] = None
        if problem == "foreign":
            result = execute_analysis({**job, "dataset_id": "other-dataset"})
        if problem == "coverage":
            result[COVERAGE] = {"warnings": ["untrusted"]}
        if problem == "counts":
            del result["candidate_selection"]
        delivery.result["result"] = result
        app = create_app(Settings(environment="test"), repo, queue=delivery)
        assert app.state.process_results_once()
        app.state.wait_for_candidate_enrichment()
        stored = repo.get_job_summary(job["id"])
        assert stored and stored["status"] == "FAILED"
        assert stored["error_code"] == "INVALID_C2_RESULT"
        assert {TRACE, COVERAGE, "candidate_selection"}.isdisjoint(stored)
        assert not repo.get_candidates(job["id"])
        assert delivery.acked == ["delivery-1"]


def test_staged_observation_and_service_policy_share_one_publication(tmp_path):
    path = tmp_path / "jobs.db"
    queue = MemoryControllerQueue()
    config = Settings(environment="test", c2_observations_enabled=True)
    with closing(SQLiteRepository(path)) as repo:
        app = create_app(config, repo, queue=queue)
        with closing(TestClient(app)) as client:
            body = {
                "name": "policy and observations",
                "filename": "offline.pcap",
                "idempotency_key": "pcap-policy",
                "internal_networks": ["10.0.0.0/8"],
                "analysis": {"c2_policy_version": "service-v1"},
            }
            create = client.post(f"{PCAP}/initiate", json=body)
            assert create.status_code == 201, create.text
            job_id = create.json()["id"]
            response = client.put(
                f"{PCAP}/{job_id}/capture",
                content=_pcap(),
                headers={"content-type": "application/vnd.tcpdump.pcap"},
            )
            assert response.status_code == 202 and app.state.process_pcap_preparations_once()
            bridge = LocalWorkerQueue()
            worker = Worker(queue=bridge, execute=execute_analysis, health_path=tmp_path / "health")
            result = worker._execute_job(queue.jobs.pop(0))
            assert result["status"] == "COMPLETED", result.get("error_code")
            queue.results.append(bridge.results.get_nowait())
            assert app.state.process_results_once()
            wire = json.loads(json.dumps({**result, "receipt": job_id}, allow_nan=False))
            queue.results.append(wire)
            assert app.state.process_results_once()
            app.state.wait_for_candidate_enrichment()
            detail = client.get(f"{JOBS}/{job_id}").json()
            assert detail["status"] == "COMPLETED"
            assert detail["c2_observations"] == wire["result"]["c2_observations"]
            assert COVERAGE in detail
            for url in (
                JOBS,
                f"{JOBS}/{job_id}",
                f"{JOBS}/{job_id}/candidates",
                "/api/v1/candidates",
            ):
                reply = client.get(url)
                assert reply.status_code == 200
                assert TRACE not in reply.text and "c2_policy_binding" not in reply.text
    with closing(SQLiteRepository(path)) as reader:
        saved = reader.get_job(job_id)
        assert saved and saved[TRACE] == wire["result"][TRACE]
        assert saved[COVERAGE] == detail[COVERAGE]
        assert len(reader.get_candidates(job_id)) == saved["candidate_selection"]["selected_count"]
