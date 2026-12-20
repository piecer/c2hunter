"""A saved decision is not a candidate field or an authorization to change a peer."""

import json
from contextlib import closing

import pytest
from c2hunter_worker.analysis import execute_analysis
from c2hunter_worker.runtime import Worker
from fastapi.testclient import TestClient
from test_analysis_job_api import api
from test_c2_detection_miss_reasons import _service
from test_c2_policy_pipeline import policy_job
from test_result_publication import Delivery, seed

from c2hunter_controller.app import _public_job, create_app
from c2hunter_controller.c2_result_admission import admit_c2_result
from c2hunter_controller.candidate_read import _public_candidate
from c2hunter_controller.config import Settings
from c2hunter_controller.job_history import history_row
from c2hunter_controller.local_analysis_runtime import LocalWorkerQueue
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository

PEER = "203.0.113.7"
MARKER = "diagnostics-private-sentinel"


@pytest.mark.parametrize("key", ["c2_policy_trace", "c2_policy_binding", "c2_policy_coverage"])
def test_no_nested_worker_policy_keys_in_candidate(key):
    row = {"candidate_ip": PEER, "score": 7, "evidence": [{"metrics": {key: MARKER}}]}
    with pytest.raises(ValueError):
        admit_c2_result({}, {"candidates": [row]}, "job")
    assert MARKER not in json.dumps(_public_candidate(row, {"id": "job"}))
    assert MARKER in json.dumps(row)


def test_private_publication_report_does_not_reach_job_detail_or_history():
    job = {
        "id": "job",
        "status": "COMPLETED",
        "analysis": {"c2_policy_version": "service-v1"},
        "c2_policy_binding": MARKER,
        "c2_policy_trace": {"peers": [MARKER]},
    }
    assert MARKER not in json.dumps(_public_job(job))
    assert MARKER not in json.dumps(history_row(job))


@pytest.mark.parametrize("mode", ["legacy", "service-v1"])
def test_unbound_coverage_cannot_be_echoed_by_job_detail(mode):
    job = {
        "status": "COMPLETED",
        "analysis": {"c2_policy_version": mode},
        "c2_policy_coverage": {"version": "service-v1", "warnings": [MARKER]},
    }
    assert "c2_policy_coverage" not in _public_job(job)
    assert MARKER in json.dumps(job)


@pytest.mark.parametrize(
    "kind,value,key",
    [
        ("DOMAIN_SUFFIX", "allowed.test", "domain"),
        ("TLS_FINGERPRINT", "tls-a", "tls_fingerprint"),
        ("CERT_FINGERPRINT", "cert-a", "certificate_fingerprint"),
    ],
)
@pytest.mark.parametrize("mixed", [False, True])
def test_new_service_exception_cannot_hide_unrelated_retained_evidence(kind, value, key, mixed):
    repo = MemoryRepository()
    client = api(repo)
    job = seed(repo)
    job["analysis"]["c2_policy_version"] = "service-v1"
    repo.save_job_metadata(job)
    evidence = [{"metrics": {key: value, "service_port": 443}}]
    if mixed:
        evidence.append({"metrics": {"service_port": 8443}})
    repo.save_candidates("job", [{"id": "old", "candidate_ip": PEER, "evidence": evidence}])
    response = client.post(
        "/api/v1/allowlist", json={"type": kind, "value": value, "description": "one service"}
    )
    assert response.status_code == 201, response.text
    assert repo.get_candidates("job")[0].get("excluded", False) is not mixed
    result = client.post(
        "/api/v1/allowlist", json={"type": "CIDR", "value": PEER + "/32", "description": "peer"}
    )
    assert result.status_code == 201
    assert repo.get_candidates("job")[0]["suppressed_by_allowlist_id"] == result.json()["id"]


@pytest.mark.parametrize(
    "module,location,key",
    [
        ("network_anomaly", "control", None),
        ("network_anomaly", "report", "c2_policy_trace"),
        ("network_anomaly", "warnings", "c2_policy_trace"),
        ("network_anomaly", "warnings", "c2_policy_binding"),
        ("network_anomaly", "warnings", "c2_policy_selection_digest"),
        ("network_anomaly", "warnings", "expected_c2_observations"),
        ("ddos_attack", "warnings", "c2_policy_coverage"),
        ("c2", "warnings", "c2_policy_trace"),
        ("c2", "root", "c2_policy_binding"),
        ("legacy", "warnings", "c2_policy_coverage"),
        ("legacy", "root", "c2_policy_signature_digest"),
    ],
)
def test_wrong_owner_result_is_rejected_before_publication(module, location, key, tmp_path):
    job = policy_job()
    trace = execute_analysis(job)["c2_policy_trace"]
    assert trace["peers"]
    if module != "c2":
        job["analysis"] = {"module": "c2" if module == "legacy" else module}
    job.update(status="ANALYZING", idempotency_key="owner", transitions=[], candidate_count=0)
    delivery = Delivery()
    bridge = LocalWorkerQueue()
    worker = Worker(queue=bridge, execute=execute_analysis, health_path=tmp_path / "health")
    completed = worker._execute_job({"id": job["id"], "payload": job})
    assert completed["status"] == "COMPLETED"
    result = completed["result"]
    report = result.get(module, result)
    if location == "warnings":
        report.setdefault("warnings", []).append({key: trace})
    elif location == "report":
        report[key] = trace
    elif location == "root":
        result[key] = trace["binding"]
    delivery.result = json.loads(json.dumps({**completed, "receipt": "delivery-1"}))
    with closing(MemoryRepository()) as repo:
        repo.save_job(job)
        config = Settings(environment="test", candidate_auto_enrichment_limit=0)
        app = create_app(config, repo, queue=delivery)
        assert app.state.process_results_once()
        app.state.wait_for_candidate_enrichment()
        assert delivery.acked == ["delivery-1"]
        saved = repo.get_job_summary(job["id"])
        assert saved is not None
        if location == "control":
            assert saved["status"] == "COMPLETED" and saved[module] == report
            return
        assert saved["status"] == "FAILED" and saved["error_code"] == "INVALID_C2_RESULT"
        unpublished = {"candidate_selection", "c2_policy_trace", "c2_policy_coverage", module}
        assert unpublished.isdisjoint(saved)
        assert not repo.get_candidates(job["id"])


@pytest.mark.parametrize("suffix", ["/job", "", "?view=history"])
def test_saved_network_warnings_redact_nested_policy_on_all_job_reads(tmp_path, suffix):
    job = policy_job()
    trace = execute_analysis(job)["c2_policy_trace"]
    job.update(status="COMPLETED", idempotency_key="old", analysis={"module": "network_anomaly"})
    report = execute_analysis(job)["network_anomaly"]
    report["c2_policy_trace"] = trace
    report["warnings"].append({"visible": "keep", "c2_policy_trace": trace})
    job.update(
        network_anomaly=report,
        c2_policy_signature_digest=MARKER,
        warnings=[{"c2_policy_coverage": MARKER, "extra": [{"c2_policy_binding": MARKER}]}],
    )
    path = tmp_path / "legacy.db"
    with closing(SQLiteRepository(path)) as repo:
        repo.save_job(job)
    with closing(SQLiteRepository(path)) as repo:
        app = create_app(Settings(environment="test"), repo)
        with closing(TestClient(app)) as client:
            reply = client.get("/api/v1/analysis-jobs" + suffix)
            assert reply.status_code == 200
            assert trace["binding"] not in reply.text and MARKER not in reply.text
            assert "c2_policy_" not in reply.text
            row = reply.json() if suffix == "/job" else reply.json()["items"][0]
            assert row["network_anomaly"]["warnings"][-1] == {"visible": "keep"}
        saved = repo.get_job_summary("job")
        assert saved and saved["network_anomaly"] == report
    assert trace["binding"] not in json.dumps(history_row(job))
    assert report["warnings"][-1]["c2_policy_trace"] == trace


@pytest.mark.parametrize("overflow", [False, True])
def test_public_coverage_requires_an_intact_saved_binding_without_hydration(overflow, monkeypatch):
    job, rows = _service(overflow=overflow)
    with closing(MemoryRepository()) as repo:
        repo.save_job(job)
        repo.save_candidates(job["id"], rows)
        app = create_app(Settings(environment="test"), repo)
        for name in ("get_job", "get_candidates"):
            monkeypatch.setattr(repo, name, lambda *_: pytest.fail("unexpected hydration"))
        with closing(TestClient(app)) as client:
            path = f"/api/v1/analysis-jobs/{job['id']}"
            detail = client.get(path)
            assert detail.json()["c2_policy_coverage"] == job["c2_policy_coverage"]
            assert "c2_policy_selection_digest" not in detail.text
            job["c2_policy_trace"]["binding"] = "0" * 64
            repo.save_job_metadata(job)
            reply = client.get(path)
            assert reply.status_code == 200
            assert "c2_policy_coverage" not in reply.json()
