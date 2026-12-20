"""Private filtered peers and native candidate times share the publication boundary."""

import json
from contextlib import closing
from datetime import datetime

import pytest
from c2hunter_worker.analysis import execute_analysis
from c2hunter_worker.runtime import Worker
from fastapi.encoders import jsonable_encoder
from fastapi.testclient import TestClient
from test_analysis_job_api import payload, synthetic_flows
from test_c2_policy_pipeline import policy_job
from test_result_publication import Delivery, seed

from c2hunter_controller.app import create_app
from c2hunter_controller.c2_result_admission import admit_c2_result
from c2hunter_controller.candidate_read import _public_candidate
from c2hunter_controller.config import Settings
from c2hunter_controller.job_history import history_row
from c2hunter_controller.local_analysis_runtime import LocalWorkerQueue
from c2hunter_controller.policy_publication import pin_policy_signatures
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository

JOBS = "/api/v1/analysis-jobs"
NETWORK = "network_anomaly"
TRACE = "c2_policy_trace"
FILTERED = ("198.51.100.81", "198.51.100.82")


def _settings():
    return Settings(environment="test", candidate_auto_enrichment_limit=0)


@pytest.fixture
def worker(tmp_path):
    runtime = Worker(
        queue=LocalWorkerQueue(), execute=execute_analysis, health_path=tmp_path / "health"
    )

    def execute(job):
        envelope = runtime._execute_job({"id": job["id"], "payload": job})
        assert envelope["status"] == "COMPLETED"
        return json.loads(json.dumps(dict(envelope, receipt="test"), allow_nan=False))

    return execute


@pytest.fixture
def filtered(worker):
    job = policy_job(peers=FILTERED)
    job.update(id="source", payload_signatures=[])
    job["allowlist"] = [{"type": "CIDR", "value": "198.51.100.0/24", "description": "test"}]
    pin_policy_signatures(job)
    result = worker(job)["result"]
    assert result["candidates"] == []
    peers = result[TRACE]["peers"]
    assert peers == dict.fromkeys(FILTERED)
    return peers


@pytest.mark.parametrize("module", ["service-v1", "legacy", NETWORK])
def test_displaced_filtered_map_fails_before_ack(worker, filtered, module):
    job = policy_job()
    if module != "service-v1":
        job["analysis"] = {"module": "c2" if module == "legacy" else module}
    job.update(status="ANALYZING", idempotency_key="target", transitions=[], payload_signatures=[])
    pin_policy_signatures(job)
    delivery = Delivery()
    delivery.result = worker(job)
    output = delivery.result["result"]
    assert not any(ip in json.dumps(output) for ip in FILTERED)
    if module == NETWORK:
        assert output[NETWORK]["warnings"]
        output[NETWORK]["summary"] = filtered
    else:
        output["candidates"][0]["evidence"][0]["metrics"] = filtered
    with closing(MemoryRepository()) as repo:
        repo.save_job(job)
        seen = []

        def ack(key):
            seen.append((key, repo.get_job_summary(job["id"]), repo.get_candidates(job["id"])))

        delivery.ack_result = ack
        app = create_app(_settings(), repo, queue=delivery)
        assert app.state.process_results_once()
        ((receipt, saved, rows),) = seen
        assert saved is not None
        assert receipt == "test" and saved["status"] == "FAILED"
        assert saved["error_code"] == "INVALID_C2_RESULT" and rows == []
        assert {NETWORK, TRACE, "candidate_selection", "c2_policy_coverage"}.isdisjoint(saved)
        assert saved == repo.get_job_summary(job["id"])


def test_reopened_jobs_and_candidates_hide_only_displaced_diagnostics(tmp_path, filtered):
    db = tmp_path / "legacy.sqlite"
    job = policy_job()
    job.update(status="COMPLETED", idempotency_key="saved", analysis={"module": NETWORK})
    report = execute_analysis(job)[NETWORK]
    codes = report["warnings"].copy()
    assert codes
    report["warnings"].append(filtered)
    job[NETWORK] = report
    candidate_job = policy_job()
    candidate_job.update(id="target", status="COMPLETED", idempotency_key="other")
    row = execute_analysis(candidate_job)["candidates"][0]
    row["id"] = "candidate"
    row["evidence"][0]["metrics"] = filtered
    row["hosts"].append(filtered)
    with closing(SQLiteRepository(db)) as repo:
        repo.save_job(job)
        repo.save_job(candidate_job)
        repo.save_candidates("target", [row])
    with closing(SQLiteRepository(db)) as reader:
        assert not reader.list_flow_labels("target") and not reader.list_flow_labels(job["id"])
        with closing(TestClient(create_app(_settings(), reader))) as client:
            for path in (f"{JOBS}/{job['id']}", JOBS, JOBS + "?view=history"):
                response = client.get(path)
                assert response.status_code == 200
                assert not any(ip in response.text for ip in FILTERED)
                body = response.json()
                item = next(item for item in body.get("items", [body]) if item["id"] == job["id"])
                assert item[NETWORK]["warnings"] == codes
            for base in (f"{JOBS}/target/candidates", "/api/v1/candidates"):
                for suffix in ("", "/candidate"):
                    response = client.get(base + suffix)
                    assert response.status_code == 200
                    assert not any(ip in response.text for ip in FILTERED)
                    body = response.json()
                    public = body if suffix else body["items"][0]
                    assert public["evidence"][0]["metrics"] == {}
                    assert public["hosts"] == row["hosts"][:-1]
        assert history_row(job)[NETWORK]["warnings"] == codes
        saved = reader.get_job_summary(job["id"])
        assert saved is not None and saved[NETWORK] == report
        assert reader.get_candidates("target") == [row]


def test_filtered_ipv6_peer_before_threshold_and_ordinary_metrics():
    factors = {"peers": 2, "unknown": None, "counts": {"192.0.2.1": 0}, "empty": {}}
    metrics = {"samples": [factors]}
    row = {"score": 1, "evidence": [{"metrics": metrics}]}
    assert admit_c2_result({}, {"candidates": [row]}, "job")[0][0]["evidence"] is row["evidence"]
    metrics["samples"].append({"2001:db8::1": None})
    with pytest.raises(ValueError):
        admit_c2_result({"minimum_candidate_score": 50}, {"candidates": [row]}, "job")
    public = _public_candidate(row, {"id": "job"})
    assert public["evidence"] == [{"metrics": {"samples": [factors]}}]
    assert len(metrics["samples"]) == 2


@pytest.mark.parametrize("service", [False, True])
def test_inline_native_timestamps_and_evidence_survive_all_candidate_reads(service):
    with closing(MemoryRepository()) as repo:
        repo.upsert_sensor({"sensor_id": "s1"})
        app = create_app(_settings(), repo)
        with closing(TestClient(app)) as client:
            body = payload(flows=synthetic_flows())
            if service:
                body["analysis"]["c2_policy_version"] = "service-v1"
            response = client.post(JOBS, json=body)
            assert response.status_code == 201 and response.json()["status"] == "COMPLETED"
            uid = response.json()["id"]
            app.state.wait_for_candidate_enrichment()
            (row,) = repo.get_candidates(uid)
            assert type(row["first_seen"]) is type(row["evidence"][0]["last_seen"]) is datetime
            for base in (f"{JOBS}/{uid}/candidates", "/api/v1/candidates"):
                for suffix in ("", "/" + row["id"]):
                    response = client.get(base + suffix)
                    assert response.status_code == 200 and TRACE not in response.text
                    result = response.json()
                    public = result if suffix else result["items"][0]
                    assert public["evidence_count"] == len(row["evidence"]) > 0
                    for saved, actual in zip(
                        [row, *row["evidence"]], [public, *public["evidence"]], strict=True
                    ):
                        for field in ("first_seen", "last_seen"):
                            assert datetime.fromisoformat(actual[field]) == saved[field]
                        if "metrics" in saved:
                            assert actual["metrics"] == jsonable_encoder(saved["metrics"])
            assert repo.get_candidates(uid) == [row]


def test_unsupported_native_values_are_not_stringified():
    class Opaque:
        def __str__(self):
            pytest.fail("untrusted value coerced")

    class UntrustedTimestamp(datetime):
        def isoformat(self, *args, **kwargs):
            pytest.fail("untrusted timestamp coerced")

    for value in (Opaque(), UntrustedTimestamp(2026, 1, 1)):
        row = {"score": 4, "first_seen": value, "extra": value}
        with pytest.raises(ValueError):
            admit_c2_result({}, {"candidates": [row]}, "job")
        assert {"first_seen", "extra"}.isdisjoint(_public_candidate(row, {"id": "job"}))


@pytest.mark.parametrize(
    "fields,accepted",
    [
        ({}, True),
        ({"warnings": []}, True),
        ({"warnings": ["normal"]}, True),
        ({"warnings": None}, False),
        ({"warnings": "warning"}, False),
        ({"warnings": [1]}, False),
        ({"warnings": [{}]}, False),
        ({"summary": []}, False),
        ({"summary": {"flow_count": False}}, False),
    ],
)
def test_network_warning_field_is_optional_but_strict_when_present(fields, accepted):
    with closing(MemoryRepository()) as repo:
        repo.save_job({**seed(repo), "analysis": {"module": NETWORK}})
        queue = Delivery()
        report = {"summary": {"flow_count": 0}, **fields}
        queue.result["result"] = {NETWORK: report}
        app = create_app(_settings(), repo, queue=queue)
        assert app.state.process_results_once() and queue.acked == ["delivery-1"]
        saved = repo.get_job_summary("job")
        assert saved is not None
        if accepted:
            assert saved["status"] == "COMPLETED" and saved[NETWORK] == report
            assert saved["candidate_count"] == 0 and not repo.get_candidates("job")
        else:
            assert saved["status"] == "FAILED" and saved["error_code"] == "INVALID_C2_RESULT"
            assert NETWORK not in saved and repo.get_candidates("job")[0]["id"] == "old"
