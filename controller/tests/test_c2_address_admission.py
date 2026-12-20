"""Service endpoint admission at the request and captured-dataset boundaries."""

import json
from contextlib import closing
from unittest.mock import patch

import pytest
from c2hunter_analysis import ddos_packets
from c2hunter_worker import analysis
from c2hunter_worker.runtime import Worker
from fastapi.testclient import TestClient
from test_analysis_job_api import payload, synthetic_flows

from c2hunter_controller import capture_ingress, jobs
from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.flow_review import flow_id
from c2hunter_controller.local_analysis_runtime import LocalWorkerQueue
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import AnalysisJobCreate
from c2hunter_controller.storage import MemoryFlowStore

JOBS = "/api/v1/analysis-jobs"
SERVICE = {"c2_policy_version": "service-v1"}


@pytest.fixture
def stored():
    store = MemoryFlowStore()
    queue = MemoryControllerQueue()
    config = Settings(
        environment="test", inline_flow_records_enabled=False, candidate_auto_enrichment_limit=0
    )
    with closing(MemoryRepository()) as repo:
        repo.upsert_sensor({"sensor_id": "s1"})
        app = create_app(config, repo, flow_store=store, queue=queue)
        with closing(TestClient(app, raise_server_exceptions=False)) as client:
            try:
                yield repo, store, queue, client
            finally:
                app.state.wait_for_candidate_enrichment()


def _enqueue(stored, *batches, key="stored", **parameters):
    repo, store, queue, client = stored
    for i, rows in enumerate(batches):
        wire = json.dumps({"batch_id": f"batch-{i}", "records": rows}).encode()
        receipt = capture_ingress.ingest(repo, store, "s1", wire, None, None)
        assert receipt["accepted"] and receipt["record_count"] == len(rows)
    body = payload(key=key)
    body["capture"] = {"protocols": ["TCP", "UDP"]}
    body["internal_networks"].append("fd00::/8")
    body["analysis"].update(parameters)
    response = client.post(JOBS, json=body)
    assert response.status_code == 201, response.text
    assert response.json()["status"] == "ANALYZING" and len(queue.jobs) == 1
    envelope = queue.jobs.pop()
    job = envelope["payload"]
    assert job["id"] == response.json()["id"]
    assert repo.get_job(job["id"])["flow_records"] == job["flow_records"]
    return envelope


def _publish(stored, envelope, tmp_path):
    repo, _, queue, client = stored
    bridge = LocalWorkerQueue()
    worker = Worker(
        queue=bridge, execute=analysis.execute_analysis, health_path=tmp_path / "health"
    )
    result = worker._execute_job(envelope)
    queue.results.append(bridge.results.get_nowait())
    assert client.app.state.process_results_once()
    queue.results.append(json.loads(json.dumps({**result, "receipt": envelope["id"]})))
    assert client.app.state.process_results_once()
    client.app.state.wait_for_candidate_enrichment()
    return result, repo.get_job(envelope["id"])


def _assert_rejected_snapshot(stored, envelope, tmp_path, error):
    job = envelope["payload"]
    before = flow_id(job["id"], job["flow_records"][-1])
    with (
        patch.object(analysis, "service_scores", wraps=analysis.service_scores) as remote,
        patch.object(jobs, "service_scores", wraps=jobs.service_scores) as local,
    ):
        answer, saved = _publish(stored, envelope, tmp_path)
        assert remote.call_count == 0
        assert answer == {
            "job_id": job["id"],
            "status": "ERROR",
            "error_code": "ANALYSIS_EXECUTION_FAILED",
            "error": "worker analysis failed",
        }
        assert saved["status"] == "FAILED" and saved["error_code"] == answer["error_code"]
        assert not stored[0].get_candidates(job["id"])
        assert {"candidate_selection", "c2_policy_trace", "c2_policy_coverage"}.isdisjoint(saved)
        with pytest.raises(ValueError, match=error):
            jobs.evaluate_candidates(job)
        local.assert_not_called()
    assert job["flow_records"] == saved["flow_records"]
    assert before == flow_id(job["id"], saved["flow_records"][-1])


@pytest.mark.parametrize("side", ["source_ip", "destination_ip"])
@pytest.mark.parametrize(
    "invalid,count", [("2001:db8::77%zone", 1), ("2001:db8::77%zone", 4), ("bad:ip", 1)]
)
def test_stored_endpoints_refused_even_without_a_scored_peer(
    stored, tmp_path, side, invalid, count
):
    rows = [{**row, side: invalid} for row in synthetic_flows()[:count]]
    envelope = _enqueue(stored, rows, **SERVICE)
    assert len(envelope["payload"]["flow_records"]) == count
    assert all(row[side] == invalid for row in envelope["payload"]["flow_records"])
    _assert_rejected_snapshot(
        stored, envelope, tmp_path, "service-v1 requires unscoped IP endpoints"
    )


def _at_capacity():
    base = synthetic_flows()[0]
    return [
        dict(base, source_ip=f"FD00::{i:X}", destination_ip=f"2001:DB8::{i:X}", protocol="UDP")
        for i in range(1, 8193)
    ]


def _refused_before_reservation(repo, client, url, body, status, code):
    with (
        patch("c2hunter_controller.app.build_job", wraps=jobs.build_job) as allocate,
        patch.object(repo, "create_job", wraps=repo.create_job) as reserve,
        patch("c2hunter_controller.app.calculate", wraps=jobs.calculate) as execute,
    ):
        response = client.post(url, json=body)
        assert response.status_code == status, response.text[:500]
        assert response.json()["error"]["code"] == code
        assert "FD00::" not in response.text
        allocate.assert_not_called()
        reserve.assert_not_called()
        execute.assert_not_called()
        assert repo.get_job_by_idempotency(body["idempotency_key"]) is None


def test_known_capacity_checked_before_reservation_not_after_target_selection():
    rows = _at_capacity()
    rows.append(dict(rows[0], source_ip="FD00:0::1", destination_ip="2001:0DB8::1"))
    body = payload(flows=rows)
    body["analysis"].update(SERVICE, target_ip="192.0.2.1")
    accepted = AnalysisJobCreate.model_validate(body)
    assert len(accepted.flow_records) == 8193 and accepted.flow_records[-1].source_ip == "FD00:0::1"
    rows[-1]["source_ip"] = "FD00::2001"
    with closing(MemoryRepository()) as repo:
        repo.upsert_sensor({"sensor_id": "s1"})
        config = Settings(
            environment="test", inline_flow_records_enabled=True, candidate_auto_enrichment_limit=0
        )
        app = create_app(config, repo)
        with closing(TestClient(app, raise_server_exceptions=False)) as client:
            _refused_before_reservation(repo, client, JOBS, body, 422, "VALIDATION_ERROR")
            body["flow_records"] = [rows[-1]]
            retry = client.post(JOBS, json=body)
            assert retry.status_code == 201 and retry.json()["status"] == "COMPLETED"
            saved = repo.get_job(retry.json()["id"])
            assert saved and saved["flow_records"][0]["source_ip"] == "FD00::2001"
            app.state.wait_for_candidate_enrichment()


def test_service_budget_rejects_raw_excess_before_row_hydration():
    rows = _at_capacity()
    body = payload(flows=[*rows, dict(rows[0], destination_ip="2001:DB8::2001")])
    body["analysis"].update(SERVICE)
    with patch.object(
        ddos_packets, "validate_packet_evidence", wraps=ddos_packets.validate_packet_evidence
    ) as validate:
        with pytest.raises(ValueError, match="service-v1.*16384"):
            AnalysisJobCreate.model_validate(body)
        assert validate.call_count == 0
        body["flow_records"] = [rows[0]]
        assert AnalysisJobCreate.model_validate(body).flow_records[0].source_ip == "FD00::1"
        assert validate.call_count == 1


def test_retained_non_string_endpoint_is_not_decoded_as_text(stored, tmp_path):
    repo, _, queue, client = stored
    envelope = _enqueue(stored, synthetic_flows()[:1])
    _, root = _publish(stored, envelope, tmp_path)
    assert root["status"] == "COMPLETED"
    root["flow_records"][0]["source_ip"] = b"10.0.0.1"
    repo.save_job(root)
    assert repo.get_job(root["id"])["flow_records"][0]["source_ip"] == b"10.0.0.1"
    url = f"{JOBS}/{root['id']}/reanalyze"
    request = {**SERVICE, "idempotency_key": "upgrade"}
    _refused_before_reservation(repo, client, url, request, 409, "REANALYSIS_SOURCE_INVALID")
    assert not queue.jobs and repo.get_job(root["id"]) == root


def test_stored_overflow_across_batches_fails_whole_job_and_refuses_child(stored, tmp_path):
    repo, _, queue, client = stored
    rows = _at_capacity()
    extra = dict(rows[0], destination_ip="2001:DB8::2001")
    envelope = _enqueue(stored, rows, [extra], **SERVICE, target_ip="192.0.2.1")
    assert envelope["payload"]["flow_count"] == 8193
    _assert_rejected_snapshot(stored, envelope, tmp_path, "service-v1.*16384")
    url = f"{JOBS}/{envelope['id']}/reanalyze"
    _refused_before_reservation(
        repo, client, url, {"idempotency_key": "child"}, 409, "REANALYSIS_SOURCE_INVALID"
    )
    assert not queue.jobs
    legacy = client.post(url, json={"idempotency_key": "child", "c2_policy_version": "legacy"})
    assert legacy.status_code == 201 and len(queue.jobs) == 1
    original = envelope["payload"]["flow_records"]
    assert repo.get_job(envelope["id"])["flow_records"] == original
    for child, parent in zip(queue.jobs[0]["payload"]["flow_records"], original, strict=True):
        # Legacy child construction omits precisely these two null packet fields.
        assert {"raw_packet_hex", "payload_sample_hex"}.isdisjoint(child)
        assert dict(child, raw_packet_hex=None, payload_sample_hex=None) == parent
        assert flow_id(envelope["id"], child) == flow_id(envelope["id"], parent)


@pytest.mark.parametrize("replacement", [False, True])
@pytest.mark.parametrize("invalid", ["bad:ip", "2001:db8::1%zone"])
def test_service_selection_cannot_hide_or_parse_a_bad_retained_endpoint(
    stored, tmp_path, invalid, replacement
):
    repo, _, queue, client = stored
    first, other = synthetic_flows()[:2]
    bad = dict(other, destination_ip=invalid, protocol="UDP")
    envelope = _enqueue(stored, [first, bad])
    _, root = _publish(stored, envelope, tmp_path)
    assert root["status"] == "COMPLETED" and root["flow_records"][1]["destination_ip"] == invalid
    url = f"{JOBS}/{root['id']}/reanalyze"
    if replacement:
        # A legacy child contains only the TCP row. Replacing its selection
        # reads the original root again, not just the apparently clean child.
        body = {
            "idempotency_key": "legacy",
            "traffic_selection": {"include_filters": [{"protocol": "TCP"}]},
        }
        reply = client.post(url, json=body)
        assert reply.status_code == 201 and len(queue.jobs) == 1
        _, child = _publish(stored, queue.jobs.pop(), tmp_path)
        assert child["status"] == "COMPLETED" and child["flow_count"] == 1
        url = f"{JOBS}/{child['id']}/reanalyze"
    request = {
        **SERVICE,
        "idempotency_key": "promote",
        "traffic_selection": {"include_filters": [{"candidate_ip": first["destination_ip"]}]},
    }
    _refused_before_reservation(repo, client, url, request, 409, "REANALYSIS_SOURCE_INVALID")
    assert not queue.jobs and repo.get_job(root["id"]) == root


def test_two_alias_batches_keep_both_fallbacks_and_two_working_strings(stored, tmp_path):
    first = dict(
        synthetic_flows()[0], protocol="UDP", source_ip="FD00::01", destination_ip="2001:DB8::77"
    )
    second = dict(first, source_ip="fd00:0::1", destination_ip="2001:0db8::077")
    envelope = _enqueue(stored, [first] * 4096, [second] * 4097, **SERVICE)
    job = envelope["payload"]
    stages = {}
    jobs.evaluate_candidates(job, observe=stages.__setitem__)
    local = stages["CONTEXT"].flows
    remote = []
    normalize = analysis.normalize_flows

    def observe(*args, **kwargs):
        flows = normalize(*args, **kwargs)
        remote.extend(flows)
        return flows

    with patch.object(analysis, "normalize_flows", observe):
        result, saved = _publish(stored, envelope, tmp_path)
    assert result["status"] == saved["status"] == "COMPLETED"
    warnings = {"COMMAND_LEGACY_FALLBACK", "SERVICE_SCOPE_FALLBACK"}
    assert warnings <= stages["POLICY_WARNINGS"]
    assert warnings <= set(saved["c2_policy_trace"]["warnings"])
    for flows in (local, remote):
        assert len(flows) == len({id(flow) for flow in flows}) == 8193
        assert flows[0].source_ip == "fd00::1" and flows[0].destination_ip == "2001:db8::77"
        assert all(flow.source_ip is flows[0].source_ip for flow in flows)
        assert all(flow.destination_ip is flows[0].destination_ip for flow in flows)
    assert local[0].source_ip is not remote[0].source_ip
    assert saved["flow_records"] == job["flow_records"]
    a, b = saved["flow_records"][0], saved["flow_records"][-1]
    assert a["source_ip"] == first["source_ip"] and b["destination_ip"] == second["destination_ip"]
    assert flow_id(job["id"], a) != flow_id(job["id"], b)
