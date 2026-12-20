"""Candidate traffic totals use the same endpoint scope as detector input."""

from copy import deepcopy

import pytest
from test_https_beacon_pipeline import PEER, request

from c2hunter_controller.candidate_read import _public_candidate
from c2hunter_controller.jobs import calculate, summarize_candidate_traffic


@pytest.mark.parametrize("fallback", [False, True])
def test_target_candidate_traffic_excludes_other_hosts_sharing_peer(fallback):
    job = request(single_host_detection_enabled=True, minimum_candidate_score=0)
    other = deepcopy(job["flow_records"])
    for row in other:
        for field in ("source_ip", "destination_ip"):
            if row[field] == "10.0.0.1":
                row[field] = "10.0.0.2"
        row["total_bytes"] *= 10
        row["domain"] = "other-host.example"
    expected = summarize_candidate_traffic(job["flow_records"], {PEER})[PEER]
    job["flow_records"].extend(other)
    job["analysis"]["target_ip"] = "10.0.0.1"
    before = deepcopy(job["flow_records"])
    if fallback:
        candidate = _public_candidate({"candidate_ip": PEER}, job, include_traffic=True)
    else:
        candidates = calculate(job)
        assert len(candidates) == 1
        candidate = candidates[0]
    for key in ("flow_count", "packet_count", "byte_count", "domains", "traffic_buckets"):
        assert candidate[key] == expected[key]
    assert job["flow_records"] == before


def test_ai_candidate_evidence_uses_target_scoped_records():
    from c2hunter_controller.ai_analysis import build_unfinalized_evidence_bundle

    job = request(single_host_detection_enabled=True)
    original = deepcopy(job)
    expected = build_unfinalized_evidence_bundle({"candidate_ip": PEER}, job=job)
    other = deepcopy(job["flow_records"])
    for row in other:
        for field in ("source_ip", "destination_ip"):
            if row[field] == "10.0.0.1":
                row[field] = "10.0.0.2"
    job["flow_records"].extend(other)
    job["analysis"]["target_ip"] = "10.0.0.1"
    actual = build_unfinalized_evidence_bundle({"candidate_ip": PEER}, job=job)
    assert actual.candidate_flow_summary == expected.candidate_flow_summary
    assert actual.all_flow_summary == expected.all_flow_summary
    assert actual.protocol_context == expected.protocol_context
    assert job["flow_records"] == original["flow_records"] + other


def test_ai_prefilter_context_uses_target_scoped_records():
    from c2hunter_controller.ai_analysis import _analysis_context_from_job

    job = request(peers=(PEER, "203.0.113.45"))
    job["analysis"]["target_ip"] = PEER
    before = deepcopy(job)
    context = _analysis_context_from_job(job)
    assert context is not None
    assert all(PEER in (flow.source_ip, flow.destination_ip) for flow in context.flows)
    assert {flow.direction for flow in context.flows} == {"INBOUND", "OUTBOUND"}
    assert job == before


@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.parametrize("service", [False, True])
def test_service_traffic_counts_peer_aliases_without_rewriting_saved_rows(fallback, service):
    peer, alias = "2001:db8::42", "2001:0db8:0:0::42"
    job = request(peers=(peer,), target_ip="10.0.0.1")
    if service:
        job["analysis"]["c2_policy_version"] = "service-v1"
        job.update(created_at=job["start_time"], allowlist=[])
    rows = job["flow_records"]
    original = len(rows)
    rows.extend(
        [
            dict(rows[0], destination_ip=alias, destination_port=80),
            dict(rows[1], source_ip=alias, source_port=80),
            dict(rows[0], source_ip="10.0.0.2", destination_ip=alias, destination_port=81),
        ]
    )
    before = deepcopy(rows)
    if fallback:
        candidate = _public_candidate({"candidate_ip": peer}, job, include_traffic=True)
    else:
        candidate = next(row for row in calculate(job) if row["candidate_ip"] == peer)
    expected = before[: original + (2 if service else 0)]
    assert candidate["flow_count"] == len(expected)
    assert candidate["ports"] == ([80, 443] if service else [443])
    assert candidate["packet_count"] == sum(row["packet_count"] for row in expected)
    assert candidate["byte_count"] == sum(row["total_bytes"] for row in expected)
    assert sum(bucket["flows"] for bucket in candidate["traffic_buckets"]) == len(expected)
    assert rows == before
