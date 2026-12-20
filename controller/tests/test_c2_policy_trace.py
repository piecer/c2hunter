"""Synthetic post-gate runs through the real scorer, selector and worker admission."""

from __future__ import annotations

import json
import tracemalloc
from copy import deepcopy
from dataclasses import asdict, replace
from datetime import datetime
from typing import Any

import pytest
from c2hunter_analysis.candidate_selection import select_scored_candidates
from c2hunter_analysis.domain import AllowlistEntry, Candidate, Evidence
from c2hunter_analysis.policy_trace import build_policy_trace, policy_coverage
from c2hunter_analysis.scoring import score_candidates

from c2hunter_controller.c2_result_admission import admit_c2_result
from c2hunter_controller.policy_publication import admit_policy


def _job() -> dict[str, Any]:
    return {
        "id": "job-a",
        "dataset_id": "dataset-a",
        "created_at": "2026-01-10T00:00:00+00:00",
        "analysis": {
            "c2_policy_version": "service-v1",
            "minimum_candidate_score": 10,
            "max_candidates": 1,
            "command_correlation_window_seconds": 10,
            "single_host_detection_enabled": False,
        },
        "allowlist": [{"type": "IP", "value": "192.0.2.1", "description": "private-policy"}],
    }


def _evidence(ip: str, points: int = 15, kind: str = "PERIODIC_BEACON") -> Evidence:
    return Evidence(ip, kind, "periodic_beacon", "1", points, points, "private-evidence")


def _run(job: dict[str, Any]) -> tuple[list[Evidence], list[Candidate], list[Candidate], dict]:
    items = [
        _evidence("192.0.2.1"),
        _evidence("192.0.2.2", 9),
        _evidence("192.0.2.3"),
        _evidence("192.0.2.10"),
        _evidence("192.0.2.10"),
        _evidence("192.0.2.11", 0, "TCP_COMMUNICATION_ATTEMPT_PATTERN"),
    ]
    scored = score_candidates(
        items,
        allowlist=[AllowlistEntry.from_mapping(row) for row in job["allowlist"]],
        now=datetime.fromisoformat(job["created_at"]),
    )
    policy = job["analysis"]
    selected, selection = select_scored_candidates(
        scored, policy["minimum_candidate_score"], policy["max_candidates"]
    )
    return items, scored, selected, selection


def test_trace_observes_actual_post_gate_policy_score_and_selection_without_raw_evidence() -> None:
    job = _job()
    evidence, scored, selected, selection = _run(job)
    assert [item.candidate_ip for item in selected] == ["192.0.2.10"]
    assert selection["eligible_count"] == 3
    trace = build_policy_trace(job, evidence, scored, selected, {"SERVICE_POLICY_APPLIED"})
    assert trace["peers"] == {
        "192.0.2.1": None,
        "192.0.2.2": {"kind": "C2", "score": 9, "selected": False},
        "192.0.2.3": {"kind": "C2", "score": 15, "selected": False},
        "192.0.2.10": {"kind": "C2", "score": 15, "selected": True},
        "192.0.2.11": {"kind": "COMMUNICATION_STATUS", "score": 0, "selected": False},
    }
    assert "private-" not in json.dumps(trace)
    coverage = policy_coverage(json.loads(json.dumps(trace)))
    assert coverage == {
        "version": "service-v1",
        "traced_peer_count": 5,
        "scored_count": 4,
        "eligible_count": 3,
        "selected_count": 1,
        "warnings": ["SERVICE_POLICY_APPLIED"],
    }
    coverage["warnings"].clear()
    assert trace["warnings"] == ["SERVICE_POLICY_APPLIED"]


def test_trace_is_all_or_nothing_at_exact_peer_and_input_limits() -> None:
    job = _job()
    job["analysis"].update(max_candidates=2048)
    evidence = [_evidence(f"2001:db8:aaaa:bbbb:cccc:dddd:eeee:{i:04x}") for i in range(2048)]
    scored = score_candidates(evidence)
    selected, _ = select_scored_candidates(scored, 10, 2048)
    rows = evidence * 4
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        trace = build_policy_trace(job, rows, scored, selected, set())
        encoded = json.dumps(trace).encode()
        restored = deepcopy(json.loads(encoded))
        if not tracing:
            assert tracemalloc.get_traced_memory()[1] < 10 * 1024 * 1024
    finally:
        if not tracing:
            tracemalloc.stop()
    assert len(encoded) <= 512 * 1024
    assert len(restored["peers"]) == 2048
    assert restored["warnings"] == []
    for over in (evidence + [_evidence("192.0.2.1")], [*rows, rows[0]]):
        partial = build_policy_trace(job, over, scored, selected, set())
        assert partial["peers"] == {}
        assert policy_coverage(partial)["warnings"] == ["TRACE_TRUNCATED"]
        assert partial["selected_count"] == 2048


def test_over_limit_does_not_walk_evidence_or_serialize_unknown_warnings() -> None:
    class Oversize(list):
        def __iter__(self):
            raise AssertionError("over-limit evidence must not be indexed")

    job = _job()
    trace = build_policy_trace(job, Oversize([None] * 8193), [], [], {"SERVICE_SCOPE_FALLBACK"})
    assert trace["warnings"] == ["SERVICE_SCOPE_FALLBACK", "TRACE_TRUNCATED"]
    with pytest.raises(ValueError):
        build_policy_trace(job, [], [], [], {"not-a-warning"})
    with pytest.raises(ValueError):
        policy_coverage({**trace, "warnings": ["private-policy"]})
    with pytest.raises(ValueError):
        policy_coverage({**trace, "selected_count": ["private-policy"]})


@pytest.mark.parametrize("fault", ["missing_gate", "duplicate", "false_winner", "invalid_ip"])
def test_trace_rejects_inconsistent_run_inputs(fault: str) -> None:
    job = _job()
    evidence, scored, selected, _ = _run(job)
    if fault == "missing_gate":
        evidence.clear()
    if fault == "duplicate":
        scored.append(scored[0])
    if fault == "false_winner":
        selected[:] = [scored[1]]
    if fault == "invalid_ip":
        evidence.append(replace(evidence[0], candidate_ip="not-an-ip"))
    with pytest.raises(ValueError):
        build_policy_trace(job, evidence, scored, selected, set())


def _payload(job: dict[str, Any], *, overflow: bool = False) -> dict[str, Any]:
    evidence, scored, selected, selection = _run(job)
    trace = build_policy_trace(
        job, evidence * 1400 if overflow else evidence, scored, selected, {"SERVICE_POLICY_APPLIED"}
    )
    return json.loads(
        json.dumps(
            {
                "candidates": [asdict(row) for row in selected],
                "candidate_selection": selection,
                "c2_policy_trace": trace,
            }
        )
    )


def test_trace_binds_job_and_saved_policy_not_just_counts() -> None:
    job = _job()
    original = _payload(job)["c2_policy_trace"]
    for field, value in (
        ("id", "other"),
        ("dataset_id", "other"),
        ("created_at", "2026-01-11T00:00:00+00:00"),
        ("allowlist", [{**job["allowlist"][0], "enabled": True}]),
        ("analysis", {**job["analysis"], "command_correlation_window_seconds": 11}),
        ("analysis", {**job["analysis"], "minimum_candidate_score": 11}),
        ("analysis", {**job["analysis"], "single_host_detection_enabled": True}),
    ):
        assert _payload({**job, field: value})["c2_policy_trace"] != original, field


@pytest.mark.parametrize("overflow", [True, False])
def test_worker_admission_binds_retained_rows_and_snapshot_and_detaches(overflow: bool) -> None:
    job = _job()
    payload = _payload(job, overflow=overflow)
    selected, selection = admit_c2_result(job["analysis"], payload, job["id"])
    assert selected[0]["id"] and "id" not in payload["candidates"][0]

    before = deepcopy((job, payload, selected, selection))
    fields = admit_policy(job, payload, selected, selection)
    assert (job, payload, selected, selection) == before
    assert set(fields) == {"c2_policy_trace", "c2_policy_coverage"}
    assert fields["c2_policy_coverage"]["traced_peer_count"] == (0 if overflow else 5)
    payload["c2_policy_trace"]["warnings"].clear()
    payload["c2_policy_trace"]["peers"].clear()
    assert fields["c2_policy_trace"] == before[1]["c2_policy_trace"]
    assert "SERVICE_POLICY_APPLIED" in fields["c2_policy_coverage"]["warnings"]


def test_worker_rejects_legacy_sidecars_and_requires_service_report_even_without_rows() -> None:
    legacy = {"analysis": {}}
    assert admit_policy(legacy, {}, [], {}) == {}
    for field in ("c2_policy_coverage", "c2_policy_trace"):
        with pytest.raises(ValueError):
            admit_policy(legacy, {field: None}, [], {})
    job = _job()
    _, selection = select_scored_candidates([], 10, 1)
    payload: dict[str, Any] = {"candidate_selection": selection, "candidates": []}
    with pytest.raises(ValueError):
        admit_policy(job, payload, [], selection)
    payload["c2_policy_trace"] = build_policy_trace(job, [], [], [], {"COMMAND_LEGACY_FALLBACK"})
    assert admit_policy(job, payload, [], selection)["c2_policy_coverage"]["warnings"] == [
        "COMMAND_LEGACY_FALLBACK"
    ]
    with pytest.raises(ValueError):
        admit_policy(job, {**payload, "c2_policy_coverage": None}, [], selection)


@pytest.mark.parametrize("overflow", [False, True])
def test_malformed_worker_reports_fail_closed_even_if_legacy_admission_accepts(overflow: bool):
    job = _job()
    job["analysis"]["max_candidates"] = 2
    payload = _payload(job, overflow=overflow)
    trace = payload["c2_policy_trace"]
    selected, selection = admit_c2_result(job["analysis"], payload, job["id"])
    admit_policy(job, payload, selected, selection)
    for key, bad in (
        ("version", "legacy"),
        ("extra", "private"),
        ("warnings", ["private"]),
        ("warnings", ["SERVICE_POLICY_APPLIED"] * 2),
        ("warnings", [{}]),
        ("selected_count", 2.0),
        ("scored_count", True),
        ("eligible_count", 4),
        ("peers", {"192.0.2.1": {"kind": "C2", "score": 12, "selected": 1}}),
        ("peers", {str(i): None for i in range(2049)}),
        ("peers", {"192.0.2.1": None, **trace["peers"], "2001:db8::": None}),
    ):
        with pytest.raises(ValueError):
            admit_policy(
                job, {**payload, "c2_policy_trace": {**trace, key: bad}}, selected, selection
            )
    for key, bad in (
        ("candidate_ip", "192.0.2.4"),
        ("candidate_ip", selected[1]["candidate_ip"]),
        ("score", True),
        ("score", 16),
        ("candidate_kind", "COMMUNICATION_STATUS"),
    ):
        wrong = [{**selected[0], key: bad}, selected[1]]
        with pytest.raises(ValueError):
            admit_policy(job, {**payload, "candidates": wrong}, wrong, selection)
    with pytest.raises(ValueError):
        admit_policy({**job, "dataset_id": "other"}, payload, selected, selection)
    with pytest.raises(ValueError):
        admit_policy(job, payload, selected[:-1], selection)
    with pytest.raises(ValueError):
        admit_policy(job, payload, selected, {**selection, "truncated": 1})
    for field, bad in (("limit", 3), ("selected_count", 2.0), ("extra", True)):
        changed = {**payload, "candidate_selection": {**selection, field: bad}}
        with pytest.raises(ValueError):
            admit_policy(job, changed, selected, selection)


def test_truncation_still_requires_unique_eligible_retained_ip_identities() -> None:
    job = _job()
    job["analysis"]["max_candidates"] = 2
    items = [_evidence("2001:db8::1"), _evidence("2001:db8:0:0::1")]
    scored = score_candidates(items)
    selected, _ = select_scored_candidates(scored, 10, 2)
    assert len(selected) == 2
    with pytest.raises(ValueError):
        build_policy_trace(job, items * 4097, scored, selected, set())


def test_invalid_or_oversized_policy_is_rejected_before_evidence_materialization() -> None:
    class Unreadable(list):
        def __iter__(self):
            raise AssertionError("policy must be checked before the peer map")

    job = _job()
    job["analysis"]["non_well_known_port_exclusions"] = [443] * 65537
    with pytest.raises(ValueError):
        build_policy_trace(job, Unreadable([]), [], [], set())
