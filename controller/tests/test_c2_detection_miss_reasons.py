"""IP-level saved publication must stay independent of counterfactual rescoring."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime
from typing import Any

import pytest
from c2hunter_analysis.candidate_selection import select_scored_candidates
from c2hunter_analysis.domain import AllowlistEntry, Evidence
from c2hunter_analysis.policy_trace import build_policy_trace, policy_coverage
from c2hunter_analysis.scoring import score_candidates
from fastapi.testclient import TestClient

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.detection_guidance import build_detection_guidance
from c2hunter_controller.flow_review import flow_id
from c2hunter_controller.jobs import calculate
from c2hunter_controller.repositories import MemoryRepository


def _job() -> dict[str, Any]:
    return {
        "id": "review",
        "dataset_id": "dataset",
        "idempotency_key": "review",
        "status": "COMPLETED",
        "sensor_ids": ["test"],
        "internal_networks": ["10.0.0.0/8"],
        "created_at": "2026-01-10T00:00:00+00:00",
        "start_time": "2026-01-01T00:00:00+00:00",
        "end_time": "2026-01-01T01:00:00+00:00",
        "analysis": {
            "periodicity_min_samples": 5,
            "minimum_candidate_score": 0,
            "max_candidates": 1,
            "single_host_detection_enabled": False,
        },
        "flow_records": [
            {
                "sensor_id": "test",
                "timestamp": f"2026-01-01T00:0{minute}:00+00:00",
                "source_ip": "10.0.0.1",
                "destination_ip": f"192.0.2.{peer}",
                "source_port": 12000 + minute,
                "destination_port": 443,
                "protocol": "TCP",
                "direction": "OUTBOUND",
                "total_bytes": 100 * (minute + 1),
            }
            for peer in range(1, 6)
            for minute in range(5)
        ],
    }


def _flow(job: dict[str, Any], number: int) -> str:
    return flow_id(job["id"], job["flow_records"][(number - 1) * 5])


def _service(
    *, limit: int = 1, overflow: bool = False
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    job = _job()
    job["analysis"].update(
        c2_policy_version="service-v1", minimum_candidate_score=10, max_candidates=limit
    )
    job["allowlist"] = [{"type": "IP", "value": "192.0.2.3", "description": "private-rule"}]
    # A prior run had different evidence from today's real detector registry.
    items = [
        Evidence(f"192.0.2.{ip}", "PERIODIC_BEACON", "then", "1", score, score, "then")
        for ip, score in [(1, 10), (2, 9), (3, 15)]
    ]
    items.append(
        Evidence("192.0.2.4", "TCP_COMMUNICATION_ATTEMPT_PATTERN", "then", "1", 0, 0, "then")
    )
    if overflow:
        items *= 2049
    scored = score_candidates(
        items,
        allowlist=[AllowlistEntry.from_mapping(job["allowlist"][0])],
        now=datetime.fromisoformat(job["created_at"]),
    )
    selected, selection = select_scored_candidates(scored, 10, limit)
    trace = build_policy_trace(job, items, scored, selected, set())
    job.update(
        c2_policy_trace=trace,
        c2_policy_coverage=policy_coverage(trace),
        candidate_count=len(selected),
        candidate_selection=selection,
    )
    return job, [{**asdict(row), "id": f"row-{i}"} for i, row in enumerate(selected)]


def _actual(job: dict[str, Any], rows: list[dict[str, Any]], number: int) -> dict[str, Any]:
    return build_detection_guidance(
        job, _flow(job, number), allowlist=job.get("allowlist"), retained_candidates=rows
    )["actual_publication"]


def test_original_review_settings_only_accompany_a_verified_publication() -> None:
    job, rows = _service(limit=1)
    identifier = _flow(job, 4)
    guidance = build_detection_guidance(job, identifier, retained_candidates=rows)
    assert guidance["actual_publication"]["reason"] == "TOP_N_CAP"
    assert guidance.get("publication_policy") == {
        "version": "service-v1",
        "minimum_candidate_score": 10,
        "limit": 1,
        "single_host_detection_enabled": False,
        "target_ip": None,
    }
    # Wrong selection or no validated snapshot cannot explain a historical miss.
    job["candidate_selection"]["limit"] = 2
    damaged = build_detection_guidance(job, identifier, retained_candidates=rows)
    assert damaged["actual_publication"]["status"] == "UNKNOWN"
    assert damaged.get("publication_policy") is None


def test_latest_c2_label_only_exposes_this_ips_saved_result_not_the_trace() -> None:
    job, rows = _service(limit=2)
    repo = MemoryRepository()
    repo.create_job({**job, "status": "ANALYZING"})
    assert repo.complete_job_with_candidates(job, rows)
    client = TestClient(create_app(Settings(environment="test"), repo))
    identifier = _flow(job, 4)
    endpoint = f"/api/v1/analysis-jobs/review/flows/{identifier}/detection-guidance"
    assert client.get(endpoint).status_code == 409
    label = {"id": "first", "job_id": "review", "flow_id": identifier, "verdict": "C2"}
    repo.save_flow_label({**label, "created_at": "2026-01-11T00:00:00+00:00"})
    response = client.get(endpoint)
    assert response.status_code == 200, response.text
    guidance = response.json()
    assert "actual_publication" in guidance, "saved result is missing from authorized guidance"
    assert guidance["actual_publication"] == {
        "scope": "IP",
        "status": "COMMUNICATION_STATUS",
        "reason": "COMMUNICATION_STATUS",
        "retention": "RETAINED",
        "score": 0,
    }
    for private in (
        "private-rule",
        "192.0.2.1",
        "c2_policy_trace",
        job["c2_policy_trace"]["binding"],
    ):
        assert private not in json.dumps(guidance)
    repo.save_flow_label(
        {**label, "id": "second", "verdict": "BENIGN", "created_at": "2026-01-12T00:00:00+00:00"}
    )
    assert client.get(endpoint).status_code == 409


@pytest.mark.parametrize(
    ("samples", "minimum", "allowlisted", "present", "detected", "suppressed"),
    [
        (1, 0, False, False, False, False),
        (1, 5, False, False, False, False),
        (5, 0, False, True, True, False),
        (5, 5, False, True, False, False),
        (5, 0, True, True, False, True),
    ],
)
def test_rescore_candidate_is_not_the_numeric_zero_fallback(
    samples, minimum, allowlisted, present, detected, suppressed
):
    job = _job()
    job["flow_records"] = job["flow_records"][:samples]
    job["analysis"].update(c2_policy_version="service-v1", minimum_candidate_score=minimum)
    rule = {"type": "IP", "value": "192.0.2.1", "description": "original rule"}
    job["allowlist"] = [rule] if allowlisted else []
    rows = calculate(job)
    job["candidate_count"] = len(rows)
    guidance = build_detection_guidance(
        job, _flow(job, 1), allowlist=job["allowlist"], retained_candidates=rows
    )
    assert guidance["current_score"] == 0
    assert guidance["minimum_candidate_score"] == minimum
    assert guidance["initially_detected"] is detected
    assert guidance["suppressed_by_policy"] is suppressed
    assert guidance.get("rescore_candidate_present") is present


def test_legacy_zero_floor_cap_is_not_a_miss_diagnosis_even_if_rescore_is_positive() -> None:
    job = _job()
    rows = calculate(job)
    job["candidate_count"] = len(rows)
    assert job["candidate_selection"]["omitted_count"] == 4
    assert rows[0]["score"] == 0
    guidance = build_detection_guidance(job, _flow(job, 2))
    assert guidance["initially_detected"] is True
    assert guidance.get("initially_detected_basis") == "COUNTERFACTUAL_SCORE_THRESHOLD"
    assert guidance["recommendations_basis"] == "COUNTERFACTUAL_RESCORING"
    assert guidance["actual_publication"]["status"] == "UNKNOWN"
    assert _actual(job, rows, 1)["status"] == "C2"
    missed = _actual(job, rows, 2)
    assert (missed["status"], missed["reason"]) == ("NOT_PUBLISHED", "UNKNOWN")
    assert _actual(job, [], 1)["status"] == "UNKNOWN"
    job.pop("candidate_selection")
    assert _actual(job, rows, 1)["status"] == "UNKNOWN"


@pytest.mark.parametrize(
    ("number", "status", "reason", "score"),
    [
        (1, "C2", "PUBLISHED", 10),
        (2, "NOT_PUBLISHED", "BELOW_MINIMUM", 9),
        (3, "NOT_PUBLISHED", "POLICY_FILTERED", None),
        (4, "NOT_PUBLISHED", "TOP_N_CAP", 0),
        (5, "NOT_PUBLISHED", "NO_POST_GATE_EVIDENCE", None),
    ],
)
def test_actual_reason_comes_only_from_the_original_peer_stages(number, status, reason, score):
    job, rows = _service()
    actual = _actual(job, rows, number)
    assert (actual["status"], actual["reason"], actual["score"]) == (status, reason, score)
    if number == 1:
        assert build_detection_guidance(job, _flow(job, number))["initially_detected"] is False


def test_service_distinguishes_later_deletion_and_exclusion_from_a_miss() -> None:
    job, rows = _service()
    rows[0]["excluded"] = True
    excluded = _actual(job, rows, 1)
    assert (excluded["status"], excluded["retention"]) == ("C2", "EXCLUDED")
    deleted = _actual(job, [], 1)
    assert (deleted["status"], deleted["retention"]) == ("C2", "NOT_RETAINED")


def test_retrospective_ip_exclusion_updates_live_count_not_historical_selection() -> None:
    job, rows = _service()
    repo = MemoryRepository()
    repo.create_job({**job, "status": "ANALYZING"})
    assert repo.complete_job_with_candidates(job, rows)
    client = TestClient(create_app(Settings(environment="test"), repo))
    body = {"type": "IP", "value": "192.0.2.1", "description": "exclude after publication"}
    assert client.post("/api/v1/allowlist", json=body).status_code == 201
    saved = repo.get_job(job["id"])
    assert saved and saved["candidate_count"] == 0
    actual = _actual(saved, repo.get_candidates(job["id"]), 1)
    assert (actual["status"], actual["retention"]) == ("C2", "EXCLUDED")
    assert repo.delete_candidate(rows[0]["id"])
    assert _actual(saved, repo.get_candidates(job["id"]), 1)["retention"] == "NOT_RETAINED"


def test_retrospective_rule_does_not_replace_the_guidance_allowlist_snapshot() -> None:
    job = _job()
    job["analysis"]["c2_policy_version"] = "service-v1"
    job["allowlist"] = []
    rows = calculate(job)
    job["candidate_count"] = len(rows)
    repo = MemoryRepository()
    repo.create_job({**job, "status": "ANALYZING"})
    assert repo.complete_job_with_candidates(job, rows)
    client = TestClient(create_app(Settings(environment="test"), repo))
    identifier = _flow(job, 1)
    label = {"flow_id": identifier, "verdict": "C2", "confidence": "HIGH", "note": "reviewed"}
    base = "/api/v1/analysis-jobs/review"
    assert client.post(f"{base}/flow-labels", json=label).status_code == 201
    rule = {"type": "IP", "value": "192.0.2.1", "description": "later rule"}
    assert client.post("/api/v1/allowlist", json=rule).status_code == 201
    response = client.get(f"{base}/flows/{identifier}/detection-guidance")
    assert response.status_code == 200
    guidance = response.json()
    assert guidance["actual_publication"]["retention"] == "EXCLUDED"
    assert guidance["suppressed_by_policy"] is False
    assert guidance["initially_detected"] is True
    assert guidance.get("rescore_candidate_present") is True


def test_incomplete_trace_keeps_selected_facts_but_not_specific_miss_reasons() -> None:
    job, rows = _service(overflow=True)
    assert _actual(job, rows, 1)["status"] == "C2"
    assert _actual(job, rows, 5)["reason"] == "UNKNOWN"
    assert _actual(job, [], 1)["status"] == "UNKNOWN"


@pytest.mark.parametrize(
    "fault",
    ["status", "module", "missing", "count", "selection", "policy", "trace", "coverage", "row"],
)
def test_unavailable_or_inconsistent_saved_facts_are_not_reconstructed(fault: str) -> None:
    job, rows = _service()
    if fault == "status":
        job["status"] = "FAILED"
    elif fault == "module":
        job["analysis"]["module"] = "network_anomaly"
    elif fault == "missing":
        job.pop("c2_policy_trace")
    elif fault == "count":
        job["candidate_count"] = True
    elif fault == "selection":
        job["candidate_selection"]["omitted_count"] = 0
    elif fault == "policy":
        job["analysis"]["single_host_detection_enabled"] = True
    elif fault == "trace":
        job["c2_policy_trace"]["peers"]["192.0.2.2"]["score"] = 8
    elif fault == "coverage":
        job["c2_policy_coverage"]["selected_count"] = True
    else:
        rows[0]["score"] += 1
    actual = _actual(job, rows, 2)
    assert (actual["status"], actual["reason"], actual["score"]) == ("UNKNOWN", "UNKNOWN", None)


@pytest.mark.parametrize("benign_time", ["2026-01-11T00:00:00+00:00", "2026-01-10T22:00:00-05:00"])
def test_conflicting_latest_labels_never_grant_saved_guidance(benign_time: str) -> None:
    job, rows = _service()
    repo = MemoryRepository()
    repo.create_job({**job, "status": "ANALYZING"})
    assert repo.complete_job_with_candidates(job, rows)
    identifier = _flow(job, 1)
    label = {"job_id": job["id"], "flow_id": identifier}
    repo.save_flow_label(
        {**label, "id": "a", "verdict": "C2", "created_at": "2026-01-11T00:00:00+00:00"}
    )
    repo.save_flow_label({**label, "id": "b", "verdict": "BENIGN", "created_at": benign_time})
    client = TestClient(create_app(Settings(environment="test"), repo))
    response = client.get(f"/api/v1/analysis-jobs/review/flows/{identifier}/detection-guidance")
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "C2_LABEL_REQUIRED"


_UTC = "2026-01-11T00:00:00Z"
_SAME = "2026-01-11T02:00:00+02:00"
_EARLIER = "2026-01-11T01:00:00+02:00"
_LATER = "2026-01-11T00:00:00.000000001Z"


@pytest.mark.parametrize(
    ("history", "expected"),
    [
        ([], None),
        ([("BENIGN", _UTC), ("C2", _UTC)], None),
        ([("C2", _UTC), ("BENIGN", _UTC)], None),
        ([("C2", _UTC), ("BENIGN", _SAME), ("C2", _SAME)], None),
        ([("C2", _UTC), ("C2", _SAME)], "C2"),
        ([("BENIGN", _SAME), ("BENIGN", _UTC)], "BENIGN"),
        ([("BENIGN", _EARLIER), ("C2", _UTC)], "C2"),
        ([("C2", _EARLIER), ("BENIGN", _UTC)], "BENIGN"),
        ([("BENIGN", _UTC), ("C2", _LATER)], "C2"),
        ([("C2", _UTC), ("BENIGN", _UTC), ("C2", _LATER)], "C2"),
        ([("C2", _EARLIER), ("BENIGN", _EARLIER), ("C2", _SAME)], "C2"),
        ([("C2", "2026-01-11")], None),
        ([("BENIGN", "2026-01-11"), ("C2", "2026-01-11")], None),
        ([("BENIGN", "2026-01-10T00:00:00"), ("C2", _UTC)], None),
        ([("C2", _UTC), ("BENIGN", "invalid")], None),
        ([("C2", _UTC), ("C2", None)], None),
    ],
)
def test_flow_lists_and_guidance_agree_on_latest_instant(history, expected):
    job, rows = _service()
    repo = MemoryRepository()
    repo.create_job({**job, "status": "ANALYZING"})
    assert repo.complete_job_with_candidates(job, rows)
    identifier = _flow(job, 1)
    for index, (verdict, stamp) in enumerate(history):
        repo.save_flow_label(
            {
                "id": str(index),
                "job_id": job["id"],
                "flow_id": identifier,
                "created_at": stamp,
                "verdict": verdict,
            }
        )
    original = repo.list_flow_labels(job["id"])
    client = TestClient(create_app(Settings(environment="test"), repo))
    base = "/api/v1/analysis-jobs/review"
    guide = client.get(f"{base}/flows/{identifier}/detection-guidance")
    if expected == "C2":
        assert guide.status_code == 200 and guide.json()["flow_id"] == identifier
    else:
        assert guide.status_code == 409 and guide.json()["error"]["code"] == "C2_LABEL_REQUIRED"
    listings = [
        client.get(f"{base}/flows"),
        client.get(f"{base}/flows?candidate_ip=192.0.2.1&analysis_scope=true"),
    ]
    for response in listings:
        assert response.status_code == 200
        items = response.json()["items"]
        (row,) = [item for item in items if item["flow_id"] == identifier]
        label = row["current_label"]
        if expected is None:
            assert label is None
        else:
            assert label in original and label["verdict"] == expected
        assert row.get("current_label_unresolved", False) is (bool(history) and expected is None)
        for other in items:
            if other["flow_id"] != identifier:
                assert other["current_label"] is None and not other.get("current_label_unresolved")
    assert client.get(f"{base}/flow-labels").json()["items"] == original
