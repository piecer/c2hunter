from unittest.mock import patch

import pytest
from c2hunter_analysis.domain import Candidate

from c2hunter_controller import jobs


def candidate(address: str, score: int, kind: str = "C2") -> Candidate:
    return Candidate(
        candidate_ip=address,
        score=score,
        severity="HIGH",
        evidence=(),
        adjustments=(),
        hosts=(),
        sensors=(),
        first_seen=None,
        last_seen=None,
        candidate_kind=kind,
    )


def test_candidate_limit_is_applied_before_traffic_detail_and_records_omissions(monkeypatch):
    scored = [
        candidate("203.0.113.2", 95),
        candidate("203.0.113.3", 95),
        candidate("203.0.113.4", 65),
        candidate("203.0.113.5", 50),
        candidate("203.0.113.6", 0, "COMMUNICATION_STATUS"),
    ]
    monkeypatch.setattr(jobs, "evaluate_candidates", lambda *_: scored)
    job = {"analysis": {"minimum_candidate_score": 60, "max_candidates": 2}, "flow_records": []}
    with patch.object(
        jobs, "summarize_candidate_traffic", wraps=jobs.summarize_candidate_traffic
    ) as traffic:
        selected = jobs.calculate(job)
    assert [row["candidate_ip"] for row in selected] == ["203.0.113.2", "203.0.113.3"]
    traffic.assert_called_once_with([], {"203.0.113.2", "203.0.113.3"})
    assert job["candidate_selection"] == {
        "limit": 2,
        "eligible_count": 4,
        "selected_count": 2,
        "omitted_count": 2,
        "truncated": True,
    }
    assert len(scored) == 5


@pytest.mark.parametrize("value", [0, -1, 10001, True, 1.5, "2", None])
def test_invalid_saved_limit_is_rejected_before_evaluation(value):
    job = {"analysis": {"minimum_candidate_score": 0, "max_candidates": value}, "flow_records": []}
    with patch.object(jobs, "evaluate_candidates", return_value=[]) as evaluate:
        with pytest.raises(ValueError, match="max_candidates"):
            jobs.calculate(job)
    evaluate.assert_not_called()


def test_legacy_missing_limit_defaults_to_100_with_deterministic_ties(monkeypatch):
    scored = [candidate(f"203.0.113.{index}", 80) for index in range(101, 0, -1)]
    monkeypatch.setattr(jobs, "evaluate_candidates", lambda *_: scored)
    job = {"analysis": {"minimum_candidate_score": 0}, "flow_records": []}
    result = jobs.calculate(job)
    assert len(result) == 100
    expected = sorted(row.candidate_ip for row in scored)[:100]
    assert [row["candidate_ip"] for row in result] == expected
    assert job["candidate_selection"]["limit"] == 100
    assert job["candidate_selection"]["eligible_count"] == 101
    assert job["candidate_selection"]["omitted_count"] == 1
