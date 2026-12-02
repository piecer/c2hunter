from __future__ import annotations

from typing import Any

import pytest
from c2hunter_analysis.domain import Candidate

from c2hunter_worker import analysis


def candidate(ip: str, score: int, kind: str = "C2") -> Candidate:
    return Candidate(ip, score, "LOW", (), (), (), (), None, None, kind)


def request(options: dict[str, Any]) -> dict[str, Any]:
    return {
        "dataset_id": "cap",
        "start_time": "2026-09-15T00:00:00+00:00",
        "end_time": "2026-09-15T00:01:00+00:00",
        "analysis": {"module": "c2", **options},
        "flow_records": [],
    }


@pytest.mark.parametrize("value", [True, False, "2", 2.0, None, 0, -1, 10001])
def test_worker_rejects_invalid_limit_before_flow_materialization(value: Any) -> None:
    payload = request({"max_candidates": value})
    payload["flow_records"] = [{"deliberately_invalid_flow": True}]
    with pytest.raises(ValueError, match="max_candidates"):
        analysis.execute_analysis(payload)


def test_worker_caps_eligible_candidates_before_serializing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scored = [
        candidate("203.0.113.9", 1, "COMMUNICATION_STATUS"),
        candidate("203.0.113.3", 80),
        candidate("203.0.113.2", 80),
        candidate("203.0.113.1", 20),
    ]
    monkeypatch.setattr(analysis, "score_candidates", lambda *a, **kw: scored)
    serialized: list[str] = []
    original = analysis.asdict

    def observe(value: Candidate) -> dict[str, Any]:
        serialized.append(value.candidate_ip)
        return original(value)

    monkeypatch.setattr(analysis, "asdict", observe)
    result = analysis.execute_analysis(
        request({"max_candidates": 2, "minimum_candidate_score": 50})
    )
    assert serialized == ["203.0.113.2", "203.0.113.3"]
    assert [row["candidate_ip"] for row in result["candidates"]] == serialized
    assert result["candidate_selection"] == {
        "limit": 2,
        "eligible_count": 3,
        "selected_count": 2,
        "omitted_count": 1,
        "truncated": True,
    }


@pytest.mark.parametrize(
    "options", [{}, {"max_candidates": 1}, {"max_candidates": 10000}]
)
def test_worker_default_and_bounds(
    monkeypatch: pytest.MonkeyPatch, options: dict[str, Any]
) -> None:
    scored = [candidate(f"203.0.113.{index}", 80) for index in range(101)]
    monkeypatch.setattr(analysis, "score_candidates", lambda *a, **kw: scored)
    result = analysis.execute_analysis(request(options))
    limit = options.get("max_candidates", 100)
    selected = min(101, limit)
    assert len(result["candidates"]) == selected
    assert result["candidate_selection"] == {
        "limit": limit,
        "eligible_count": 101,
        "selected_count": selected,
        "omitted_count": 101 - selected,
        "truncated": selected < 101,
    }


def test_worker_communication_status_is_selected_but_not_exempt_from_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scored = [
        candidate(f"203.0.113.{index}", 0, "COMMUNICATION_STATUS")
        for index in [3, 2, 1]
    ]
    monkeypatch.setattr(analysis, "score_candidates", lambda *a, **kw: scored)
    result = analysis.execute_analysis(
        request({"max_candidates": 2, "minimum_candidate_score": 99})
    )
    assert [row["candidate_ip"] for row in result["candidates"]] == [
        "203.0.113.1",
        "203.0.113.2",
    ]
    assert result["candidate_selection"]["eligible_count"] == 3
    assert result["candidate_selection"]["omitted_count"] == 1


def test_worker_empty_selection_has_exact_zero_counts() -> None:
    result = analysis.execute_analysis(request({"max_candidates": 2}))
    assert result == {
        "candidates": [],
        "candidate_selection": {
            "limit": 2,
            "eligible_count": 0,
            "selected_count": 0,
            "omitted_count": 0,
            "truncated": False,
        },
    }
