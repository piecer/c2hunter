"""Shared C2 candidate admission and deterministic per-analysis selection."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from .domain import Candidate

DEFAULT_MAX_CANDIDATES = 100
MAX_CANDIDATES_LIMIT = 10_000


def candidate_limit(parameters: Mapping[str, Any]) -> int:
    """Read a saved/requested limit without coercing malformed explicit values."""
    value = parameters.get("max_candidates", DEFAULT_MAX_CANDIDATES)
    if type(value) is not int or not 1 <= value <= MAX_CANDIDATES_LIMIT:
        raise ValueError("max_candidates must be an integer between 1 and 10000")
    return value


def select_scored_candidates(
    candidates: Iterable[Candidate], minimum_score: int, limit: int
) -> tuple[list[Candidate], dict[str, int | bool]]:
    """Communication-status candidates remain eligible, but share the same cap."""
    candidate_limit({"max_candidates": limit})
    eligible = sorted(
        (
            candidate
            for candidate in candidates
            if candidate.score >= minimum_score
            or candidate.candidate_kind == "COMMUNICATION_STATUS"
        ),
        key=lambda candidate: (-candidate.score, candidate.candidate_ip),
    )
    selected = eligible[:limit]
    omitted = len(eligible) - len(selected)
    return selected, {
        "limit": limit,
        "eligible_count": len(eligible),
        "selected_count": len(selected),
        "omitted_count": omitted,
        "truncated": omitted > 0,
    }
