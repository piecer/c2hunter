"""Pure admission of worker C2 results under the saved job's policy."""

from __future__ import annotations

import uuid
from typing import Any

from c2hunter_analysis.candidate_selection import candidate_limit

from .observation_publication import candidate_fields


def _worker_candidates(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise ValueError("invalid C2 candidates")
    for candidate in value:
        if not isinstance(candidate, dict):
            raise ValueError("invalid C2 candidates")
        candidate_fields(candidate, reject=True)
    return value


def admit_c2_result(
    parameters: dict[str, Any], worker_result: dict[str, Any], job_id: str
) -> tuple[list[dict[str, Any]], dict[str, int | bool]]:
    """Validate, cap and assign stable IDs without mutating either input.

    Publication and successful selection-metadata assignment belong to the caller.
    """
    limit = candidate_limit(parameters)
    minimum_score = int(parameters.get("minimum_candidate_score", 0))
    raw_candidates = _worker_candidates(worker_result.get("candidates", []))
    eligible = sorted(
        (
            dict(candidate)
            for candidate in raw_candidates
            if candidate.get("score", 0) >= minimum_score
            or candidate.get("candidate_kind") == "COMMUNICATION_STATUS"
        ),
        key=lambda candidate: (
            -candidate.get("score", 0),
            candidate.get("candidate_ip", ""),
        ),
    )
    selected = eligible[:limit]
    eligible_count = len(eligible)
    if "candidate_selection" in worker_result:
        metadata = worker_result["candidate_selection"]
        fields = {"limit", "eligible_count", "selected_count", "omitted_count", "truncated"}
        if not isinstance(metadata, dict) or set(metadata) != fields:
            raise ValueError("invalid candidate selection fields")
        for field in fields - {"truncated"}:
            if type(metadata[field]) is not int or metadata[field] < 0:
                raise ValueError("invalid candidate selection count")
        worker_limit = candidate_limit({"max_candidates": metadata["limit"]})
        if (
            type(metadata["truncated"]) is not bool
            or metadata["selected_count"] != len(raw_candidates)
            or len(eligible) != len(raw_candidates)
            or metadata["selected_count"] != min(worker_limit, metadata["eligible_count"])
            or metadata["omitted_count"] != metadata["eligible_count"] - metadata["selected_count"]
            or metadata["truncated"] != (metadata["omitted_count"] > 0)
            or len(selected) != min(limit, metadata["eligible_count"])
        ):
            raise ValueError("inconsistent candidate selection metadata")
        # A new worker already omitted eligible rows. Preserve their count
        # while applying the saved job's authoritative cap once more.
        eligible_count = metadata["eligible_count"]
    omitted = eligible_count - len(selected)
    selection = {
        "limit": limit,
        "eligible_count": eligible_count,
        "selected_count": len(selected),
        "omitted_count": omitted,
        "truncated": omitted > 0,
    }
    durable: list[dict[str, Any]] = []
    for index, raw_candidate in enumerate(selected):
        candidate = dict(raw_candidate)
        candidate.setdefault(
            "id",
            str(uuid.uuid5(uuid.NAMESPACE_URL, f"c2hunter:{job_id}:candidate:{index}")),
        )
        durable.append(candidate)
    return durable, selection
