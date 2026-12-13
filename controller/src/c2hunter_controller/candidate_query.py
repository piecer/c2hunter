"""Candidate query planning and projection, with independent database and derived filters."""

from __future__ import annotations

from typing import Any

from .api_errors import ApiError
from .api_pagination import _page
from .candidate_read import (
    _candidate_list_projection,
    _candidate_verdict,
    _candidate_workflow_counts,
    _candidate_workflow_index_from_records,
    _candidate_workflow_status,
    _collapse_candidate_occurrences,
    _filter_candidate_ti,
    _public_candidate,
    _sort_candidate_list,
    _with_candidate_workflow,
)
from .repository_ports import CandidateListReader


def list_candidates(
    repo: CandidateListReader,
    *,
    page: int,
    page_size: int,
    severity: str | None,
    minimum_score: int,
    include_suppressed: bool,
    sort: str,
    verdict: str | None,
    workflow_status: str | None,
    ti_filter: str | None,
) -> dict[str, Any]:
    sort_field = sort.removeprefix("-")
    if sort_field not in {
        "score",
        "candidate_ip",
        "first_seen",
        "last_seen",
        "severity",
        "ti_priority",
    }:
        raise ApiError(422, "INVALID_SORT", "허용되지 않은 정렬 필드")
    derived_filter = verdict is not None or workflow_status is not None or ti_filter is not None
    database_sort = sort_field != "ti_priority"
    if not derived_filter and database_sort:
        return _database_page(
            repo,
            page=page,
            page_size=page_size,
            severity=severity,
            minimum_score=minimum_score,
            include_suppressed=include_suppressed,
            sort=sort,
        )
    return _projected_page(
        repo,
        page=page,
        page_size=page_size,
        severity=severity,
        minimum_score=minimum_score,
        include_suppressed=include_suppressed,
        sort=sort,
        verdict=verdict,
        workflow_status=workflow_status,
        ti_filter=ti_filter,
    )


def _database_page(
    repo: CandidateListReader,
    *,
    page: int,
    page_size: int,
    severity: str | None,
    minimum_score: int,
    include_suppressed: bool,
    sort: str,
) -> dict[str, Any]:
    """Do not hydrate all candidates when the repository can sort and page."""
    candidate_rows, total = repo.query_candidate_page(
        minimum_score=minimum_score,
        severity=severity,
        include_suppressed=include_suppressed,
        sort=sort,
        page=page,
        page_size=page_size,
    )
    candidate_ids = [str(candidate["id"]) for _, candidate in candidate_rows]
    jobs = repo.get_job_summaries([job_id for job_id, _ in candidate_rows])
    workflow = _candidate_workflow_index_from_records(
        repo.list_candidate_workflow_records(candidate_ids)
    )
    page_items = [
        _candidate_list_projection(
            _public_candidate(_with_candidate_workflow(candidate, workflow), jobs[job_id])
        )
        for job_id, candidate in candidate_rows
        if job_id in jobs
    ]
    workflow_counts = repo.candidate_workflow_counts(
        minimum_score=minimum_score,
        severity=severity,
        include_suppressed=include_suppressed,
    )
    return {
        "items": page_items,
        "page": page,
        "page_size": page_size,
        "total": total,
        "total_pages": max(1, (total + page_size - 1) // page_size),
        "workflow_counts": workflow_counts,
    }


def _projected_page(
    repo: CandidateListReader,
    *,
    page: int,
    page_size: int,
    severity: str | None,
    minimum_score: int,
    include_suppressed: bool,
    sort: str,
    verdict: str | None,
    workflow_status: str | None,
    ti_filter: str | None,
) -> dict[str, Any]:
    """Count collapsed occurrences before applying workflow and TI filters."""
    candidate_rows = repo.query_candidates(
        minimum_score=minimum_score,
        severity=severity,
        include_suppressed=include_suppressed or verdict == "FALSE_POSITIVE",
    )
    jobs = repo.get_job_summaries([job_id for job_id, _ in candidate_rows])
    workflow = _candidate_workflow_index_from_records(
        repo.list_candidate_workflow_records(
            [str(candidate["id"]) for _, candidate in candidate_rows]
        )
    )
    items: list[dict[str, Any]] = []
    for job_id, candidate in candidate_rows:
        job = jobs.get(job_id)
        if job is None:
            continue
        items.append(
            _candidate_list_projection(
                _public_candidate(_with_candidate_workflow(candidate, workflow), job)
            )
        )
    items = _collapse_candidate_occurrences(items)
    workflow_counts = _candidate_workflow_counts(items)
    if verdict:
        items = [item for item in items if _candidate_verdict(item) == verdict]
    if workflow_status:
        items = [item for item in items if _candidate_workflow_status(item) == workflow_status]
    items = _filter_candidate_ti(items, ti_filter)
    _sort_candidate_list(items, sort)
    response = _page(items, page, page_size)
    response["workflow_counts"] = workflow_counts
    return response
