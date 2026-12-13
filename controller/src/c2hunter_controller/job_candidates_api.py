"""Per-job candidate list and detail projections."""

from __future__ import annotations

from typing import Annotated, Any, Protocol

from fastapi import APIRouter, Query

from . import repository_ports as ports
from .api_errors import ApiError
from .api_pagination import _page
from .candidate_read import (
    _candidate_list_projection,
    _candidate_verdict,
    _candidate_workflow_counts,
    _candidate_workflow_index,
    _candidate_workflow_index_from_records,
    _candidate_workflow_status,
    _filter_candidate_ti,
    _public_candidate,
    _sort_candidate_list,
    _with_candidate_workflow,
)


class JobCandidates(
    ports.CandidateDetailReader,
    ports.JobReader,
    ports.JobCandidateReader,
    ports.CandidateHistories,
    Protocol,
): ...


def job_candidates_router(repo: JobCandidates) -> APIRouter:
    app = APIRouter()

    @app.get("/api/v1/analysis-jobs/{job_id}/candidates")
    def list_candidates(
        job_id: str,
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
        severity: str | None = None,
        verdict: Annotated[
            str | None,
            Query(pattern=r"^(UNREVIEWED|UNDER_REVIEW|CONFIRMED_C2|FALSE_POSITIVE)$"),
        ] = None,
        workflow_status: Annotated[
            str | None,
            Query(
                pattern=r"^(NEEDS_REVIEW|IN_REVIEW|ACTION_REQUIRED|ACTION_IN_PROGRESS|ACTION_COMPLETED|FALSE_POSITIVE)$"
            ),
        ] = None,
        ti_filter: Annotated[
            str | None, Query(pattern=r"^(POSITIVE|MISP_MATCH|INCOMPLETE)$")
        ] = None,
        minimum_score: int = Query(0, ge=0, le=100),
        include_suppressed: bool = False,
        sort: str = "-score",
    ) -> dict[str, Any]:
        job = repo.get_job_summary(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        candidates = repo.get_candidates(job_id)
        workflow = _candidate_workflow_index_from_records(
            repo.list_candidate_workflow_records([str(item["id"]) for item in candidates])
        )
        items = [
            _candidate_list_projection(
                _public_candidate(_with_candidate_workflow(item, workflow), job)
            )
            for item in candidates
            if item["score"] >= minimum_score
            and (
                include_suppressed or verdict == "FALSE_POSITIVE" or not item.get("excluded", False)
            )
        ]
        workflow_counts = _candidate_workflow_counts(items)
        if severity:
            items = [item for item in items if item["severity"] == severity]
        if verdict:
            items = [item for item in items if _candidate_verdict(item) == verdict]
        if workflow_status:
            items = [item for item in items if _candidate_workflow_status(item) == workflow_status]
        items = _filter_candidate_ti(items, ti_filter)
        _sort_candidate_list(items, sort)
        response = _page(items, page, page_size)
        response["workflow_counts"] = workflow_counts
        return response

    @app.get("/api/v1/analysis-jobs/{job_id}/candidates/{candidate_id}")
    def get_candidate(job_id: str, candidate_id: str) -> dict[str, Any]:
        job = repo.get_job_summary(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        found = repo.get_candidate(candidate_id)
        if found is None or found[0] != job_id:
            raise ApiError(404, "CANDIDATE_NOT_FOUND", "후보를 찾을 수 없습니다")
        candidate = found[1]
        if "traffic_buckets" not in candidate:
            job = repo.get_job(job_id) or job
        workflow = _candidate_workflow_index(repo, candidate_id)
        return _public_candidate(
            _with_candidate_workflow(candidate, workflow), job, include_traffic=True
        )

    return app
