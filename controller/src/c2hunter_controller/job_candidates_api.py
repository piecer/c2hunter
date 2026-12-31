"""Per-job candidate list and detail projections."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, Any, Protocol

from fastapi import APIRouter, Query

from . import repository_ports as ports
from .api_errors import ApiError
from .api_pagination import _page
from .candidate_read import (
    _candidate_list_projection,
    _candidate_ti_assessment,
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
from .job_candidate_window import CandidateWindow, OpenWindow, Row


class JobCandidates(
    ports.CandidateDetailReader,
    ports.JobReader,
    ports.JobCandidateReader,
    ports.CandidateHistories,
    Protocol,
): ...


@dataclass(frozen=True)
class _Selection:
    page: int
    page_size: int
    severity: str | None
    verdict: str | None
    workflow_status: str | None
    ti_filter: str | None
    minimum_score: int
    include_suppressed: bool
    sort: str

    def eligible(self, item: Row) -> bool:
        return bool(
            item["score"] >= self.minimum_score
            and (
                self.include_suppressed
                or self.verdict == "FALSE_POSITIVE"
                or not item.get("excluded", False)
            )
        )

    def select(self, items: list[Row]) -> Row:
        counts = _candidate_workflow_counts(items)
        if self.severity:
            items = [item for item in items if item["severity"] == self.severity]
        if self.verdict:
            items = [item for item in items if _candidate_verdict(item) == self.verdict]
        if self.workflow_status:
            items = [
                item for item in items if _candidate_workflow_status(item) == self.workflow_status
            ]
        items = _filter_candidate_ti(items, self.ti_filter)
        _sort_candidate_list(items, self.sort)
        response = _page(items, self.page, self.page_size)
        response["workflow_counts"] = counts
        return response


def _workflow(repo: JobCandidates, candidates: list[Row]) -> dict[str, Row]:
    return _candidate_workflow_index_from_records(
        repo.list_candidate_workflow_records([str(item["id"]) for item in candidates])
    )


def _project(item: Row, job: Row, workflow: dict[str, Row]) -> Row:
    return _candidate_list_projection(
        _public_candidate(_with_candidate_workflow(item, workflow), job)
    )


def _window_page(repo: JobCandidates, job: Row, query: _Selection, window: CandidateWindow) -> Row:
    workflow = _workflow(repo, window.rows)
    # A workflow overlay can affect redaction and ranking. Run the complete
    # projector on those rows, even outside the requested page.
    rich = window.originals
    rich.update(window.fetch([key for key in workflow if key not in rich]))
    items = []
    for row in window.rows:
        if not query.eligible(row):
            continue
        if row["id"] in rich:
            items.append(_project(rich[row["id"]], job, workflow))
            continue
        # Keep exceptions from traffic counters even on filtered-out rows.
        for field in ("flow_count", "packet_count", "byte_count"):
            int(row.get(field) or 0)
        row["ti_assessment"] = _candidate_ti_assessment(row)
        items.append(row)
    result = query.select(items)
    selected = result["items"]
    full = window.fetch([item["id"] for item in selected if item["id"] not in rich])
    result["items"] = [
        item if item["id"] in rich else _project(full[item["id"]], job, workflow)
        for item in selected
    ]
    return result


def job_candidates_router(repo: JobCandidates, *, window: OpenWindow | None = None) -> APIRouter:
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
        query = _Selection(
            page,
            page_size,
            severity,
            verdict,
            workflow_status,
            ti_filter,
            minimum_score,
            include_suppressed,
            sort,
        )
        candidates = None
        if window is not None and isinstance(job.get("id"), str):
            with window(job_id) as view:
                if isinstance(view, CandidateWindow):
                    return _window_page(repo, job, query, view)
                candidates = view
        if candidates is None:
            candidates = repo.get_candidates(job_id)
        workflow = _workflow(repo, candidates)
        return query.select(
            [_project(item, job, workflow) for item in candidates if query.eligible(item)]
        )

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
