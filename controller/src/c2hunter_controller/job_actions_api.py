"""Guidance, updates, cancellation and removal of stored jobs."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from copy import deepcopy
from typing import Any, Protocol

from fastapi import APIRouter
from fastapi.responses import Response

from . import repository_ports as ports
from ._capture_delivery_rows import transaction
from .analysis_job_requests import JobProjector
from .api_errors import ApiError
from .detection_guidance import build_detection_guidance
from .flow_review import latest_flow_label
from .jobs import TERMINAL, JobState, StateMachine
from .pcap_attack_guidance_schema import project_job_guidance
from .pcap_export_queue import ExportQueueStorageError
from .schemas import AnalysisJobUpdate, CancelRequest


class JobActions(
    ports.JobReader,
    ports.JobMetadataWriter,
    ports.JobDeletion,
    ports.JobSummary,
    ports.JobCandidateReader,
    ports.FlowLabelStore,
    ports.ExportActivity,
    Protocol,
): ...


def _required(job: dict[str, Any] | None) -> dict[str, Any]:
    if job is None:
        raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
    return job


def _editable_summary(current: dict[str, Any] | None, job_id: str) -> dict[str, Any]:
    # Memory rows alias the owner. Never mutate them or copy the detached dataset.
    job = _required(current)
    if job["id"] != job_id:
        raise ApiError(409, "INVALID_JOB_STATE", "Stored job identity changed")
    return deepcopy(
        {
            key: value
            for key, value in project_job_guidance(job).items()
            if key not in {"flow_records", "payload_signatures"}
        }
    )


def _changes(job: dict[str, Any], payload: AnalysisJobUpdate) -> dict[str, dict[str, Any]]:
    return {
        field: {"from": job.get(field), "to": value}
        for field, value in payload.model_dump(exclude_unset=True).items()
        if job.get(field) != value
    }


def _cancel(job: dict[str, Any], machine: StateMachine, reason: str) -> None:
    machine.transition(job, JobState.CANCELLED, reason)
    processing = job.get("processing")
    if isinstance(processing, dict):
        occurred_at = str(job["completed_at"])
        job["processing"] = {
            **processing,
            "phase": "CANCELLED",
            "phase_started_at": occurred_at,
            "updated_at": occurred_at,
        }


def _latest_is_c2(labels: Iterable[dict[str, Any]]) -> bool:
    current = latest_flow_label(labels)
    return current is not None and current["verdict"] == "C2"


def job_actions_router(
    repo: JobActions,
    machine: StateMachine,
    terminal_analysis: Callable[[dict[str, Any]], bool],
    finish_analysis: Callable[[str], None],
    job_projector: Callable[[], JobProjector],
    timestamp: Callable[[], str],
) -> APIRouter:
    app = APIRouter()

    @app.get("/api/v1/analysis-jobs/{job_id}/flows/{requested_flow_id}/detection-guidance")
    def get_detection_guidance(job_id: str, requested_flow_id: str) -> dict[str, Any]:
        job = repo.get_job(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        labels = (
            label
            for label in repo.list_flow_labels(job_id)
            if str(label.get("flow_id")) == requested_flow_id
        )
        if not _latest_is_c2(labels):
            raise ApiError(
                409,
                "C2_LABEL_REQUIRED",
                "최신 수동 판정이 C2인 Flow에서만 탐지 조정 가이드를 만들 수 있습니다",
            )
        try:
            return build_detection_guidance(
                job,
                requested_flow_id,
                allowlist=list(job.get("allowlist", [])),
                retained_candidates=repo.get_candidates(job_id),
            )
        except LookupError as exc:
            raise ApiError(404, "FLOW_NOT_FOUND", "분석 작업에서 Flow를 찾을 수 없습니다") from exc
        except ValueError as exc:
            raise ApiError(
                422,
                "EXTERNAL_ENDPOINT_UNAVAILABLE",
                "내부·외부 endpoint를 구분할 수 없는 Flow입니다",
            ) from exc

    @app.patch("/api/v1/analysis-jobs/{job_id}")
    def update_analysis_job(job_id: str, payload: AnalysisJobUpdate) -> dict[str, Any]:
        # A no-op needs neither a writer transaction nor a timestamp.
        observed = _required(repo.get_job_summary(job_id))
        if not _changes(observed, payload):
            return job_projector()(observed)
        with transaction(repo, job_id) as rows:
            job = _editable_summary(rows.job, job_id)
            changes = _changes(job, payload)
            if changes:
                job.update({key: change["to"] for key, change in changes.items()})
                occurred_at = timestamp()
                job["updated_at"] = occurred_at
                job.setdefault("metadata_updates", []).append(
                    {"occurred_at": occurred_at, "changes": changes}
                )
            project = job_projector()
            saved = repo.save_job_metadata(job) if changes else job
        return project(saved)

    @app.delete("/api/v1/analysis-jobs/{job_id}", status_code=204)
    def delete_analysis_job(job_id: str) -> Response:
        job = repo.get_job_summary(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        if JobState(job["status"]) not in {
            JobState.COMPLETED,
            JobState.PARTIALLY_COMPLETED,
            JobState.FAILED,
            JobState.CANCELLED,
        }:
            raise ApiError(409, "JOB_NOT_TERMINAL", "진행 중인 분석 작업은 삭제할 수 없습니다")
        try:
            if repo.has_active_pcap_exports(job_id):
                raise ApiError(
                    409,
                    "JOB_HAS_ACTIVE_PCAP_EXPORT",
                    "활성 PCAP export가 있는 분석 작업은 삭제할 수 없습니다",
                )
            deleted = repo.delete_job(job_id)
        except ExportQueueStorageError as exc:
            raise ApiError(
                503,
                "PCAP_EXPORT_STORAGE_ERROR",
                "PCAP export storage is temporarily unavailable",
            ) from exc
        if not deleted:
            if repo.get_job_summary(job_id) is not None:
                raise ApiError(
                    409,
                    "AI_RUN_ACTIVE",
                    "진행 중인 AI 분석 Run이 있는 작업은 삭제할 수 없습니다",
                )
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        return Response(status_code=204)

    @app.post("/api/v1/analysis-jobs/{job_id}/cancel")
    def cancel_analysis_job(job_id: str, payload: CancelRequest) -> dict[str, Any]:
        job = _required(repo.get_job_summary(job_id))
        if job["status"] in TERMINAL and job["status"] != JobState.CANCELLED:
            raise ApiError(409, "INVALID_JOB_STATE", "종료된 작업은 취소할 수 없습니다")
        if job["status"] not in TERMINAL:
            # terminal_analysis owns its own commit. Use the borrowing metadata
            # writer (including PG audit) and finish only after the outer commit.
            with transaction(repo, job_id) as rows:
                job = _editable_summary(rows.job, job_id)
                if job["status"] not in TERMINAL:
                    _cancel(job, machine, payload.reason)
                    job = repo.save_job_metadata(job)
        finish_analysis(job_id)
        if job["status"] != JobState.CANCELLED:
            raise ApiError(409, "INVALID_JOB_STATE", "종료된 작업은 취소할 수 없습니다")
        return job_projector()(job)

    return app
