"""Guidance, updates, cancellation and removal of stored jobs."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol

from fastapi import APIRouter
from fastapi.responses import Response

from . import repository_ports as ports
from .analysis_job_requests import JobProjector
from .api_errors import ApiError
from .detection_guidance import build_detection_guidance
from .jobs import JobState, StateMachine
from .pcap_export_queue import ExportQueueStorageError
from .schemas import AnalysisJobUpdate, CancelRequest


class JobActions(
    ports.JobReader,
    ports.JobMetadataWriter,
    ports.JobDeletion,
    ports.JobSummary,
    ports.FlowLabelStore,
    ports.ExportActivity,
    Protocol,
): ...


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
        labels = [
            label
            for label in repo.list_flow_labels(job_id)
            if str(label.get("flow_id")) == requested_flow_id
        ]
        latest = max(labels, key=lambda item: str(item.get("created_at", "")), default=None)
        if latest is None or latest.get("verdict") != "C2":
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
        job = repo.get_job_summary(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        changes: dict[str, dict[str, Any]] = {}
        for field in payload.model_fields_set:
            value = getattr(payload, field)
            if job.get(field) != value:
                changes[field] = {"from": job.get(field), "to": value}
                job[field] = value
        if changes:
            occurred_at = timestamp()
            job["updated_at"] = occurred_at
            job.setdefault("metadata_updates", []).append(
                {"occurred_at": occurred_at, "changes": changes}
            )
            return job_projector()(repo.save_job_metadata(job))
        return job_projector()(job)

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
            has_active_exports = repo.has_active_pcap_exports(job_id)
        except ExportQueueStorageError as exc:
            raise ApiError(
                503,
                "PCAP_EXPORT_STORAGE_ERROR",
                "PCAP export storage is temporarily unavailable",
            ) from exc
        if has_active_exports:
            raise ApiError(
                409,
                "JOB_HAS_ACTIVE_PCAP_EXPORT",
                "활성 PCAP export가 있는 분석 작업은 삭제할 수 없습니다",
            )
        if not repo.delete_job(job_id):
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
        job = repo.get_job_summary(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        if job["status"] == JobState.CANCELLED:
            finish_analysis(job_id)
            return job_projector()(job)
        if JobState(job["status"]) in {
            JobState.COMPLETED,
            JobState.PARTIALLY_COMPLETED,
            JobState.FAILED,
        }:
            raise ApiError(409, "INVALID_JOB_STATE", "종료된 작업은 취소할 수 없습니다")
        machine.transition(job, JobState.CANCELLED, payload.reason)
        processing = job.get("processing")
        if isinstance(processing, dict):
            occurred_at = str(job["completed_at"])
            job["processing"] = {
                **processing,
                "phase": "CANCELLED",
                "phase_started_at": occurred_at,
                "updated_at": occurred_at,
            }
        if terminal_analysis(job):
            return job_projector()(job)
        winner = repo.get_job_summary(job_id)
        if winner is not None and winner.get("status") == JobState.CANCELLED:
            return job_projector()(winner)
        raise ApiError(409, "INVALID_JOB_STATE", "작업 상태가 이미 종료되었습니다")

    return app
