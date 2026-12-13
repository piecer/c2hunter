"""AI capabilities, run, assessment, feedback and artifact routes."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Literal, cast
from urllib.parse import urlsplit

from fastapi import APIRouter, Query, Request
from fastapi.responses import Response
from prometheus_client import Counter, Gauge, Histogram
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from .ai_analysis import (
    AIAnalysisError,
    AIAnalysisService,
    CandidateAssessment,
    CandidateEvidenceBundle,
    ModelGateway,
)
from .ai_artifacts import AIArtifactError, AIArtifactService, build_ai_artifacts
from .ai_feedback import AIFeedbackError, AIFeedbackService
from .ai_queueing import AIAnalysisTaskQueue
from .ai_run_service import RunOperations, _public_ai_run, build_run_creator
from .api_errors import ApiError
from .api_pagination import _page
from .baseline_admission import BaselineAdmission
from .config import Settings
from .historical_baseline_api import BaselineTransport
from .schemas import (
    AIAnalysisRunCancel,
    AIAnalysisRunCreate,
    AIAnalysisRunListResponse,
    AIAnalysisRunResponse,
    AIArtifactReview,
    AIFeedbackCreate,
    AISelectionPage,
)


def ai_runs_router(
    repo: RunOperations,
    config: Settings,
    ai_service: AIAnalysisService | None,
    ai_tasks: AIAnalysisTaskQueue | None,
    local_ai_worker_enabled: bool,
    ai_enqueue_latency: Histogram,
    ai_enqueue_failures: Counter,
    ai_queue_waiting_depth: Gauge,
    safe_ai_metric: Callable[[Callable[[], None]], None],
    baseline_admission: Callable[[], BaselineAdmission],
    gateway: ModelGateway | None,
    ai_feedback: Counter,
    baseline_transport: Callable[[], BaselineTransport],
) -> APIRouter:
    app = APIRouter()

    @app.get("/api/v1/ai-capabilities")
    def ai_capabilities() -> dict[str, Any]:
        endpoint = urlsplit(config.ai_model_base_url)
        network_supported = callable(getattr(gateway, "interpret_network_cancellable", None))
        ddos_supported = callable(getattr(gateway, "interpret_ddos_cancellable", None))
        supported = network_supported or ddos_supported
        enabled = config.ai_analysis_enabled and ai_service is not None and ai_tasks is not None
        available = False
        if enabled and supported:
            try:
                ready = getattr(gateway, "ready", None)
                available = (
                    callable(ready) and bool(ready()) and ai_tasks is not None and ai_tasks.ready()
                )
            except Exception:
                available = False
        reason = (
            None
            if available
            else ("AI_ANALYSIS_DISABLED" if not enabled else "AI_MODEL_UNAVAILABLE")
        )
        return {
            "network_interpretation": network_supported,
            "ddos_interpretation": ddos_supported,
            "available": available,
            "provider": config.ai_model_provider,
            "model_name": config.ai_model_name,
            "destination": f"{endpoint.scheme}://{endpoint.netloc}" if supported else None,
            "remote": config.ai_model_endpoint_is_remote,
            "reason": reason,
        }

    create_ai_analysis_run_sync = build_run_creator(
        repo,
        config,
        ai_service,
        ai_tasks,
        local_ai_worker_enabled,
        ai_enqueue_latency,
        ai_enqueue_failures,
        ai_queue_waiting_depth,
        safe_ai_metric,
        baseline_admission,
        ai_capabilities,
    )

    @app.post(
        "/api/v1/analysis-jobs/{job_id}/ai-runs",
        status_code=201,
        response_model=AIAnalysisRunResponse,
        response_model_exclude_unset=True,
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {"schema": AIAnalysisRunCreate.model_json_schema()}
                },
            }
        },
    )
    async def create_ai_analysis_run(
        job_id: str,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        from . import historical_ai as historical_dto
        from .historical_ai_http import create_payload, domain_errors, transport_error
        from .historical_ai_storage import HISTORICAL_STORAGE_ERRORS

        payload = await create_payload(request)
        try:
            if payload.baseline_mode == "historical":

                def historical_create() -> dict[str, Any]:
                    with domain_errors():
                        return create_ai_analysis_run_sync(job_id, payload, request, response)

                return cast(
                    dict[str, Any],
                    await baseline_transport().call(historical_create),
                )
            return await run_in_threadpool(
                create_ai_analysis_run_sync, job_id, payload, request, response
            )
        except (historical_dto.HistoricalAIError, *HISTORICAL_STORAGE_ERRORS) as error:
            raise transport_error(error) from None

    @app.get(
        "/api/v1/analysis-jobs/{job_id}/ai-runs",
        response_model=AIAnalysisRunListResponse,
        response_model_exclude_unset=True,
    )
    def list_ai_analysis_runs(
        job_id: str,
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
    ) -> dict[str, Any]:
        from .historical_ai_http import domain_errors
        from .historical_ai_storage import historical_marker

        with domain_errors():
            saved = repo.list_ai_runs(job_id)
            if (
                not any(historical_marker(run) for run in saved)
                and repo.get_job_summary(job_id) is None
            ):
                raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
            runs = [_public_ai_run(run) for run in saved]
        return _page(runs, page, page_size)

    @app.get(
        "/api/v1/ai-runs/{run_id}",
        response_model=AIAnalysisRunResponse,
        response_model_exclude_unset=True,
    )
    def get_ai_analysis_run(run_id: str) -> dict[str, Any]:
        from .historical_ai_http import domain_errors

        with domain_errors():
            run = repo.get_ai_run(run_id)
            if run is None:
                raise ApiError(404, "AI_RUN_NOT_FOUND", "AI 분석 Run을 찾을 수 없습니다")
            return _public_ai_run(run)

    @app.get("/api/v1/ai-runs/{run_id}/selection", response_model=AISelectionPage)
    def list_ai_run_selection(
        run_id: str,
        offset: int = Query(0, ge=0, le=2048),
        limit: int = Query(20, ge=1, le=50),
    ) -> dict[str, Any]:
        run = repo.get_ai_run(run_id)
        if run is None:
            raise ApiError(404, "AI_RUN_NOT_FOUND", "AI 분석 Run을 찾을 수 없습니다")
        from .historical_ai_storage import historical_marker, materialize_historical_run

        if historical_marker(run):
            run, _ = materialize_historical_run(run)
        inventory = run.get("selection_inventory", [])
        total = len(inventory)
        items = inventory[offset : offset + limit]
        next_offset = offset + len(items)
        return {
            "items": items,
            "total": total,
            "offset": offset,
            "limit": limit,
            "next_offset": next_offset if next_offset < total else None,
        }

    @app.get("/api/v1/ai-runs/{run_id}/assessments")
    def list_ai_analysis_assessments(
        run_id: str,
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
    ) -> dict[str, Any]:
        if repo.get_ai_run(run_id) is None:
            raise ApiError(404, "AI_RUN_NOT_FOUND", "AI 분석 Run을 찾을 수 없습니다")
        assessments = sorted(
            repo.list_ai_assessments(run_id),
            key=lambda item: (
                -int(item.get("review_priority", 0)),
                str(item.get("created_at", "")),
            ),
        )
        return _page(assessments, page, page_size)

    @app.get("/api/v1/ai-assessments/{assessment_id}")
    def get_ai_analysis_assessment(assessment_id: str) -> dict[str, Any]:
        assessment = repo.get_ai_assessment(assessment_id)
        if assessment is None:
            raise ApiError(404, "AI_ASSESSMENT_NOT_FOUND", "AI 후보 판정을 찾을 수 없습니다")
        return assessment

    @app.get("/api/v1/ai-assessments/{assessment_id}/feedback")
    def list_ai_feedback(assessment_id: str) -> dict[str, Any]:
        try:
            feedback = AIFeedbackService(repo).list(assessment_id)
        except AIFeedbackError as exc:
            raise ApiError(404, "AI_ASSESSMENT_NOT_FOUND", str(exc)) from exc
        return {"items": feedback, "total": len(feedback)}

    @app.post("/api/v1/ai-assessments/{assessment_id}/feedback", status_code=201)
    def create_ai_feedback(
        assessment_id: str, payload: AIFeedbackCreate, request: Request
    ) -> dict[str, Any]:
        principal = getattr(request.state, "principal", None)
        created_by = str(getattr(principal, "subject", "anonymous"))
        try:
            feedback = AIFeedbackService(repo).append(
                assessment_id=assessment_id,
                verdict=payload.verdict,
                corrected_confidence=payload.corrected_confidence,
                note=payload.note,
                created_by=created_by,
            )
        except AIFeedbackError as exc:
            raise ApiError(404, "AI_ASSESSMENT_NOT_FOUND", str(exc)) from exc
        repo.append_audit_event(
            "ai-feedback-create",
            feedback["id"],
            {
                "assessment_id": assessment_id,
                "verdict": payload.verdict,
                "created_by": created_by,
            },
        )
        safe_ai_metric(lambda: ai_feedback.labels(verdict=payload.verdict).inc())
        return feedback

    @app.get("/api/v1/ai-assessments/{assessment_id}/evidence-bundle")
    def get_ai_analysis_evidence_bundle(assessment_id: str, request: Request) -> dict[str, Any]:
        assessment = repo.get_ai_assessment(assessment_id)
        if assessment is None:
            raise ApiError(404, "AI_ASSESSMENT_NOT_FOUND", "AI 후보 판정을 찾을 수 없습니다")
        bundle = assessment.get("evidence_bundle")
        if not isinstance(bundle, dict):
            raise ApiError(404, "EVIDENCE_BUNDLE_NOT_FOUND", "Evidence Bundle을 찾을 수 없습니다")
        principal = getattr(request.state, "principal", None)
        repo.append_audit_event(
            "ai-evidence-bundle-view",
            assessment_id,
            {"viewed_by": str(getattr(principal, "subject", "anonymous"))},
        )
        return bundle

    @app.get("/api/v1/ai-assessments/{assessment_id}/artifacts")
    def list_ai_artifacts(
        assessment_id: str,
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
    ) -> dict[str, Any]:
        if repo.get_ai_assessment(assessment_id) is None:
            raise ApiError(404, "AI_ASSESSMENT_NOT_FOUND", "AI 후보 판정을 찾을 수 없습니다")
        return _page(repo.list_ai_artifacts(assessment_id), page, page_size)

    @app.get("/api/v1/ai-artifacts/{artifact_id}")
    def get_ai_artifact(artifact_id: str) -> dict[str, Any]:
        artifact = repo.get_ai_artifact(artifact_id)
        if artifact is None:
            raise ApiError(404, "AI_ARTIFACT_NOT_FOUND", "AI 생성 초안을 찾을 수 없습니다")
        return artifact

    @app.post("/api/v1/ai-assessments/{assessment_id}/artifacts/regenerate", status_code=201)
    def regenerate_ai_artifacts(assessment_id: str, request: Request) -> dict[str, Any]:
        stored = repo.get_ai_assessment(assessment_id)
        if stored is None:
            raise ApiError(404, "AI_ASSESSMENT_NOT_FOUND", "AI 후보 판정을 찾을 수 없습니다")
        from .historical_ai_mutations import saved_bundle
        from .historical_ai_storage import historical_marker

        historical = historical_marker(stored)
        historical_bundle = saved_bundle(repo, stored) if historical else None
        try:
            assessment = CandidateAssessment.model_validate(stored.get("assessment"))
            bundle = historical_bundle or CandidateEvidenceBundle.model_validate(
                stored.get("evidence_bundle")
            )
            artifacts = build_ai_artifacts(
                assessment_id=assessment_id,
                ai_run_id=str(stored["ai_run_id"]),
                analysis_job_id=str(stored["analysis_job_id"]),
                assessment=assessment,
                bundle=bundle,
            )
        except (AIArtifactError, ValidationError, KeyError, TypeError, ValueError) as exc:
            if historical:
                raise ApiError(
                    503, "BASELINE_STORAGE_UNAVAILABLE", "기준선 저장소를 사용할 수 없습니다"
                ) from None
            raise ApiError(409, "AI_ARTIFACT_REGENERATION_FAILED", str(exc)) from exc
        artifacts = [repo.save_ai_artifact(artifact) for artifact in artifacts]
        principal = getattr(request.state, "principal", None)
        repo.append_audit_event(
            "ai-artifacts-regenerate",
            assessment_id,
            {
                "regenerated_by": str(getattr(principal, "subject", "anonymous")),
                "artifact_ids": [artifact["id"] for artifact in artifacts],
            },
        )
        return {"items": artifacts, "total": len(artifacts)}

    def review_ai_artifact(
        artifact_id: str,
        payload: AIArtifactReview,
        request: Request,
        status: Literal["APPROVED", "REJECTED"],
    ) -> dict[str, Any]:
        principal = getattr(request.state, "principal", None)
        reviewed_by = str(getattr(principal, "subject", "anonymous"))
        try:
            artifact = AIArtifactService(repo).review(
                artifact_id,
                status=status,
                reviewed_by=reviewed_by,
                note=payload.note,
            )
        except AIArtifactError as exc:
            code = (
                "AI_ARTIFACT_NOT_FOUND"
                if str(exc) == "AI artifact not found"
                else "AI_ARTIFACT_REVIEW_CONFLICT"
            )
            status_code = 404 if code == "AI_ARTIFACT_NOT_FOUND" else 409
            raise ApiError(status_code, code, str(exc)) from exc
        repo.append_audit_event(
            f"ai-artifact-{status.lower()}",
            artifact_id,
            {"reviewed_by": reviewed_by, "note": payload.note},
        )
        return artifact

    @app.post("/api/v1/ai-artifacts/{artifact_id}/approve")
    def approve_ai_artifact(
        artifact_id: str, payload: AIArtifactReview, request: Request
    ) -> dict[str, Any]:
        return review_ai_artifact(artifact_id, payload, request, "APPROVED")

    @app.post("/api/v1/ai-artifacts/{artifact_id}/reject")
    def reject_ai_artifact(
        artifact_id: str, payload: AIArtifactReview, request: Request
    ) -> dict[str, Any]:
        return review_ai_artifact(artifact_id, payload, request, "REJECTED")

    @app.post(
        "/api/v1/ai-runs/{run_id}/cancel",
        response_model=AIAnalysisRunResponse,
        response_model_exclude_unset=True,
    )
    def cancel_ai_analysis_run(
        run_id: str, payload: AIAnalysisRunCancel, request: Request
    ) -> dict[str, Any]:
        if ai_service is None:
            raise ApiError(503, "AI_ANALYSIS_DISABLED", "AI 분석 기능이 비활성화되어 있습니다")
        try:
            run = ai_service.cancel(run_id, payload.reason)
        except AIAnalysisError as exc:
            raise ApiError(404, "AI_RUN_NOT_FOUND", "AI 분석 Run을 찾을 수 없습니다") from exc
        principal = getattr(request.state, "principal", None)
        repo.append_audit_event(
            "ai-run-cancel",
            run_id,
            {
                "cancelled_by": str(getattr(principal, "subject", "anonymous")),
                "reason": payload.reason,
                "status": run["status"],
            },
        )
        return _public_ai_run(run)

    return app
