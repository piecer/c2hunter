"""Validate AI run creation and dispatch with the original queue and audit order."""

from __future__ import annotations

from collections.abc import Callable
from time import perf_counter
from typing import Any, Protocol

from fastapi import Request
from fastapi.responses import Response
from prometheus_client import Counter, Gauge, Histogram

from . import repository_domain_ports as domain
from . import repository_ports as ports
from .ai_analysis import AIAnalysisError, AIAnalysisService
from .ai_queueing import AIAnalysisTaskQueue
from .api_errors import ApiError
from .baseline_admission import BaselineAdmission
from .config import Settings
from .schemas import AIAnalysisRunCreate


class RunOperations(domain.AIStore, ports.JobSummary, ports.AuditWriter, Protocol): ...


def _public_ai_run(run: dict[str, Any]) -> dict[str, Any]:
    from .historical_ai_http import public_run

    return public_run(run)


def build_run_creator(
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
    ai_capabilities: Callable[[], dict[str, Any]],
) -> Callable[[str, AIAnalysisRunCreate, Request, Response], dict[str, Any]]:
    def check_source(job_id: str, payload: AIAnalysisRunCreate) -> None:
        source_job = repo.get_job_summary(job_id) if payload.baseline_mode == "off" else None
        source_module = (
            source_job.get("analysis", {}).get("module") if source_job is not None else None
        )
        expected_kind = {
            "c2": "C2",
            "network_anomaly": "NETWORK_ANOMALY",
            "ddos_attack": "DDOS_ATTACK",
        }.get(str(source_module))
        if expected_kind is not None and payload.analysis_kind != expected_kind:
            if source_module == "ddos_attack":
                raise ApiError(
                    409,
                    "ANALYSIS_MODULE_NOT_C2",
                    "DDoS 분석에는 DDOS_ATTACK AI 분석 유형이 필요합니다",
                )
            raise ApiError(
                409,
                "ANALYSIS_KIND_MISMATCH",
                "AI 분석 유형이 원본 분석 모듈과 일치하지 않습니다",
            )
        if config.ai_model_endpoint_is_remote and not payload.allow_remote:
            raise ApiError(409, "AI_REMOTE_CONSENT_REQUIRED", "Remote model consent required")

    def check_capabilities(payload: AIAnalysisRunCreate) -> None:
        if payload.analysis_kind in {"NETWORK_ANOMALY", "DDOS_ATTACK"}:
            capabilities = ai_capabilities()
            capability_name = (
                "network_interpretation"
                if payload.analysis_kind == "NETWORK_ANOMALY"
                else "ddos_interpretation"
            )
            if not capabilities[capability_name] or not capabilities["available"]:
                label = (
                    "Network interpretation"
                    if payload.analysis_kind == "NETWORK_ANOMALY"
                    else "DDoS interpretation"
                )
                raise ApiError(503, "AI_MODEL_UNAVAILABLE", f"{label} model unavailable")

    def dispatch(
        run: dict[str, Any],
        historical_dispatch: bool,
        ai_tasks: AIAnalysisTaskQueue,
        ai_service: AIAnalysisService,
    ) -> dict[str, Any]:
        started = perf_counter()
        try:
            if historical_dispatch:
                ai_tasks.ensure_enqueued(run["id"])
            else:
                ai_tasks.enqueue(run["id"])
        except OverflowError as exc:
            if not local_ai_worker_enabled:
                raise
            ai_service.cancel(run["id"], "local AI queue capacity exceeded")
            raise ApiError(503, "AI_QUEUE_FULL", "Local AI queue capacity exceeded") from exc
        except Exception as exc:
            from .historical_ai_storage import HISTORICAL_STORAGE_ERRORS

            reason = type(exc).__name__
            safe_ai_metric(lambda: ai_enqueue_failures.labels(reason=reason).inc())
            # Inline dispatch may fail in storage, not in the queue. Preserve
            # its uncertain outcome and the existing domain error mapping.
            if historical_dispatch and not isinstance(exc, HISTORICAL_STORAGE_ERRORS):
                raise ApiError(
                    503, "AI_QUEUE_UNAVAILABLE", "AI queue dispatch could not be confirmed"
                ) from None
            raise
        finally:
            waiting_depth: int | None
            try:
                waiting_depth = ai_tasks.depth()
            except Exception:
                waiting_depth = None
            if waiting_depth is not None:
                safe_ai_metric(lambda: ai_queue_waiting_depth.set(waiting_depth))
            safe_ai_metric(
                lambda: ai_enqueue_latency.labels(provider=config.ai_model_provider).observe(
                    perf_counter() - started
                )
            )
        stored_run = repo.get_ai_run(run["id"])
        if stored_run is None:
            raise ApiError(
                500,
                "AI_RUN_PERSISTENCE_ERROR",
                "AI Run 저장 상태를 읽을 수 없습니다",
            )
        return stored_run

    def create_ai_analysis_run_sync(
        job_id: str,
        payload: AIAnalysisRunCreate,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        if not config.ai_analysis_enabled or ai_service is None or ai_tasks is None:
            raise ApiError(503, "AI_ANALYSIS_DISABLED", "AI 분석 기능이 비활성화되어 있습니다")
        check_source(job_id, payload)
        check_capabilities(payload)
        principal = getattr(request.state, "principal", None)
        created_by = str(getattr(principal, "subject", "anonymous"))
        try:
            run, created = ai_service.create_run(
                analysis_job_id=job_id,
                idempotency_key=payload.idempotency_key,
                candidate_limit=payload.candidate_limit,
                created_by=created_by,
                analysis_kind=payload.analysis_kind,
                language=payload.language,
                discovery_mode=payload.discovery_mode,
                baseline_mode=payload.baseline_mode,
                baseline_reference=payload.baseline_reference,
                allow_remote=payload.allow_remote,
                baseline_admission=baseline_admission(),
            )
        except AIAnalysisError as exc:
            message = str(exc)
            if message == "analysis job not found":
                raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다") from exc
            raise ApiError(409, "AI_RUN_NOT_ALLOWED", message) from exc
        if not created:
            response.status_code = 200
        historical_dispatch = payload.baseline_mode == "historical" and run["status"] == "QUEUED"
        if created or historical_dispatch:
            run = dispatch(run, historical_dispatch, ai_tasks, ai_service)
        repo.append_audit_event(
            "ai-run-create",
            run["id"],
            {
                "analysis_job_id": job_id,
                "created_by": created_by,
                "created": created,
                "status": run["status"],
            },
        )
        return _public_ai_run(run)

    return create_ai_analysis_run_sync
