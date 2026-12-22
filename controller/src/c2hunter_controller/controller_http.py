"""Install existing request security, telemetry and error handling on the parent app."""

from __future__ import annotations

import uuid
from typing import Any, cast

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from prometheus_client import Counter, Histogram

from .api_errors import ApiError
from .config import Settings
from .security import (
    FixedWindowRateLimiter,
    Role,
    SecurityError,
    TokenAuthenticator,
    is_enrollment_claim,
    require_role,
    required_role,
    trusted_client_ip,
)


def _request_id(request: Request) -> str:
    return str(getattr(request.state, "request_id", ""))


def _error(
    request: Request, status: int, code: str, message: str, details: Any = None
) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={
            "error": {
                "code": code,
                "message": message,
                "details": details,
                "request_id": _request_id(request),
            }
        },
    )


def _review_path(path: str) -> bool:
    return (
        path.endswith("/discovery-queue")
        and path.startswith("/api/v1/analysis-jobs/")
        and path.count("/") == 5
    )


def _metrics_path(path: str) -> str:
    if _review_path(path):
        return "/api/v1/analysis-jobs/{job_id}/discovery-queue"
    if _claim_path(path):
        return "/api/v1/sensor-enrollments/{token}/claim"
    return path


def _claim_path(path: str) -> bool:
    return path.startswith("/api/v1/sensor-enrollments/") and path.endswith("/claim")


def _require_auth(path: str, baseline_page: bool, config: Settings) -> None:
    if config.api_auth_required:
        return
    if _review_path(path):
        raise SecurityError(403, "REVIEW_AUTH_REQUIRED", "인증이 필요합니다")
    if path.startswith("/api/v1/historical-baselines/") or baseline_page:
        raise SecurityError(403, "BASELINE_AUTH_REQUIRED", "인증이 필요합니다")


def _limit_creation(
    path: str, subject: str, limiter: FixedWindowRateLimiter, config: Settings
) -> None:
    if _review_path(path):
        limiter.check("manual-review", subject, config.analysis_job_rate_limit)
    if path in {"/api/v1/analysis-jobs", "/api/v1/pcap-analysis-jobs", "/api/v1/pcap-exports"}:
        limiter.check("analysis-job", subject, config.analysis_job_rate_limit)


def install_http_boundary(
    app: FastAPI,
    config: Settings,
    authenticator: TokenAuthenticator,
    rate_limiter: FixedWindowRateLimiter,
    requests: Counter,
    latency: Histogram,
) -> None:
    from ._baseline_storage import BaselineStorageError
    from .ai_investigation_http import investigation_path
    from .historical_ai import HistoricalAIError
    from .historical_ai_access import HistoricalAccessDenied, public_ai_access
    from .historical_ai_storage import HistoricalStorageError

    @app.middleware("http")
    async def security(request: Request, call_next: Any) -> Response:
        path = request.url.path
        parts = path.strip("/").split("/")
        baseline_page = (
            request.method == "GET"
            and len(parts) == 5
            and parts[:3] == ["api", "v1", "ai-runs"]
            and parts[4] in {"baseline-comparisons", "baseline-sources"}
        )
        peer_ip = request.client.host if request.client is not None else "unknown"
        client_key = trusted_client_ip(
            peer_ip,
            request.headers.get("x-forwarded-for"),
            config.trusted_proxy_networks,
        )
        try:
            _require_auth(path, baseline_page, config)
            if request.method == "POST" and path == "/api/v1/auth/dev-login":
                rate_limiter.check("dev-login", client_key, config.dev_login_rate_limit)
            if is_enrollment_claim(request.method, path):
                rate_limiter.check(
                    "enrollment-claim", client_key, config.enrollment_claim_rate_limit
                )
            investigation_request = investigation_path(path)
            minimum_role = (
                Role.ANALYST
                if baseline_page or investigation_request
                else required_role(request.method, path)
            )
            if (config.api_auth_required or investigation_request) and minimum_role is not None:
                if getattr(request.state, "account_boundary_verified", False):
                    principal = getattr(request.state, "principal", None)
                    if principal is None:
                        return cast(Response, await call_next(request))
                else:
                    principal = authenticator.authenticate(request.headers.get("authorization"))
                if not getattr(request.state, "account_boundary_verified", False):
                    require_role(principal, minimum_role)
                request.state.principal = principal
                if request.method == "POST":
                    _limit_creation(path, principal.subject, rate_limiter, config)
        except SecurityError as exc:
            response = _error(request, exc.status, exc.code, exc.message)
            if exc.retry_after is not None:
                response.headers["retry-after"] = str(exc.retry_after)
            return response
        public_principal = getattr(request.state, "principal", None)
        compact_runs = request.method == "GET" and (
            (len(parts) == 4 and parts[:3] == ["api", "v1", "ai-runs"])
            or (
                len(parts) == 5
                and parts[:3] == ["api", "v1", "analysis-jobs"]
                and parts[4] == "ai-runs"
            )
        )
        with public_ai_access(getattr(public_principal, "role", None), compact_runs=compact_runs):
            return cast(Response, await call_next(request))

    @app.middleware("http")
    async def observability(request: Request, call_next: Any) -> Response:
        request.state.request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        if investigation_path(request.url.path):
            request.state.request_id = request.state.request_id[:200]
        metric_path = _metrics_path(request.url.path)
        with latency.labels(metric_path).time():
            response = await call_next(request)
        requests.labels(request.method, metric_path, str(response.status_code)).inc()
        response.headers["x-request-id"] = request.state.request_id
        return cast(Response, response)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        if any(
            item.get("type") == "missing"
            and tuple(item.get("loc", ())) == ("header", "X-Sensor-Token")
            for item in exc.errors()
        ):
            return _error(request, 401, "SENSOR_TOKEN_REQUIRED", "X-Sensor-Token 헤더가 필요합니다")
        safe_errors = []
        for item in exc.errors():
            safe = {k: v for k, v in item.items() if k not in {"input", "ctx"}}
            if "ctx" in item:
                safe["context"] = {key: str(value) for key, value in item["ctx"].items()}
            safe_errors.append(safe)
        return _error(request, 422, "VALIDATION_ERROR", "요청 값이 유효하지 않습니다", safe_errors)

    @app.exception_handler(ApiError)
    async def api_error(request: Request, exc: ApiError) -> JSONResponse:
        response = _error(request, exc.status, exc.code, exc.message, exc.details)
        response.headers.update(exc.headers)
        return response

    from .pcap_attack_guidance_schema import GuidanceError

    @app.exception_handler(GuidanceError)
    async def guidance_error(request: Request, exc: GuidanceError) -> JSONResponse:
        return _error(request, 500, "INVALID_PCAP_GUIDANCE", "Stored PCAP guidance is invalid")

    @app.exception_handler(HistoricalAccessDenied)
    async def historical_access_error(
        request: Request, exc: HistoricalAccessDenied
    ) -> JSONResponse:
        return _error(request, exc.status_code, exc.code, exc.message)

    @app.exception_handler(BaselineStorageError)
    @app.exception_handler(HistoricalStorageError)
    @app.exception_handler(HistoricalAIError)
    async def historical_storage_error(request: Request, exc: Exception) -> JSONResponse:
        from .historical_ai_http import transport_error

        error = transport_error(exc)
        return _error(request, error.status, error.code, error.message)
