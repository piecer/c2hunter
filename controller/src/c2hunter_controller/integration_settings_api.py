"""Settings reads and serialized prepare, compare-and-set, publish updates."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Request

from . import repository_ports as ports
from .api_errors import ApiError
from .candidate_enrichment_runtime import CandidateEnrichmentRuntime
from .schemas import IntegrationSettingsUpdate


def settings_read_router(integration_settings: Callable[[], dict[str, Any]]) -> APIRouter:
    app = APIRouter()

    @app.get("/api/v1/integration-settings")
    def get_integration_settings() -> dict[str, Any]:
        return integration_settings()

    return app


def settings_write_router(
    repo: ports.IntegrationSettingsStore,
    integration_settings: Callable[[], dict[str, Any]],
    enrichment_runtime: CandidateEnrichmentRuntime,
    request_actor: Callable[[Request], str],
    *,
    timestamp: Callable[[], str],
) -> APIRouter:
    app = APIRouter()

    @app.put("/api/v1/integration-settings")
    def update_integration_settings(
        payload: IntegrationSettingsUpdate, request: Request
    ) -> dict[str, Any]:
        def persist() -> dict[str, Any]:
            previous = integration_settings()
            public_settings = payload.model_dump(exclude={"expected_version"})
            if public_settings["threat_intel_request_delay_seconds"] is None:
                public_settings["threat_intel_request_delay_seconds"] = previous[
                    "threat_intel_request_delay_seconds"
                ]
            updated = {
                **public_settings,
                "version": payload.expected_version + 1,
                "updated_by": request_actor(request),
                "updated_at": timestamp(),
            }
            stored, status = repo.save_integration_settings(updated, payload.expected_version)
            if status == "CONFLICT":
                raise ApiError(
                    409,
                    "INTEGRATION_SETTINGS_VERSION_CONFLICT",
                    "외부 연동 설정이 다른 관리자에 의해 변경되었습니다",
                    {"current_version": int((stored or {}).get("version", 0))},
                )
            if stored is None:
                raise ApiError(500, "INTEGRATION_SETTINGS_SAVE_FAILED", "외부 연동 설정 저장 실패")
            return stored

        return enrichment_runtime.configure(
            workers=payload.candidate_auto_enrichment_workers,
            queue_capacity=payload.candidate_auto_enrichment_queue_capacity,
            persist=persist,
        )

    return app
