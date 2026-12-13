"""Global candidate HTTP operations in their original registration groups."""

from __future__ import annotations

from _thread import LockType
from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Query, Request

from . import candidate_query as queries
from . import candidate_workflow_service as workflow
from .integrations import MispPublisher, ThreatIntelLookup
from .repository_ports import CandidateBulkOperations, CandidateListReader, CandidateOperations
from .schemas import (
    CandidateActionCreate,
    CandidateBulkOperationCreate,
    CandidateUpdate,
    CandidateVerdictCreate,
    MispExportCreate,
)


def candidate_list_router(repo: CandidateListReader) -> APIRouter:
    router = APIRouter()

    @router.get("/api/v1/candidates")
    def list_all_candidates(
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
        return queries.list_candidates(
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

    return router


def candidate_bulk_router(
    repo: CandidateBulkOperations,
    *,
    request_actor: Callable[[Request], str],
    timestamp: Callable[[], str],
) -> APIRouter:
    router = APIRouter()

    @router.post("/api/v1/candidate-bulk-operations")
    def create_candidate_bulk_operation(
        payload: CandidateBulkOperationCreate, request: Request
    ) -> dict[str, Any]:
        return workflow.create_candidate_bulk_operation(
            repo, payload, lambda: request_actor(request), timestamp=timestamp
        )

    return router


def candidate_router(
    repo: CandidateOperations,
    *,
    request_actor: Callable[[Request], str],
    timestamp: Callable[[], str],
    candidate_action_lock: LockType,
    misp_export_lock: LockType,
    integration_settings: Callable[[], dict[str, Any]],
    threat_intel_for: Callable[[dict[str, Any]], ThreatIntelLookup | None],
    misp_for: Callable[[dict[str, Any]], MispPublisher | None],
    run_misp_export: Callable[[MispPublisher, str, str, str], dict[str, Any]],
    enrich_candidate: workflow.ManualEnrichment,
) -> APIRouter:
    router = APIRouter()

    @router.get("/api/v1/candidates/{candidate_id}")
    def get_global_candidate(candidate_id: str) -> dict[str, Any]:
        return workflow.get_global_candidate(repo, candidate_id)

    @router.patch("/api/v1/candidates/{candidate_id}")
    def update_candidate(candidate_id: str, payload: CandidateUpdate) -> dict[str, Any]:
        """Update a candidate's metadata (score adjustment or exclusion)."""
        return workflow.update_candidate(repo, candidate_id, payload)

    @router.post("/api/v1/candidates/{candidate_id}/verdicts")
    def create_candidate_verdict(
        candidate_id: str, payload: CandidateVerdictCreate, request: Request
    ) -> dict[str, Any]:
        return workflow.create_candidate_verdict(
            repo,
            candidate_id,
            payload,
            lambda: request_actor(request),
            timestamp=timestamp,
            candidate_action_lock=candidate_action_lock,
        )

    @router.post("/api/v1/candidates/{candidate_id}/actions")
    def create_candidate_action(
        candidate_id: str, payload: CandidateActionCreate, request: Request
    ) -> dict[str, Any]:
        return workflow.create_candidate_action(
            repo,
            candidate_id,
            payload,
            lambda: request_actor(request),
            timestamp=timestamp,
            candidate_action_lock=candidate_action_lock,
        )

    @router.post("/api/v1/candidates/{candidate_id}/threat-intelligence/lookups")
    def lookup_candidate_threat_intelligence(candidate_id: str) -> dict[str, Any]:
        return workflow.lookup_candidate_threat_intelligence(
            repo,
            candidate_id,
            integration_settings=integration_settings,
            threat_intel_for=threat_intel_for,
            misp_for=misp_for,
            enrich_candidate=enrich_candidate,
        )

    @router.post("/api/v1/candidates/{candidate_id}/misp-exports")
    def export_candidate_to_misp(
        candidate_id: str, payload: MispExportCreate, request: Request
    ) -> dict[str, Any]:
        return workflow.export_candidate_to_misp(
            repo,
            candidate_id,
            payload,
            lambda: request_actor(request),
            timestamp=timestamp,
            misp_export_lock=misp_export_lock,
            integration_settings=integration_settings,
            misp_for=misp_for,
            run_misp_export=run_misp_export,
        )

    @router.delete("/api/v1/candidates/{candidate_id}")
    def delete_candidate(candidate_id: str) -> dict[str, Any]:
        """Delete a candidate by ID."""
        return workflow.delete_candidate(repo, candidate_id)

    return router
