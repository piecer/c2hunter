"""Candidate workflow commands and manual integrations. Locks belong to the app instance."""

from __future__ import annotations

import logging
import uuid
from _thread import LockType
from collections.abc import Callable
from typing import Any, Literal, Protocol

from .api_errors import ApiError
from .candidate_read import _candidate_target, _find_candidate, _public_candidate
from .integrations import IntegrationError, MispPublisher, ThreatIntelLookup
from .repository_ports import CandidateBulkOperations, CandidateOperations
from .schemas import (
    CandidateActionCreate,
    CandidateBulkOperationCreate,
    CandidateUpdate,
    CandidateVerdictCreate,
    MispExportCreate,
)

logger = logging.getLogger("c2hunter_controller.app")


class ManualEnrichment(Protocol):
    def __call__(
        self,
        job_id: str,
        candidate: dict[str, Any],
        *,
        origin: Literal["MANUAL"],
        settings_snapshot: dict[str, Any],
    ) -> dict[str, Any]: ...


def create_candidate_bulk_operation(
    repo: CandidateBulkOperations,
    payload: CandidateBulkOperationCreate,
    actor: Callable[[], str],
    *,
    timestamp: Callable[[], str],
) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    for candidate_id in payload.candidate_ids:
        # The batch appends a new verdict and returns item statuses only. It
        # neither checks a previous action nor publishes a workflow snapshot.
        found = _candidate_target(repo, candidate_id, workflow={})
        if found is None:
            results.append({"candidate_id": candidate_id, "status": "FAILED", "code": "NOT_FOUND"})
            continue
        job, candidate = found
        created_at = timestamp()
        decision = repo.save_candidate_decision(
            {
                "id": str(uuid.uuid4()),
                "candidate_id": candidate_id,
                "job_id": str(job["id"]),
                "candidate_ip": str(candidate["candidate_ip"]),
                "verdict": payload.command,
                "confidence": payload.confidence,
                "note": payload.note,
                "origin": "BULK_MANUAL",
                "created_by": actor(),
                "created_at": created_at,
            }
        )
        if payload.command == "CONFIRMED_C2":
            repo.save_candidate_action(
                {
                    "id": str(uuid.uuid4()),
                    "candidate_id": candidate_id,
                    "verdict_id": decision["id"],
                    "job_id": str(job["id"]),
                    "candidate_ip": str(candidate["candidate_ip"]),
                    "status": "PENDING",
                    "note": "일괄 CONFIRMED_C2 판정으로 후속 조치가 생성되었습니다",
                    "created_by": actor(),
                    "created_at": created_at,
                }
            )
        results.append({"candidate_id": candidate_id, "status": "SUCCEEDED"})
    succeeded = sum(item["status"] == "SUCCEEDED" for item in results)
    return {
        "status": "COMPLETED" if succeeded == len(results) else "PARTIAL",
        "total": len(results),
        "succeeded": succeeded,
        "failed": len(results) - succeeded,
        "results": results,
    }


def get_global_candidate(repo: CandidateOperations, candidate_id: str) -> dict[str, Any]:
    found = _find_candidate(repo, candidate_id)
    if found is None:
        raise ApiError(404, "CANDIDATE_NOT_FOUND", "후보를 찾을 수 없습니다")
    job, candidate = found
    if "traffic_buckets" not in candidate:
        job = repo.get_job(str(job["id"])) or job
    return _public_candidate(candidate, job, include_traffic=True)


def update_candidate(
    repo: CandidateOperations, candidate_id: str, payload: CandidateUpdate
) -> dict[str, Any]:
    found = repo.get_candidate(candidate_id)
    if found is not None:
        job_id, _ = found
        job = repo.get_job_summary(job_id)
        updates: dict[str, Any] = {}
        if payload.score_adjustment is not None:
            updates["score_adjustment"] = payload.score_adjustment
        if payload.exclude_reason is not None:
            updates["exclude_reason"] = payload.exclude_reason
        updated = repo.update_candidate(candidate_id, updates)
        if updated is not None and job is not None:
            return _public_candidate(updated, job)
    raise ApiError(404, "CANDIDATE_NOT_FOUND", "후보를 찾을 수 없습니다")


def create_candidate_verdict(
    repo: CandidateOperations,
    candidate_id: str,
    payload: CandidateVerdictCreate,
    actor: Callable[[], str],
    *,
    timestamp: Callable[[], str],
    candidate_action_lock: LockType,
) -> dict[str, Any]:
    found = _find_candidate(repo, candidate_id)
    if found is None:
        raise ApiError(404, "CANDIDATE_NOT_FOUND", "후보를 찾을 수 없습니다")
    job, candidate = found
    decision = {
        "id": str(uuid.uuid4()),
        "candidate_id": candidate_id,
        "job_id": str(job["id"]),
        "candidate_ip": str(candidate["candidate_ip"]),
        **payload.model_dump(),
        "created_by": actor(),
        "created_at": timestamp(),
    }
    with candidate_action_lock:
        repo.save_candidate_decision(decision)
        if payload.verdict == "CONFIRMED_C2":
            repo.save_candidate_action(
                {
                    "id": str(uuid.uuid4()),
                    "candidate_id": candidate_id,
                    "verdict_id": decision["id"],
                    "job_id": str(job["id"]),
                    "candidate_ip": str(candidate["candidate_ip"]),
                    "status": "PENDING",
                    "note": "CONFIRMED_C2 판정으로 후속 조치가 생성되었습니다",
                    "created_by": actor(),
                    "created_at": decision["created_at"],
                }
            )
    refreshed = _find_candidate(repo, candidate_id)
    if refreshed is None:
        raise ApiError(409, "CANDIDATE_UPDATE_CONFLICT", "후보 판정을 저장하지 못했습니다")
    return _public_candidate(refreshed[1], job, include_traffic=True)


def create_candidate_action(
    repo: CandidateOperations,
    candidate_id: str,
    payload: CandidateActionCreate,
    actor: Callable[[], str],
    *,
    timestamp: Callable[[], str],
    candidate_action_lock: LockType,
) -> dict[str, Any]:
    with candidate_action_lock:
        found = _find_candidate(repo, candidate_id)
        if found is None:
            raise ApiError(404, "CANDIDATE_NOT_FOUND", "후보를 찾을 수 없습니다")
        job, candidate = found
        current_verdict = candidate.get("current_verdict")
        if (
            not isinstance(current_verdict, dict)
            or current_verdict.get("verdict") != "CONFIRMED_C2"
        ):
            raise ApiError(
                409,
                "CANDIDATE_NOT_CONFIRMED",
                "CONFIRMED_C2 판정 후에만 대응 조치 상태를 변경할 수 있습니다",
            )
        current_action = candidate.get("current_action")
        if isinstance(current_action, dict) and current_action.get("status") == "COMPLETED":
            raise ApiError(409, "CANDIDATE_ACTION_COMPLETED", "이미 완료된 대응 조치입니다")
        if isinstance(current_action, dict) and current_action.get("status") == payload.status:
            raise ApiError(409, "CANDIDATE_ACTION_UNCHANGED", "현재 조치 상태와 동일합니다")
        created_at = timestamp()
        action = {
            "id": str(uuid.uuid4()),
            "candidate_id": candidate_id,
            "verdict_id": str(current_verdict["id"]),
            "job_id": str(job["id"]),
            "candidate_ip": str(candidate["candidate_ip"]),
            **payload.model_dump(),
            "created_by": actor(),
            "created_at": created_at,
            "completed_at": created_at if payload.status == "COMPLETED" else None,
        }
        repo.save_candidate_action(action)
        refreshed = _find_candidate(repo, candidate_id)
        if refreshed is None:
            raise ApiError(409, "CANDIDATE_UPDATE_CONFLICT", "조치 상태를 저장하지 못했습니다")
        return _public_candidate(refreshed[1], job, include_traffic=True)


def lookup_candidate_threat_intelligence(
    repo: CandidateOperations,
    candidate_id: str,
    *,
    integration_settings: Callable[[], dict[str, Any]],
    threat_intel_for: Callable[[dict[str, Any]], ThreatIntelLookup | None],
    misp_for: Callable[[dict[str, Any]], MispPublisher | None],
    enrich_candidate: ManualEnrichment,
) -> dict[str, Any]:
    policy = integration_settings()
    if threat_intel_for(policy) is None and misp_for(policy) is None:
        raise ApiError(
            503,
            "THREAT_INTELLIGENCE_NOT_CONFIGURED",
            "VirusTotal, AbuseIPDB 또는 MISP 연동이 설정되지 않았습니다",
        )
    found = _find_candidate(repo, candidate_id)
    if found is None:
        raise ApiError(404, "CANDIDATE_NOT_FOUND", "후보를 찾을 수 없습니다")
    job, candidate = found
    return enrich_candidate(str(job["id"]), candidate, origin="MANUAL", settings_snapshot=policy)


def export_candidate_to_misp(
    repo: CandidateOperations,
    candidate_id: str,
    payload: MispExportCreate,
    actor: Callable[[], str],
    *,
    timestamp: Callable[[], str],
    misp_export_lock: LockType,
    integration_settings: Callable[[], dict[str, Any]],
    misp_for: Callable[[dict[str, Any]], MispPublisher | None],
    run_misp_export: Callable[[MispPublisher, str, str, str], dict[str, Any]],
) -> dict[str, Any]:
    policy = integration_settings()
    publisher = misp_for(policy)
    if publisher is None:
        raise ApiError(503, "MISP_NOT_CONFIGURED", "MISP URL과 API 키가 설정되지 않았습니다")
    event_id = payload.event_id or str(policy.get("management_event_id", ""))
    if not event_id:
        raise ApiError(422, "MISP_EVENT_REQUIRED", "MISP Event ID가 필요합니다")
    with misp_export_lock:
        found = _find_candidate(repo, candidate_id)
        if found is None:
            raise ApiError(404, "CANDIDATE_NOT_FOUND", "후보를 찾을 수 없습니다")
        job, candidate = found
        current_verdict = candidate.get("current_verdict")
        if (
            not isinstance(current_verdict, dict)
            or current_verdict.get("verdict") != "CONFIRMED_C2"
        ):
            raise ApiError(
                409,
                "CANDIDATE_NOT_CONFIRMED",
                "CONFIRMED_C2 판정 후에만 MISP로 전송할 수 있습니다",
            )
        exports = [item for item in candidate.get("misp_exports", []) if isinstance(item, dict)]
        duplicate = next(
            (
                item
                for item in exports
                if item.get("event_id") == event_id and item.get("status") == "EXPORTED"
            ),
            None,
        )
        if duplicate is not None:
            return {**duplicate, "status": "ALREADY_EXPORTED"}
        exported_at = timestamp()
        base_record = {
            "id": str(uuid.uuid4()),
            "candidate_id": candidate_id,
            "job_id": str(job["id"]),
            "event_id": event_id,
            "candidate_ip": str(candidate["candidate_ip"]),
            "attribute_type": "ip-src",
            "idempotency_key": f"{candidate_id}:{event_id}",
            "comment": payload.comment,
            "created_by": actor(),
            "created_at": exported_at,
        }
        try:
            external = run_misp_export(
                publisher,
                event_id,
                str(candidate["candidate_ip"]),
                payload.comment,
            )
        except IntegrationError as exc:
            logger.exception(
                "MISP export failed candidate_id=%s candidate_ip=%s event_id=%s "
                "provider=%s http_status=%s",
                candidate_id,
                candidate["candidate_ip"],
                event_id,
                exc.provider,
                exc.http_status,
            )
            failed = {**base_record, "status": "FAILED", "error": exc.message}
            repo.save_candidate_misp_action(failed)
            raise ApiError(502, "MISP_EXPORT_FAILED", exc.message) from exc
        exported = {**base_record, **external, "status": "EXPORTED"}
        repo.save_candidate_misp_action(exported)
        return exported


def delete_candidate(repo: CandidateOperations, candidate_id: str) -> dict[str, Any]:
    deleted = repo.delete_candidate(candidate_id)
    if not deleted:
        raise ApiError(404, "CANDIDATE_NOT_FOUND", "후보를 찾을 수 없습니다")
    return {"deleted": True, "candidate_id": candidate_id}
