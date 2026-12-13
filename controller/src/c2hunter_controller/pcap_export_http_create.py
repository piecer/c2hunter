"""PCAP export intent, idempotent replay and source admission."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta
from threading import BoundedSemaphore
from time import perf_counter
from typing import Any, Protocol, cast

from fastapi import Response

from .api_errors import ApiError
from .config import Settings
from .jobs import JobState
from .pcap_export_http_access import storage_error
from .pcap_export_http_sync import SyncExecution
from .pcap_export_queue import (
    ExportPrincipalLimitError,
    ExportQueueFullError,
    ExportQueueStorageError,
    ExportSourceChangedError,
    PcapExportQueue,
)
from .pcap_export_service import (
    build_async_job,
    choose_execution_mode,
    public_job,
    request_fingerprint,
)
from .repositories import ArtifactStorageError
from .repository_ports import CandidateLookup, JobSummary
from .schemas import PcapExportCreate


class ExportSourceReader(JobSummary, CandidateLookup, Protocol):
    def snapshot_pcap_export_source(
        self,
        job_id: str,
        canonical_request: dict[str, Any],
        effective_limits: dict[str, int],
    ) -> dict[str, Any] | None: ...


def _resolve_key(idempotency_header: str | None, payload: PcapExportCreate) -> str | None:
    if idempotency_header is not None and len(idempotency_header) > 128:
        raise ApiError(422, "VALIDATION_ERROR", "Idempotency-Key must not exceed 128 characters")
    if (
        idempotency_header is not None
        and payload.idempotency_key is not None
        and idempotency_header != payload.idempotency_key
    ):
        raise ApiError(
            422,
            "PCAP_EXPORT_IDEMPOTENCY_KEY_CONFLICT",
            "header and body idempotency keys conflict",
        )
    return idempotency_header or payload.idempotency_key


def _find_replay(
    queue: PcapExportQueue, principal_scope: str, key: str, intent_fingerprint: str
) -> dict[str, Any] | None:
    try:
        return queue.find_idempotent(principal_scope, key, intent_fingerprint)
    except ValueError as exc:
        raise ApiError(
            422,
            "PCAP_EXPORT_IDEMPOTENCY_CONFLICT",
            "Idempotency-Key was already used for a different export request",
        ) from exc
    except ExportQueueStorageError as exc:
        raise storage_error() from exc


def _validate_source(
    repo: ExportSourceReader,
    payload: PcapExportCreate,
    request_started: float,
    observe_pcap_export_stage: Callable[[str, float], None],
) -> None:
    try:
        job = repo.get_job_summary(payload.job_id)
    except (ArtifactStorageError, ExportQueueStorageError) as exc:
        raise storage_error() from exc
    if job is None:
        observe_pcap_export_stage("total", perf_counter() - request_started)
        raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
    if job.get("mode") == "LIVE" and job.get("status") != JobState.COMPLETED:
        raise ApiError(
            409, "PCAP_SOURCE_NOT_FINAL", "LIVE analysis must be completed before PCAP export"
        )
    if payload.candidate_id:
        try:
            candidate = repo.get_candidate(payload.candidate_id)
        except (ArtifactStorageError, ExportQueueStorageError) as exc:
            raise storage_error() from exc
        if candidate is None or candidate[0] != payload.job_id:
            raise ApiError(404, "CANDIDATE_NOT_FOUND", "후보를 찾을 수 없습니다")


def _snapshot(
    repo: ExportSourceReader,
    payload: PcapExportCreate,
    canonical_request: dict[str, Any],
    limits: dict[str, int],
) -> dict[str, Any]:
    try:
        snapshot = repo.snapshot_pcap_export_source(payload.job_id, canonical_request, limits)
    except ValueError as exc:
        message = (
            "retained raw packet is not valid hexadecimal data"
            if "non-hexadecimal number found" in str(exc)
            else "retained PCAP metadata is invalid"
        )
        raise ApiError(409, "PCAP_SOURCE_INTEGRITY_ERROR", message) from exc
    except (ArtifactStorageError, ExportQueueStorageError) as exc:
        raise storage_error() from exc
    if snapshot is None:
        raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
    return snapshot


def _enqueue_async(
    queue: PcapExportQueue, config: Settings, queued: dict[str, Any]
) -> dict[str, Any]:
    try:
        stored, _ = queue.enqueue(
            queued,
            capacity=config.pcap_export_queue_capacity,
            per_principal_limit=config.pcap_export_per_principal_active_limit,
        )
    except ValueError as exc:
        raise ApiError(
            409,
            "PCAP_EXPORT_IDEMPOTENCY_CONFLICT",
            "Idempotency-Key was already used for a different export request",
        ) from exc
    except (ExportQueueFullError, ExportPrincipalLimitError) as exc:
        raise ApiError(
            429,
            "PCAP_EXPORT_QUEUE_FULL",
            "PCAP export queue capacity is full",
            headers={"Retry-After": "1"},
        ) from exc
    except ExportSourceChangedError as exc:
        raise ApiError(
            409,
            "PCAP_SOURCE_GENERATION_CHANGED",
            "PCAP export source changed before admission",
        ) from exc
    except ExportQueueStorageError as exc:
        raise storage_error() from exc
    return stored


def _async_response(stored: dict[str, Any], response: Response) -> dict[str, Any]:
    status = 202 if stored["status"] in {"QUEUED", "RUNNING"} else 200
    response.status_code = status
    response.headers["Location"] = str(stored["status_url"])
    if status == 202:
        response.headers["Retry-After"] = "1"
    return public_job(stored)


def _enqueue_sync(
    queue: PcapExportQueue,
    config: Settings,
    sync_job: dict[str, Any],
    idempotency_key: str | None,
    clock: Callable[[], datetime],
) -> tuple[dict[str, Any], bool]:
    now = clock()
    sync_job.update(
        status="RUNNING",
        execution_mode="SYNC",
        attempt=1,
        max_attempts=1,
        started_at=now.isoformat(),
        updated_at=now.isoformat(),
        lease_token=f"sync:{sync_job['id']}",
        lease_expires_at=(
            now + timedelta(seconds=config.pcap_export_job_timeout_seconds)
        ).isoformat(),
    )
    if idempotency_key is None:
        sync_job["coalesce_fingerprint"] = f"unkeyed:{sync_job['id']}"
    try:
        return queue.enqueue(
            sync_job,
            capacity=config.pcap_export_queue_capacity + config.pcap_export_max_concurrent,
            per_principal_limit=(
                config.pcap_export_per_principal_active_limit + config.pcap_export_max_concurrent
            ),
        )
    except ValueError as exc:
        raise ApiError(
            422,
            "PCAP_EXPORT_IDEMPOTENCY_CONFLICT",
            "Idempotency-Key was already used for a different export request",
        ) from exc
    except ExportSourceChangedError as exc:
        raise ApiError(
            409,
            "PCAP_SOURCE_GENERATION_CHANGED",
            "PCAP export source changed before admission",
        ) from exc


def create_export(
    repo: ExportSourceReader,
    config: Settings,
    queue: PcapExportQueue,
    payload: PcapExportCreate,
    response: Response,
    *,
    idempotency_header: str | None,
    actor: Callable[[], str],
    clock: Callable[[], datetime],
    slots: BoundedSemaphore,
    sync: SyncExecution,
) -> dict[str, Any]:
    request_started = perf_counter()
    idempotency_key = _resolve_key(idempotency_header, payload)
    canonical_request = payload.model_dump(
        mode="json", exclude_none=True, exclude={"idempotency_key"}
    )
    limits = {
        "source_scan_max_bytes": cast(int, config.pcap_export_scan_max_bytes),
        "source_scan_max_packets": cast(int, config.pcap_export_scan_max_packets),
        "output_max_bytes": cast(int, config.pcap_export_max_bytes),
    }
    principal_scope = actor()
    intent_fingerprint = request_fingerprint(
        principal_scope=principal_scope,
        requested_job_id=payload.job_id,
        candidate_id=payload.candidate_id,
        canonical_request=canonical_request,
        effective_limits=limits,
    )
    if idempotency_key is not None:
        replay = _find_replay(queue, principal_scope, idempotency_key, intent_fingerprint)
        if replay is not None:
            if replay.get("execution_mode") == "SYNC":
                return sync.await_sync(queue, replay, response)
            return _async_response(replay, response)
    _validate_source(repo, payload, request_started, sync.observe_stage)
    snapshot = _snapshot(repo, payload, canonical_request, limits)
    mode = choose_execution_mode(
        config,
        source_bytes=snapshot.get("source_total_bytes"),
        packet_count=snapshot.get("source_packet_count"),
    )

    def build_job() -> dict[str, Any]:
        return build_async_job(
            settings=config,
            principal_scope=principal_scope,
            requested_job_id=payload.job_id,
            snapshot=snapshot,
            candidate_id=payload.candidate_id,
            idempotency_key=idempotency_key,
        )

    if mode == "ASYNC":
        return _async_response(_enqueue_async(queue, config, build_job()), response)

    # The unkeyed Stage 3-7 contract rejects without allocating an export ID,
    # lifecycle row, artifact, or opening any source blob. Keyed requests may
    # block because they have replay semantics.
    if not slots.acquire(blocking=idempotency_key is not None):
        raise ApiError(
            429,
            "PCAP_EXPORT_BUSY",
            "PCAP export capacity is busy; retry after an active export completes",
        )
    slot_owned = True
    try:
        stored, created = _enqueue_sync(queue, config, build_job(), idempotency_key, clock)
        if not created:
            slots.release()
            slot_owned = False
            return sync.await_sync(queue, stored, response)
        return sync.execute(queue, payload, stored, snapshot, principal_scope)
    finally:
        if slot_owned:
            slots.release()
