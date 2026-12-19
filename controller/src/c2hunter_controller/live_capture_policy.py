"""Determine participants and reject incompatible capture filters."""

from __future__ import annotations

from typing import Any

from . import repository_ports as ports
from .api_errors import ApiError
from .capture_limits import allocate_sensor_limit
from .schemas import AnalysisJobCreate

LIVE_CAPTURE_DELIVERY_WARNING = (
    "LIVE_CAPTURE_DELIVERY_UNCONFIRMED: "
    "Sensor 전달 완료 증거가 없어 수집 완결성을 확인할 수 없습니다."
)
LIVE_CAPTURE_PARTIAL_WARNING = (
    "LIVE_CAPTURE_DELIVERY_PARTIAL: 수집 범위 일부가 빠졌거나 전달 검증을 완료하지 못했습니다."
)


def attach_live_capture_delivery(
    job: dict[str, Any], delivery: dict[str, Any] | None = None
) -> None:
    """Qualify a fresh LIVE snapshot without inventing legacy delivery evidence."""
    if job.get("mode") != "LIVE":
        return
    if delivery is not None and delivery.get("revision") is not None:
        job["capture_delivery"] = delivery
        if delivery["status"] != "COMPLETE":
            job["capture_incomplete"] = True
            attach_delivery_warning(job)
        return
    if delivery is not None:
        job["capture_sensor_coverage"] = delivery["sensors"]
    job["capture_delivery"] = {
        "version": "capture-delivery-v1",
        "scope": "FLOW_DATASET",
        "status": "UNCONFIRMED",
        "reason": "TERMINAL_RECEIPT_UNAVAILABLE",
        "dataset_id": delivery["dataset_id"] if delivery is not None else job["dataset_id"],
    }
    job["capture_incomplete"] = True
    attach_delivery_warning(job)


def attach_delivery_warning(job: dict[str, Any]) -> None:
    """Retain this dataset warning without copying unrelated attempt warnings."""
    status = job.get("capture_delivery", {}).get("status")
    if status not in {"PARTIAL", "UNCONFIRMED"}:
        return
    warning = LIVE_CAPTURE_PARTIAL_WARNING if status == "PARTIAL" else LIVE_CAPTURE_DELIVERY_WARNING
    warnings = job.setdefault("warnings", [])
    if warning not in warnings:
        warnings.append(warning)


def capture_participant_sensor_ids(job: dict[str, Any]) -> set[str]:
    capture = job.get("capture", {})
    sensor_ids = sorted({str(value) for value in job.get("sensor_ids", [])})
    participants: set[str] = set()
    for candidate_sensor_id in sensor_ids:
        max_packets = allocate_sensor_limit(
            capture.get("max_packets"), sensor_ids, candidate_sensor_id
        )
        max_bytes = allocate_sensor_limit(capture.get("max_bytes"), sensor_ids, candidate_sensor_id)
        if max_packets == 0 or max_bytes == 0:
            continue
        participants.add(candidate_sensor_id)
    return participants


def normalized_capture_bpf(value: object) -> str:
    normalized = str(value or "").strip().lower()
    normalized = normalized.replace("(", " ( ").replace(")", " ) ")
    return " ".join(normalized.split())


def ensure_live_capture_bpf_compatible(
    repo: ports.ActiveCaptures, payload: AnalysisJobCreate
) -> None:
    from .jobs import JobState

    if payload.mode != "LIVE" or payload.flow_records:
        return
    requested_filter = normalized_capture_bpf(payload.capture.bpf_filter)
    requested_sensors = set(payload.sensor_ids)
    conflicts: list[dict[str, Any]] = []
    for active_job in repo.list_active_live_jobs():
        if active_job.get("status") != JobState.CAPTURING:
            continue
        if active_job.get("idempotency_key") == payload.idempotency_key:
            continue
        shared_sensors = sorted(requested_sensors & set(active_job.get("sensor_ids", [])))
        if not shared_sensors:
            continue
        active_filter = normalized_capture_bpf(active_job.get("capture", {}).get("bpf_filter", ""))
        if active_filter == requested_filter:
            continue
        conflicts.append(
            {
                "job_id": str(active_job["id"]),
                "sensor_ids": shared_sensors,
                "bpf_filter": active_filter,
            }
        )
    if conflicts:
        raise ApiError(
            409,
            "CAPTURE_BPF_CONFLICT",
            "같은 Sensor에서 동시에 실행되는 LIVE 분석은 동일한 BPF filter가 필요합니다",
            {"requested_bpf_filter": requested_filter, "conflicts": conflicts},
        )
