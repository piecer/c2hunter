"""Determine participants and reject incompatible capture filters."""

from __future__ import annotations

from typing import Any

from . import repository_ports as ports
from .api_errors import ApiError
from .capture_limits import allocate_sensor_limit
from .schemas import AnalysisJobCreate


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
