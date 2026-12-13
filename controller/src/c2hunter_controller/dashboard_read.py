"""Dashboard aggregation over repository read snapshots, without HTTP setup."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from .candidate_read import (
    _candidate_workflow_counts,
    _candidate_workflow_index,
    _candidate_workflow_status,
    _public_candidate,
    _with_candidate_workflow,
)

if TYPE_CHECKING:
    from .repository_ports import DashboardReader


def _utc_datetime(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _dashboard_candidates(
    repo: DashboardReader, jobs: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], int]:
    jobs_by_id = {str(job["id"]): job for job in jobs}
    workflow = _candidate_workflow_index(repo)
    candidates = [
        _public_candidate(_with_candidate_workflow(candidate, workflow), job)
        for job_id, candidate_set in repo.list_candidate_sets().items()
        if (job := jobs_by_id.get(job_id)) is not None
        for candidate in candidate_set
        if not candidate.get("excluded", False)
    ]
    threat_candidates = [
        candidate
        for candidate in candidates
        if candidate.get("candidate_kind", "C2") != "COMMUNICATION_STATUS"
    ]
    communication_status_candidates = [
        candidate
        for candidate in candidates
        if candidate.get("candidate_kind") == "COMMUNICATION_STATUS"
    ]
    return threat_candidates, len(communication_status_candidates)


def _sensor_statuses(
    sensors: list[dict[str, Any]], generated_at: datetime, heartbeat_timeout_seconds: int
) -> dict[str, str]:
    sensor_status_by_id: dict[str, str] = {}
    for sensor in sensors:
        status = str(sensor.get("derived_status") or sensor.get("status") or "UNKNOWN").upper()
        last_heartbeat = _utc_datetime(sensor.get("last_heartbeat_at"))
        if last_heartbeat is not None and generated_at - last_heartbeat > timedelta(
            seconds=heartbeat_timeout_seconds
        ):
            status = "OFFLINE"
        sensor_status_by_id[str(sensor["sensor_id"])] = status
    return sensor_status_by_id


def _sensor_quality(
    sensors: list[dict[str, Any]], sensor_status_by_id: dict[str, str]
) -> list[dict[str, Any]]:
    sensor_quality = []
    for sensor in sensors:
        received_packets = int(sensor.get("received_packets", 0) or 0)
        dropped_packets = int(sensor.get("dropped_packets", 0) or 0)
        reported_packets = received_packets + dropped_packets
        sensor_quality.append(
            {
                "sensor_id": sensor["sensor_id"],
                "name": sensor.get("name") or sensor["sensor_id"],
                "status": sensor_status_by_id[str(sensor["sensor_id"])],
                "received_packets": received_packets,
                "dropped_packets": dropped_packets,
                "drop_rate_percent": round(
                    dropped_packets / reported_packets * 100 if reported_packets else 0.0,
                    2,
                ),
                "last_heartbeat_at": sensor.get("last_heartbeat_at"),
                "last_error": sensor.get("last_error"),
            }
        )
    sensor_quality.sort(
        key=lambda sensor: (
            {"OFFLINE": 0, "DEGRADED": 1}.get(str(sensor["status"]), 2),
            -float(sensor["drop_rate_percent"]),
            str(sensor["name"]),
        )
    )
    return sensor_quality


def _candidate_trend(
    threat_candidates: list[dict[str, Any]], generated_at: datetime
) -> list[dict[str, Any]]:
    hour_start = generated_at.replace(minute=0, second=0, microsecond=0)
    trend_hours = [hour_start - timedelta(hours=offset) for offset in range(23, -1, -1)]
    trend_counts = {hour: 0 for hour in trend_hours}
    for candidate in threat_candidates:
        first_seen = _utc_datetime(candidate.get("first_seen"))
        if first_seen is None or first_seen < trend_hours[0] or first_seen > generated_at:
            continue
        bucket = first_seen.replace(minute=0, second=0, microsecond=0)
        if bucket in trend_counts:
            trend_counts[bucket] += 1
    return [{"hour": hour.isoformat(), "count": trend_counts[hour]} for hour in trend_hours]


def _priority_candidates(threat_candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        (
            candidate
            for candidate in threat_candidates
            if _candidate_workflow_status(candidate)
            in {"NEEDS_REVIEW", "IN_REVIEW", "ACTION_REQUIRED", "ACTION_IN_PROGRESS"}
        ),
        key=lambda candidate: str(candidate.get("last_seen", "")),
        reverse=True,
    )[:5]


def _sensor_attention(
    sensors: list[dict[str, Any]], sensor_status_by_id: dict[str, str]
) -> list[dict[str, str]]:
    sensor_attention: list[dict[str, str]] = []
    for sensor in sensors:
        status = sensor_status_by_id[str(sensor["sensor_id"])]
        if status not in {"OFFLINE", "DEGRADED"}:
            continue
        status_label = "오프라인" if status == "OFFLINE" else "성능 저하"
        sensor_attention.append(
            {
                "kind": f"{status}_SENSOR",
                "severity": "HIGH" if status == "OFFLINE" else "MEDIUM",
                "title": f"{sensor.get('name') or sensor['sensor_id']} {status_label}",
                "detail": f"마지막 heartbeat: {sensor.get('last_heartbeat_at') or '확인되지 않음'}",
                "href": f"/sensors/{sensor['sensor_id']}",
            }
        )
    return sensor_attention


def _analysis_attention(recent_analyses: list[dict[str, Any]]) -> list[dict[str, str]]:
    analysis_attention: list[dict[str, str]] = []
    for job in recent_analyses:
        status = str(job.get("status"))
        if status not in {"FAILED", "PARTIALLY_COMPLETED"}:
            continue
        partial = status == "PARTIALLY_COMPLETED"
        status_label = "부분 완료" if partial else "분석 실패"
        analysis_attention.append(
            {
                "kind": "PARTIALLY_COMPLETED_ANALYSIS" if partial else "FAILED_ANALYSIS",
                "severity": "MEDIUM" if partial else "HIGH",
                "title": f"{job.get('name') or job['id']} {status_label}",
                "detail": str(job.get("error") or "분석 로그를 확인하세요"),
                "href": f"/analyses/{job['id']}",
            }
        )
    return analysis_attention


def _candidate_attention(priority_candidates: list[dict[str, Any]]) -> list[dict[str, str]]:
    candidate_attention: list[dict[str, str]] = []
    for candidate in priority_candidates:
        if candidate.get("severity") != "CRITICAL":
            continue
        candidate_attention.append(
            {
                "kind": "CRITICAL_CANDIDATE",
                "severity": "CRITICAL",
                "title": f"{candidate['candidate_ip']} 조사 필요",
                "detail": f"점수 {candidate.get('score', 0)} · CRITICAL",
                "href": f"/candidates/{candidate['id']}",
            }
        )
    return candidate_attention


def _prioritize_attention(
    sensor_attention: list[dict[str, str]],
    analysis_attention: list[dict[str, str]],
    candidate_attention: list[dict[str, str]],
) -> list[dict[str, str]]:
    return (
        sensor_attention[:3]
        + analysis_attention[:3]
        + candidate_attention[:2]
        + sensor_attention[3:]
        + analysis_attention[3:]
        + candidate_attention[2:]
    )[:8]


def _finished_since(jobs: list[dict[str, Any]], status: str, window_start: datetime) -> int:
    return sum(
        job.get("status") == status
        and (_utc_datetime(job.get("completed_at")) or datetime.min.replace(tzinfo=UTC))
        >= window_start
        for job in jobs
    )


def _analysis_counts(jobs: list[dict[str, Any]], window_start: datetime) -> dict[str, Any]:
    active_statuses = {
        "WAITING_FOR_SENSOR",
        "CAPTURING",
        "UPLOADING",
        "INGESTING",
        "ANALYZING",
    }
    return {
        "total": len(jobs),
        "active": sum(str(job.get("status")) in active_statuses for job in jobs),
        "by_status": {
            status: sum(job.get("status") == status for job in jobs) for status in active_statuses
        },
        "completed_24h": _finished_since(jobs, "COMPLETED", window_start),
        "failed_24h": _finished_since(jobs, "FAILED", window_start),
        "partially_completed_24h": _finished_since(jobs, "PARTIALLY_COMPLETED", window_start),
    }


def _dashboard_snapshot(
    repo: DashboardReader,
    now: datetime | None = None,
    heartbeat_timeout_seconds: int = 30,
) -> dict[str, Any]:
    generated_at = (now or datetime.now(UTC)).astimezone(UTC)
    window_start = generated_at - timedelta(hours=24)
    sensors = repo.list_sensors()
    jobs = repo.list_jobs()
    threat_candidates, communication_count = _dashboard_candidates(repo, jobs)

    sensor_status_by_id = _sensor_statuses(sensors, generated_at, heartbeat_timeout_seconds)
    sensor_statuses = list(sensor_status_by_id.values())
    sensor_quality = _sensor_quality(sensors, sensor_status_by_id)
    severity_counts = {
        severity: sum(
            str(candidate.get("severity", "LOW")).upper() == severity
            for candidate in threat_candidates
        )
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    }
    candidate_trend = _candidate_trend(threat_candidates, generated_at)
    workflow_counts = _candidate_workflow_counts(threat_candidates)
    priority_candidates = _priority_candidates(threat_candidates)
    recent_analyses = sorted(
        jobs,
        key=lambda job: str(job.get("created_at", "")),
        reverse=True,
    )[:5]
    attention = _prioritize_attention(
        _sensor_attention(sensors, sensor_status_by_id),
        _analysis_attention(recent_analyses),
        _candidate_attention(priority_candidates),
    )

    return {
        "generated_at": generated_at.isoformat(),
        "fleet": {
            "total": len(sensors),
            "online": sensor_statuses.count("ONLINE"),
            "offline": sensor_statuses.count("OFFLINE"),
            "degraded": sensor_statuses.count("DEGRADED"),
            "dropped_packets": sum(
                int(sensor.get("dropped_packets", 0) or 0) for sensor in sensors
            ),
        },
        "analyses": _analysis_counts(jobs, window_start),
        "candidates": {
            "total": len(threat_candidates),
            "communication_status": communication_count,
            "critical": severity_counts["CRITICAL"],
            "high": severity_counts["HIGH"],
            "medium": severity_counts["MEDIUM"],
            "low": severity_counts["LOW"],
            "new_24h": sum(
                (_utc_datetime(candidate.get("first_seen")) or datetime.min.replace(tzinfo=UTC))
                >= window_start
                for candidate in threat_candidates
            ),
            **workflow_counts,
        },
        "candidate_trend": candidate_trend,
        "priority_candidates": [
            {
                "id": candidate["id"],
                "job_id": candidate["job_id"],
                "candidate_ip": candidate["candidate_ip"],
                "candidate_kind": candidate.get("candidate_kind", "C2"),
                "score": candidate.get("score", 0),
                "severity": candidate.get("severity", "LOW"),
                "last_seen": candidate.get("last_seen"),
                "evidence_count": candidate.get("evidence_count", 0),
                "workflow_status": _candidate_workflow_status(candidate),
            }
            for candidate in priority_candidates
        ],
        "recent_analyses": [
            {
                key: job.get(key)
                for key in (
                    "id",
                    "name",
                    "status",
                    "created_at",
                    "candidate_count",
                    "packet_count",
                    "flow_count",
                )
            }
            for job in recent_analyses
        ],
        "sensor_quality": sensor_quality,
        "attention": attention,
    }
