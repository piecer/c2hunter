"""Dashboard aggregation over repository read snapshots, without HTTP setup."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime, timedelta
from heapq import nlargest
from typing import TYPE_CHECKING, Any

from .candidate_read import (
    _candidate_workflow_counts,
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


Row = dict[str, Any]
_MIN_UTC = datetime.min.replace(tzinfo=UTC)
# Parent, storage key, candidate. Memory uses the row directly so duplicate
# IDs in a legacy snapshot remain separate occurrences.
CandidateRow = tuple[str, str, Row]


def _trend_hours(now: datetime) -> dict[datetime, int]:
    start = now.replace(minute=0, second=0, microsecond=0)
    return {start - timedelta(hours=i): 0 for i in range(23, -1, -1)}


def _observe(trend: dict[datetime, int], first: datetime | None, now: datetime) -> None:
    if first is not None and first <= now:
        hour = first.replace(minute=0, second=0, microsecond=0)
        if hour in trend:
            trend[hour] += 1


def _hours(trend: dict[datetime, int]) -> list[Row]:
    return [{"hour": hour.isoformat(), "count": count} for hour, count in trend.items()]


def _count_threat(
    row: Row,
    counts: dict[str, int],
    trend: dict[datetime, int],
    now: datetime,
    cutoff: datetime,
) -> None:
    counts["total"] += 1
    severity = str(row.get("severity", "LOW")).upper()
    if severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        counts[severity.lower()] += 1
    first = _utc_datetime(row.get("first_seen"))
    # The rolling day includes the entire trend window, but not vice versa.
    if (first or _MIN_UTC) >= cutoff:
        counts["new_24h"] += 1
        _observe(trend, first, now)


def _priority_rows(
    rows: Iterable[CandidateRow],
    parents: dict[str, Row],
    workflow: dict[str, Row],
    now: datetime,
    counts: dict[str, int],
    trend: dict[datetime, int],
) -> Iterator[CandidateRow]:
    cutoff = now - timedelta(hours=24)
    for job_id, key, row in rows:
        if job_id not in parents or row.get("excluded", False):
            continue
        # Read-only pass: do not copy rows with no workflow overlay. Keep the
        # required identity lookup and validation even for non-displayed rows.
        overlay = workflow.get(str(row["id"]))
        candidate = {**row, **overlay} if overlay else row
        for field in ("flow_count", "packet_count", "byte_count"):
            int(candidate.get(field) or 0)
        status = _candidate_workflow_status(candidate).lower()
        if candidate.get("candidate_kind") == "COMMUNICATION_STATUS":
            counts["communication_status"] += 1
            continue
        _count_threat(candidate, counts, trend, now, cutoff)
        counts[status] += 1
        if status in {"action_completed", "false_positive"}:
            counts["done"] += 1
        else:
            yield job_id, key, candidate


def dashboard_data(
    jobs: list[Row],
    rows: Iterable[CandidateRow],
    workflow: dict[str, Row],
    now: datetime,
    fetch: Callable[[list[CandidateRow]], list[Row]],
) -> Row:
    """Aggregate once in storage order. Only the five winners need evidence."""
    parents = {str(job["id"]): job for job in jobs}
    trend = _trend_hours(now)
    counts = dict.fromkeys(
        ("total", "communication_status", "critical", "high", "medium", "low", "new_24h"), 0
    )
    counts.update(_candidate_workflow_counts([]))
    winners = nlargest(
        5,
        _priority_rows(rows, parents, workflow, now, counts, trend),
        key=lambda item: str(item[2].get("last_seen", "")),
    )
    priority = [
        _public_candidate(_with_candidate_workflow(full, workflow), parents[job_id])
        for (job_id, _, _), full in zip(winners, fetch(winners), strict=True)
    ]
    return {
        "analyses": _analysis_counts(jobs, now - timedelta(hours=24)),
        "recent_analyses": nlargest(5, jobs, key=lambda job: str(job.get("created_at", ""))),
        "candidates": counts,
        "candidate_trend": _hours(trend),
        "priority_candidates": priority,
    }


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
    trend = _trend_hours(generated_at)
    for candidate in threat_candidates:
        _observe(trend, _utc_datetime(candidate.get("first_seen")), generated_at)
    return _hours(trend)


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


def _count_job(
    job: Row, by_status: dict[str, int], finished: dict[str, int], window_start: datetime
) -> None:
    status = job.get("status")
    if not isinstance(status, str):
        return
    if status in by_status:
        by_status[status] += 1
    elif status in finished:
        completed = _utc_datetime(job.get("completed_at")) or _MIN_UTC
        finished[status] += completed >= window_start


def _analysis_counts(jobs: list[dict[str, Any]], window_start: datetime) -> dict[str, Any]:
    active_statuses = {
        "WAITING_FOR_SENSOR",
        "CAPTURING",
        "UPLOADING",
        "INGESTING",
        "ANALYZING",
    }
    by_status = dict.fromkeys(active_statuses, 0)
    finished = dict.fromkeys(("COMPLETED", "FAILED", "PARTIALLY_COMPLETED"), 0)
    active = 0
    for job in jobs:
        active += str(job.get("status")) in active_statuses
        _count_job(job, by_status, finished, window_start)
    return {
        "total": len(jobs),
        "active": active,
        "by_status": by_status,
        "completed_24h": finished["COMPLETED"],
        "failed_24h": finished["FAILED"],
        "partially_completed_24h": finished["PARTIALLY_COMPLETED"],
    }


def _dashboard_snapshot(
    repo: DashboardReader,
    now: datetime | None = None,
    heartbeat_timeout_seconds: int = 30,
) -> dict[str, Any]:
    generated_at = (now or datetime.now(UTC)).astimezone(UTC)
    sensors = repo.list_sensors()
    data = repo.query_dashboard(generated_at)
    priority_candidates = data["priority_candidates"]
    recent_analyses = data["recent_analyses"]

    sensor_status_by_id = _sensor_statuses(sensors, generated_at, heartbeat_timeout_seconds)
    sensor_statuses = list(sensor_status_by_id.values())
    sensor_quality = _sensor_quality(sensors, sensor_status_by_id)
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
        "analyses": data["analyses"],
        "candidates": data["candidates"],
        "candidate_trend": data["candidate_trend"],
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
