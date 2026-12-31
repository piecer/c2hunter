"""Fixed-clock dashboard read models, with no application or storage boot."""

from __future__ import annotations

import importlib
import importlib.util
import subprocess
import sys
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

MODULE = "c2hunter_controller.dashboard_read"
NOW = datetime(2026, 8, 13, 12, 30, tzinfo=UTC)


@pytest.fixture
def read_model() -> ModuleType:
    return importlib.import_module(MODULE)


def repository(
    sensors: list[dict[str, Any]],
    jobs: list[dict[str, Any]],
    candidates: dict[str, list[dict[str, Any]]],
    decisions: list[dict[str, Any]] | None = None,
) -> SimpleNamespace:
    from c2hunter_controller.candidate_read import _candidate_workflow_index
    from c2hunter_controller.dashboard_read import dashboard_data

    def query(now: datetime) -> dict[str, Any]:
        rows = ((key, "", row) for key, values in candidates.items() for row in values)
        return dashboard_data(
            jobs, rows, _candidate_workflow_index(repo), now, lambda top: [row for _, _, row in top]
        )

    repo = SimpleNamespace(
        query_dashboard=query,
        list_sensors=lambda: sensors,
        list_candidate_decisions=lambda cid: decisions or [],
        list_candidate_actions=lambda cid: [],
        list_candidate_ti_lookups=lambda cid: [],
        list_candidate_misp_actions=lambda cid: [],
    )
    return repo


def reference_repository(
    sensors: list[dict[str, Any]],
    jobs: list[dict[str, Any]],
    candidates: dict[str, list[dict[str, Any]]],
) -> SimpleNamespace:
    """Independent exhaustive reference for differential tests across native stores."""
    from c2hunter_controller.candidate_read import (
        _candidate_workflow_counts,
        _candidate_workflow_index,
        _candidate_workflow_status,
        _public_candidate,
        _with_candidate_workflow,
    )
    from c2hunter_controller.dashboard_read import _analysis_counts, _candidate_trend, _utc_datetime

    def reference(now: datetime) -> dict[str, Any]:
        parents = {str(job["id"]): job for job in jobs}
        workflow = _candidate_workflow_index(repo)
        visible = [
            _public_candidate(_with_candidate_workflow(candidate, workflow), parents[key])
            for key, rows in repo.list_candidate_sets().items()
            if key in parents
            for candidate in rows
            if not candidate.get("excluded", False)
        ]
        threats = [row for row in visible if row.get("candidate_kind") != "COMMUNICATION_STATUS"]
        cutoff = now - timedelta(hours=24)
        return {
            "analyses": _analysis_counts(jobs, cutoff),
            "recent_analyses": sorted(
                jobs, key=lambda job: str(job.get("created_at", "")), reverse=True
            )[:5],
            "candidates": {
                "total": len(threats),
                "communication_status": len(visible) - len(threats),
                **{
                    level.lower(): sum(
                        str(row.get("severity", "LOW")).upper() == level for row in threats
                    )
                    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
                },
                "new_24h": sum(
                    (_utc_datetime(row.get("first_seen")) or datetime.min.replace(tzinfo=UTC))
                    >= cutoff
                    for row in threats
                ),
                **_candidate_workflow_counts(threats),
            },
            "candidate_trend": _candidate_trend(threats, now),
            "priority_candidates": sorted(
                (
                    row
                    for row in threats
                    if _candidate_workflow_status(row)
                    in {"NEEDS_REVIEW", "IN_REVIEW", "ACTION_REQUIRED", "ACTION_IN_PROGRESS"}
                ),
                key=lambda row: str(row.get("last_seen", "")),
                reverse=True,
            )[:5],
        }

    repo = SimpleNamespace(
        query_dashboard=reference,
        list_sensors=lambda: sensors,
        list_candidate_sets=lambda: candidates,
        list_candidate_decisions=lambda cid: [],
        list_candidate_actions=lambda cid: [],
        list_candidate_ti_lookups=lambda cid: [],
        list_candidate_misp_actions=lambda cid: [],
    )
    return repo


def empty_snapshot() -> dict[str, Any]:
    return {
        "generated_at": NOW.isoformat(),
        "fleet": {"total": 0, "online": 0, "offline": 0, "degraded": 0, "dropped_packets": 0},
        "analyses": {
            "total": 0,
            "active": 0,
            "by_status": {
                status: 0
                for status in (
                    "WAITING_FOR_SENSOR",
                    "CAPTURING",
                    "UPLOADING",
                    "INGESTING",
                    "ANALYZING",
                )
            },
            "completed_24h": 0,
            "failed_24h": 0,
            "partially_completed_24h": 0,
        },
        "candidates": {
            "total": 0,
            "communication_status": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "new_24h": 0,
            "needs_review": 0,
            "in_review": 0,
            "action_required": 0,
            "action_in_progress": 0,
            "action_completed": 0,
            "false_positive": 0,
            "done": 0,
        },
        "candidate_trend": [
            {"hour": (NOW.replace(minute=0) - timedelta(hours=offset)).isoformat(), "count": 0}
            for offset in range(23, -1, -1)
        ],
        "priority_candidates": [],
        "recent_analyses": [],
        "sensor_quality": [],
        "attention": [],
    }


def test_dashboard_read_import_does_not_initialize_app_or_repository() -> None:
    assert importlib.util.find_spec(MODULE) is not None, "dashboard read-model seam is missing"
    root = Path(__file__).resolve().parents[2]
    script = f"""
import importlib.abc
import sys
sys.path[:0] = {[str(root / "controller/src"), str(root / "analysis/src")]!r}
class DenyRuntime(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in {{'c2hunter_controller.app', 'c2hunter_controller.repositories',
                         'c2hunter_controller.production'}}:
            raise AssertionError('read model imported runtime: ' + fullname)
sys.meta_path.insert(0, DenyRuntime())
import {MODULE}
"""
    subprocess.run([sys.executable, "-c", script], check=True, capture_output=True, text=True)


def test_empty_dashboard_complete_value(read_model: ModuleType) -> None:
    assert read_model._dashboard_snapshot(repository([], [], {}), NOW) == empty_snapshot()


def test_fixed_dashboard_expiry_missing_zero_suppression_and_windows(
    read_model: ModuleType,
) -> None:
    sensors = [
        {"sensor_id": "fresh", "status": "online", "last_heartbeat_at": "2026-08-13T12:29:30Z"},
        {
            "sensor_id": "stale",
            "derived_status": "ONLINE",
            "received_packets": "90",
            "dropped_packets": 10,
            "last_heartbeat_at": "2026-08-13T12:29:29Z",
        },
        {"sensor_id": "degraded", "status": "DEGRADED", "last_heartbeat_at": "invalid"},
        {"sensor_id": "unknown", "received_packets": 0, "dropped_packets": None},
    ]
    jobs = [
        {
            "id": "complete",
            "status": "COMPLETED",
            "created_at": "4",
            "completed_at": "2026-08-12T12:30:00Z",
            "candidate_count": 0,
            "packet_count": 0,
        },
        {"id": "failed", "status": "FAILED", "created_at": "3", "completed_at": "invalid"},
        {
            "id": "partial",
            "status": "PARTIALLY_COMPLETED",
            "created_at": "2",
            "completed_at": "2026-08-13T12:00:00Z",
            "error": "one sensor missing",
        },
        {"id": "active", "status": "ANALYZING", "created_at": "1"},
    ]
    candidates = {
        "complete": [
            {
                "id": "critical",
                "candidate_ip": "203.0.113.1",
                "severity": "CRITICAL",
                "score": 90,
                "first_seen": "2026-08-13T11:59:00Z",
                "last_seen": "2026-08-13T12:00:00Z",
                "evidence": [{"type": "BEACON"}],
            },
            {
                "id": "false",
                "candidate_ip": "203.0.113.2",
                "severity": "HIGH",
                "first_seen": "2026-08-12T12:30:00Z",
            },
            {"id": "missing", "candidate_ip": "203.0.113.3"},
            {"id": "excluded", "candidate_ip": "203.0.113.4", "excluded": True},
            {
                "id": "status",
                "candidate_ip": "203.0.113.5",
                "candidate_kind": "COMMUNICATION_STATUS",
                "severity": "CRITICAL",
                "first_seen": "2026-08-13T12:00:00Z",
            },
        ],
        "unknown-job": [{"id": "orphan", "candidate_ip": "203.0.113.6"}],
    }
    decisions = [
        {
            "id": "v",
            "candidate_id": "false",
            "verdict": "FALSE_POSITIVE",
            "confidence": "HIGH",
            "note": "reviewed",
            "created_by": "analyst",
            "created_at": "2026-08-13T12:00:00+00:00",
        }
    ]
    before = deepcopy((sensors, jobs, candidates, decisions))
    expected = empty_snapshot()
    expected["fleet"] = {
        "total": 4,
        "online": 1,
        "offline": 1,
        "degraded": 1,
        "dropped_packets": 10,
    }
    expected["analyses"].update(total=4, active=1, completed_24h=1, partially_completed_24h=1)
    expected["analyses"]["by_status"]["ANALYZING"] = 1
    expected["candidates"].update(
        total=3,
        communication_status=1,
        critical=1,
        high=1,
        low=1,
        new_24h=2,
        needs_review=2,
        false_positive=1,
        done=1,
    )
    expected["candidate_trend"][-2]["count"] = 1
    expected["priority_candidates"] = [
        {
            "id": "critical",
            "job_id": "complete",
            "candidate_ip": "203.0.113.1",
            "candidate_kind": "C2",
            "score": 90,
            "severity": "CRITICAL",
            "last_seen": "2026-08-13T12:00:00Z",
            "evidence_count": 1,
            "workflow_status": "NEEDS_REVIEW",
        },
        {
            "id": "missing",
            "job_id": "complete",
            "candidate_ip": "203.0.113.3",
            "candidate_kind": "C2",
            "score": 0,
            "severity": "LOW",
            "last_seen": None,
            "evidence_count": 0,
            "workflow_status": "NEEDS_REVIEW",
        },
    ]
    expected["recent_analyses"] = [
        {
            "id": "complete",
            "name": None,
            "status": "COMPLETED",
            "created_at": "4",
            "candidate_count": 0,
            "packet_count": 0,
            "flow_count": None,
        },
        {
            "id": "failed",
            "name": None,
            "status": "FAILED",
            "created_at": "3",
            "candidate_count": None,
            "packet_count": None,
            "flow_count": None,
        },
        {
            "id": "partial",
            "name": None,
            "status": "PARTIALLY_COMPLETED",
            "created_at": "2",
            "candidate_count": None,
            "packet_count": None,
            "flow_count": None,
        },
        {
            "id": "active",
            "name": None,
            "status": "ANALYZING",
            "created_at": "1",
            "candidate_count": None,
            "packet_count": None,
            "flow_count": None,
        },
    ]
    expected["sensor_quality"] = [
        {
            "sensor_id": "stale",
            "name": "stale",
            "status": "OFFLINE",
            "received_packets": 90,
            "dropped_packets": 10,
            "drop_rate_percent": 10.0,
            "last_heartbeat_at": "2026-08-13T12:29:29Z",
            "last_error": None,
        },
        {
            "sensor_id": "degraded",
            "name": "degraded",
            "status": "DEGRADED",
            "received_packets": 0,
            "dropped_packets": 0,
            "drop_rate_percent": 0.0,
            "last_heartbeat_at": "invalid",
            "last_error": None,
        },
        {
            "sensor_id": "fresh",
            "name": "fresh",
            "status": "ONLINE",
            "received_packets": 0,
            "dropped_packets": 0,
            "drop_rate_percent": 0.0,
            "last_heartbeat_at": "2026-08-13T12:29:30Z",
            "last_error": None,
        },
        {
            "sensor_id": "unknown",
            "name": "unknown",
            "status": "UNKNOWN",
            "received_packets": 0,
            "dropped_packets": 0,
            "drop_rate_percent": 0.0,
            "last_heartbeat_at": None,
            "last_error": None,
        },
    ]
    expected["attention"] = [
        {
            "kind": "OFFLINE_SENSOR",
            "severity": "HIGH",
            "title": "stale 오프라인",
            "detail": "마지막 heartbeat: 2026-08-13T12:29:29Z",
            "href": "/sensors/stale",
        },
        {
            "kind": "DEGRADED_SENSOR",
            "severity": "MEDIUM",
            "title": "degraded 성능 저하",
            "detail": "마지막 heartbeat: invalid",
            "href": "/sensors/degraded",
        },
        {
            "kind": "FAILED_ANALYSIS",
            "severity": "HIGH",
            "title": "failed 분석 실패",
            "detail": "분석 로그를 확인하세요",
            "href": "/analyses/failed",
        },
        {
            "kind": "PARTIALLY_COMPLETED_ANALYSIS",
            "severity": "MEDIUM",
            "title": "partial 부분 완료",
            "detail": "one sensor missing",
            "href": "/analyses/partial",
        },
        {
            "kind": "CRITICAL_CANDIDATE",
            "severity": "CRITICAL",
            "title": "203.0.113.1 조사 필요",
            "detail": "점수 90 · CRITICAL",
            "href": "/candidates/critical",
        },
    ]
    assert (
        read_model._dashboard_snapshot(repository(sensors, jobs, candidates, decisions), NOW)
        == expected
    )
    assert (sensors, jobs, candidates, decisions) == before
    # Timeout is strict 'greater than'; changing it changes the two boundary sensors only.
    assert read_model._dashboard_snapshot(repository(sensors, [], {}), NOW, 31)["fleet"] == {
        "total": 4,
        "online": 2,
        "offline": 0,
        "degraded": 1,
        "dropped_packets": 10,
    }


@pytest.mark.parametrize(
    "value,expected",
    [
        (None, None),
        ("", None),
        ("invalid", None),
        ("2026-08-13T12:30:00", NOW),
        ("2026-08-13T12:30:00Z", NOW),
        ("2026-08-13T21:30:00+09:00", NOW),
    ],
)
def test_utc_datetime_normalization(read_model: ModuleType, value: Any, expected: Any) -> None:
    assert read_model._utc_datetime(value) == expected


def test_dashboard_ties_keep_repository_order_at_display_limits(read_model: ModuleType) -> None:
    now = datetime.fromisoformat("2026-08-13T21:30:00+09:00")
    ids = ["z", "a", "y", "b", "x", "c"]
    jobs = [{"id": key, "status": "FAILED", "created_at": "same"} for key in ids]
    candidates = {
        key: [
            {
                "id": key,
                "candidate_ip": f"192.0.2.{index}",
                "severity": "CRITICAL",
                "last_seen": NOW.isoformat(),
                "evidence": [{"type": "A"}, None, {"type": "B"}],
                "evidence_count": 99,
            }
        ]
        for index, key in enumerate(reversed(ids), 1)
    }
    sensors = [{"sensor_id": key, "status": "OFFLINE"} for key in ids]
    snapshot = read_model._dashboard_snapshot(repository(sensors, jobs, candidates), now)

    assert snapshot["generated_at"] == NOW.isoformat()
    assert [row["id"] for row in snapshot["recent_analyses"]] == ["z", "a", "y", "b", "x"]
    assert [(row["id"], row["evidence_count"]) for row in snapshot["priority_candidates"]] == [
        ("c", 2),
        ("x", 2),
        ("b", 2),
        ("y", 2),
        ("a", 2),
    ]
    assert [row["sensor_id"] for row in snapshot["sensor_quality"]] == sorted(ids)
    assert [row["href"] for row in snapshot["attention"]] == [
        "/sensors/z",
        "/sensors/a",
        "/sensors/y",
        "/analyses/z",
        "/analyses/a",
        "/analyses/y",
        "/candidates/c",
        "/candidates/x",
    ]


def test_dashboard_history_does_not_rebuild_rows_or_bucket_old_timestamps(read_model, monkeypatch):
    rows = [
        {
            "id": str(i),
            "first_seen": (NOW - timedelta(days=7)).isoformat(),
            "last_seen": f"{i:05d}",
            "candidate_ip": "192.0.2.2",
            "severity": "HIGH",
        }
        for i in range(500)
    ]
    # A rolling-day hit outside the first complete UTC bucket still counts as new.
    rows[-1]["first_seen"] = (NOW - timedelta(hours=24)).isoformat()
    rows[-2]["first_seen"] = NOW.isoformat()
    rows[-3]["first_seen"] = (NOW + timedelta(seconds=1)).isoformat()
    merged, bucketed = [], []
    merge = read_model._with_candidate_workflow
    observe = read_model._observe

    def track_merge(row, workflow):
        merged.append(row["id"])
        return merge(row, workflow)

    def track_bucket(trend, first, now):
        bucketed.append(first)
        return observe(trend, first, now)

    jobs = [{"id": "j", "status": "COMPLETED"}]
    expected = read_model._dashboard_snapshot(reference_repository([], jobs, {"j": rows}), NOW)
    monkeypatch.setattr(read_model, "_with_candidate_workflow", track_merge)
    monkeypatch.setattr(read_model, "_observe", track_bucket)
    actual = read_model._dashboard_snapshot(repository([], jobs, {"j": rows}), NOW)
    assert actual == expected
    assert actual["candidates"]["new_24h"] == 3
    assert len(merged) <= 5
    assert len(bucketed) <= 3


def test_candidate_trend_counts_only_observed_utc_hours(read_model: ModuleType) -> None:
    candidates = [
        {"first_seen": "2026-08-12T12:59:59Z"},
        {"first_seen": "2026-08-12T22:00:00+09:00"},
        {"first_seen": "2026-08-13T12:00:00"},
        {"first_seen": NOW.isoformat()},
        {"first_seen": "2026-08-13T12:30:00.000001Z"},
        {"first_seen": "invalid"},
        {},
    ]
    expected = empty_snapshot()["candidate_trend"]
    expected[0]["count"] = 1
    expected[-1]["count"] = 2
    assert read_model._candidate_trend(candidates, NOW) == expected


def test_attention_fills_unused_slots_from_each_category_in_order(read_model: ModuleType) -> None:
    sensors = [{"title": f"sensor {index}"} for index in range(5)]
    analyses = [{"title": f"analysis {index}"} for index in range(4)]
    candidates = [{"title": f"candidate {index}"} for index in range(4)]

    assert read_model._prioritize_attention(sensors, [], candidates) == [
        *sensors[:3],
        *candidates[:2],
        *sensors[3:],
        candidates[2],
    ]
    assert read_model._prioritize_attention([], analyses, candidates) == [
        *analyses[:3],
        *candidates[:2],
        analyses[3],
        *candidates[2:],
    ]


def test_analysis_counts_visit_each_job_once(read_model: ModuleType) -> None:
    class Jobs(list):
        passes = 0

        def __iter__(self):
            self.passes += 1
            return super().__iter__()

    jobs = Jobs([{"status": v} for v in ("COMPLETED", "ANALYZING", [], None, {}, "UNKNOWN")])
    expected = empty_snapshot()["analyses"]
    expected.update(total=6, active=1)
    expected["by_status"]["ANALYZING"] = 1
    assert read_model._analysis_counts(jobs, NOW - timedelta(hours=24)) == expected
    assert jobs.passes == 1


def test_analysis_counts_use_inclusive_rolling_cutoff_not_trend_hours(
    read_model: ModuleType,
) -> None:
    jobs = [
        {"status": "COMPLETED", "completed_at": "2026-08-12T21:30:00+09:00"},
        {"status": "FAILED", "completed_at": "2026-08-12T12:29:59.999999Z"},
        {"status": "FAILED", "completed_at": "2026-08-12T12:30:00Z"},
        {"status": "PARTIALLY_COMPLETED", "completed_at": "2026-08-13T12:31:00Z"},
        {"status": "PARTIALLY_COMPLETED", "completed_at": "invalid"},
        {"status": "WAITING_FOR_SENSOR"},
        {"status": "CAPTURING"},
    ]
    expected = empty_snapshot()["analyses"]
    expected.update(total=7, active=2, completed_24h=1, failed_24h=1, partially_completed_24h=1)
    expected["by_status"].update(WAITING_FOR_SENSOR=1, CAPTURING=1)
    assert read_model._analysis_counts(jobs, NOW - timedelta(hours=24)) == expected
