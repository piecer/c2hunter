"""Candidate read contracts exercised without constructing or importing the app."""

from __future__ import annotations

import importlib
import importlib.util
import subprocess
import sys
from copy import deepcopy
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

MODULE = "c2hunter_controller.candidate_read"


@pytest.fixture
def read_model() -> ModuleType:
    return importlib.import_module(MODULE)


def test_candidate_read_import_does_not_initialize_app_or_repository() -> None:
    assert importlib.util.find_spec(MODULE) is not None, "candidate read-model seam is missing"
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


def test_public_candidate_preserves_complete_projection_and_input(read_model: ModuleType) -> None:
    evidence = {"type": "BEACON", "metrics": {"attack_target": "203.0.113.3"}}
    adjustment = {"reason": "allowlist", "value": -10}
    candidate = {
        "id": "candidate",
        "candidate_ip": "203.0.113.9",
        "score": 71,
        "internal_hosts": ["b", "a", "b", None, 0, ""],
        "sensor_ids": ("s2", "s1", "s1"),
        "evidence": (evidence, "invalid"),
        "adjustments": [adjustment, None],
        "flow_count": "2",
        "packet_count": None,
        "byte_count": "7",
        "related_attack_targets": ["203.0.113.4", "203.0.113.3"],
        "current_verdict": {"verdict": "CONFIRMED_C2"},
        "current_action": {"status": "IN_PROGRESS"},
        "extra": {"preserved": True},
    }
    job = {"id": "job", "flow_records": ["not used"]}
    before = deepcopy((candidate, job))
    projected = read_model._public_candidate(candidate, job)
    assert projected == {
        **candidate,
        "job_id": "job",
        "hosts": ["0", "a", "b"],
        "internal_hosts": ["0", "a", "b"],
        "distinct_internal_hosts": 3,
        "sensors": ["s1", "s2"],
        "sensor_ids": ["s1", "s2"],
        "evidence": [evidence],
        "evidence_count": 1,
        "adjustments": [adjustment],
        "protocols": [],
        "ports": [],
        "domains": [],
        "flow_count": 2,
        "packet_count": 0,
        "byte_count": 7,
        "traffic_buckets": [],
        "traffic_series": [],
        "related_attack_targets": ["203.0.113.3", "203.0.113.4"],
        "workflow_status": "ACTION_IN_PROGRESS",
        "action_status": "IN_PROGRESS",
    }
    assert (candidate, job) == before
    assert projected["evidence"][0] is evidence
    assert projected["extra"] is candidate["extra"]


def test_public_candidate_traffic_fallback_and_existing_buckets(read_model: ModuleType) -> None:
    candidate = {"id": "c", "candidate_ip": "203.0.113.9"}
    job = {
        "id": "j",
        "flow_records": [
            None,
            {
                "source_ip": "10.0.0.1",
                "destination_ip": "203.0.113.9",
                "timestamp": "2026-08-13T00:00:00+00:00",
                "destination_port": 443,
                "protocol": "tcp",
                "domain": "example.test",
                "packet_count": 3,
                "total_bytes": 90,
                "attack_target_ip": "203.0.113.5",
            },
        ],
    }
    before = deepcopy((candidate, job))
    assert read_model._public_candidate(candidate, job, include_traffic=True) == {
        **candidate,
        "job_id": "j",
        "hosts": [],
        "internal_hosts": [],
        "distinct_internal_hosts": 0,
        "sensors": [],
        "sensor_ids": [],
        "evidence": [],
        "evidence_count": 0,
        "adjustments": [],
        "protocols": ["TCP"],
        "ports": [443],
        "domains": ["example.test"],
        "flow_count": 1,
        "packet_count": 3,
        "byte_count": 90,
        "traffic_buckets": [
            {"start": "2026-08-13T00:00:00+00:00", "packets": 3, "bytes": 90, "flows": 1}
        ],
        "traffic_series": [3],
        "related_attack_targets": ["203.0.113.5"],
        "workflow_status": "NEEDS_REVIEW",
        "action_status": "NOT_REQUIRED",
    }
    assert (candidate, job) == before
    saved = {**candidate, "traffic_buckets": [{"saved": True}], "packet_count": 0}
    assert read_model._public_candidate(saved, job, include_traffic=True) == (
        read_model._public_candidate(saved, job)
    )


def test_ti_assessment_complete_values_and_filter_sort(read_model: ModuleType) -> None:
    unknown = {
        "status": "NOT_CHECKED",
        "signal": "UNKNOWN",
        "configured_providers": 0,
        "successful_providers": 0,
        "positive_providers": 0,
        "virustotal_malicious": 0,
        "virustotal_suspicious": 0,
        "abuse_confidence_score": 0,
        "misp_event_count": 0,
        "fetched_at": None,
    }
    assert read_model._candidate_ti_assessment({}) == unknown
    candidate = {
        "id": "b",
        "score": 2,
        "last_seen": "later",
        "threat_intelligence": {
            "status": "partial",
            "fetched_at": "now",
            "providers": {
                "virustotal": {"status": "ok", "malicious": "2", "suspicious": True},
                "abuseipdb": {"status": "FAILED", "abuse_confidence_score": "bad"},
                "misp": {"status": "OK", "event_count": 3},
                "unused": {"status": "NOT_CONFIGURED"},
                "malformed": [],
            },
            "summary": {"malicious": 99, "abuse_confidence_score": 80},
        },
    }
    before = deepcopy(candidate)
    projected = read_model._candidate_list_projection(candidate)
    assert projected == {
        **candidate,
        "ti_assessment": {
            "status": "PARTIAL",
            "signal": "INCOMPLETE",
            "configured_providers": 3,
            "successful_providers": 2,
            "positive_providers": 2,
            "virustotal_malicious": 2,
            "virustotal_suspicious": 1,
            "abuse_confidence_score": 0,
            "misp_event_count": 3,
            "fetched_at": "now",
        },
    }
    assert candidate == before
    same = {**projected, "id": "a"}
    unchecked = {"id": "none", "ti_assessment": unknown}
    items = [projected, unchecked, same]
    for mode in ("POSITIVE", "MISP_MATCH", "INCOMPLETE"):
        assert read_model._filter_candidate_ti(items, mode) == [projected, same]
    assert read_model._filter_candidate_ti(items, None) is items
    read_model._sort_candidate_list(items, "-ti_priority")
    assert items == [same, projected, unchecked]
    assert read_model._candidate_ti_priority(projected) == (1, 2, 3, 0, 2.0, "later")
    read_model._sort_candidate_list(items, "ti_priority")
    assert items == [unchecked, same, projected]


def test_collapse_selects_latest_then_id_without_merging_values(read_model: ModuleType) -> None:
    items = [
        {"id": "a", "candidate_ip": "ip", "last_seen": "1", "score": 99},
        {"id": "b", "candidate_ip": "ip", "last_seen": "2", "score": 1},
        {"id": "c", "candidate_ip": "ip", "last_seen": "2", "score": 0},
        {"id": "a", "last_seen": "1"},
        {"id": "b", "candidate_ip": ""},
    ]
    before = deepcopy(items)
    assert read_model._collapse_candidate_occurrences(items) == [
        {**items[2], "occurrence_count": 3, "duplicate_count": 2},
        {**items[3], "occurrence_count": 1, "duplicate_count": 0},
        {**items[4], "occurrence_count": 1, "duplicate_count": 0},
    ]
    assert items == before


def decision(identifier: str, verdict: str, created_at: str) -> dict[str, Any]:
    return {
        "id": identifier,
        "candidate_id": "c",
        "verdict": verdict,
        "confidence": "HIGH",
        "note": "reviewed",
        "created_by": "analyst",
        "created_at": created_at,
    }


def test_workflow_records_preserve_history_and_current_verdict_action(
    read_model: ModuleType,
) -> None:
    first = decision("v1", "UNDER_REVIEW", "2026-08-13T01:00:00+00:00")
    latest = decision("v2", "CONFIRMED_C2", "2026-08-13T02:00:00+00:00")
    matching = {
        "id": "a1",
        "candidate_id": "c",
        "verdict_id": "v2",
        "status": "COMPLETED",
        "created_at": "2026-08-13T03:00:00+00:00",
    }
    obsolete = {**matching, "id": "a2", "verdict_id": "v1", "created_at": "later"}
    lookup = {"candidate_id": "c", "fetched_at": "later", "status": "OK"}
    export = {"candidate_id": "c", "created_at": "later", "id": "export"}
    records = {
        "decisions": [
            latest,
            first,
            {**latest, "created_at": "not-a-date"},
            {**latest, "created_at": "2026-08-13T03:00:00"},
            None,
        ],
        "actions": [obsolete, matching],
        "lookups": [lookup, {**lookup, "fetched_at": "earlier"}],
        "misp_actions": [export],
    }
    before = deepcopy(records)
    expected = {
        "c": {
            "verdict_history": [first, latest],
            "current_verdict": latest,
            "action_history": [matching, obsolete],
            "current_action": matching,
            "threat_intelligence": lookup,
            "misp_exports": [export],
        }
    }
    assert read_model._candidate_workflow_index_from_records(records) == expected
    assert records == before
    candidate = {"id": "c", "current_verdict": {"stale": True}}
    assert read_model._with_candidate_workflow(candidate, expected) == {
        **candidate,
        **expected["c"],
    }
    assert read_model._with_candidate_workflow({"id": "other"}, expected) == {"id": "other"}
    assert read_model._candidate_workflow_counts(
        [
            {},
            {"current_verdict": {"verdict": "UNDER_REVIEW"}},
            {"current_verdict": latest},
            {"current_verdict": latest, "current_action": {"status": "IN_PROGRESS"}},
            {"current_verdict": latest, "current_action": matching},
            {"current_verdict": {"verdict": "FALSE_POSITIVE"}},
        ]
    ) == {
        "needs_review": 1,
        "in_review": 1,
        "action_required": 1,
        "action_in_progress": 1,
        "action_completed": 1,
        "false_positive": 1,
        "done": 2,
    }


def test_repository_lookup_keeps_workflow_and_missing_job_behavior(read_model: ModuleType) -> None:
    calls: list[tuple[str, str | None]] = []

    def records(kind: str, candidate_id: str | None) -> list[dict[str, Any]]:
        calls.append((kind, candidate_id))
        return []

    repo = SimpleNamespace(
        list_candidate_decisions=lambda cid: records("decisions", cid),
        list_candidate_actions=lambda cid: records("actions", cid),
        list_candidate_ti_lookups=lambda cid: records("lookups", cid),
        list_candidate_misp_actions=lambda cid: records("misp_actions", cid),
        get_candidate=lambda cid: ("job", {"id": cid}),
        get_job_summary=lambda jid: {"id": jid},
    )
    assert read_model._find_candidate(repo, "c") == ({"id": "job"}, {"id": "c"})
    assert calls == [(kind, "c") for kind in ("decisions", "actions", "lookups", "misp_actions")]
    repo.get_job_summary = lambda jid: None
    assert read_model._find_candidate(repo, "c") is None
    repo.get_candidate = lambda cid: None
    assert read_model._find_candidate(repo, "missing") is None


@pytest.mark.parametrize("value,expected", [(None, 0), ([], 0), ("bad", 0), (True, 1), ("3", 3)])
def test_integer_normalization(read_model: ModuleType, value: Any, expected: int) -> None:
    assert read_model._integer(value) == expected


def test_ordinary_sort_and_invalid_sort_error(read_model: ModuleType) -> None:
    from c2hunter_controller.api_errors import ApiError

    items = [
        {"candidate_ip": "203.0.113.2", "score": None},
        {"candidate_ip": "203.0.113.10", "score": "9"},
    ]
    read_model._sort_candidate_list(items, "candidate_ip")
    assert items[0]["candidate_ip"] == "203.0.113.10"
    read_model._sort_candidate_list(items, "score")
    assert items[0]["score"] is None
    with pytest.raises(ApiError) as error:
        read_model._sort_candidate_list(items, "unknown")
    assert (error.value.status, error.value.code, error.value.message) == (
        422,
        "INVALID_SORT",
        "허용되지 않은 정렬 필드",
    )


def test_malformed_workflow_preserves_controller_logger_hook(
    read_model: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    import logging

    calls: list[tuple[Any, ...]] = []
    controller_logger = logging.getLogger("c2hunter_controller.app")
    assert read_model.logger is controller_logger
    monkeypatch.setattr(controller_logger, "warning", lambda *args: calls.append(args))
    assert (
        read_model._candidate_workflow_index_from_records(
            {
                "decisions": [{"id": "bad", "candidate_id": "c"}],
                "actions": [],
                "lookups": [],
                "misp_actions": [],
            }
        )
        == {}
    )
    assert calls == [("Ignoring malformed candidate decision id=%r candidate_id=%r", "bad", "c")]
