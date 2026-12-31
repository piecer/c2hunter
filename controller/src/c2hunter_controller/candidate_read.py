"""Candidate projections, TI ranking and workflow read models.

The compatibility logger keeps existing controller log filters and method hooks.
Repository is type-only: importing this module does not initialize storage or HTTP.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import TYPE_CHECKING, Any

from .api_errors import ApiError
from .jobs import summarize_job_traffic
from .observation_publication import candidate_fields

if TYPE_CHECKING:
    from .repository_ports import CandidateDetailReader, WorkflowReader

logger = logging.getLogger("c2hunter_controller.app")


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list | tuple | set):
        return []
    return sorted({str(item) for item in value if item is not None and str(item)})


def _dict_list(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list | tuple):
        return []
    return [item for item in value if isinstance(item, dict)]


def _retained_traffic(job: dict[str, Any], peer: str) -> dict[str, Any]:
    raw = job.get("flow_records")
    if not isinstance(raw, list):
        raw = []
    records = [item for item in raw if isinstance(item, dict)]
    return summarize_job_traffic(records, job.get("analysis", {}), {peer}).get(peer, {})


def _public_candidate(
    candidate: dict[str, Any], job: dict[str, Any], *, include_traffic: bool = False
) -> dict[str, Any]:
    """Expose a stable candidate contract plus bounded traffic-derived context."""
    candidate = candidate_fields(candidate, reject=False)
    hosts = _string_list(candidate.get("hosts") or candidate.get("internal_hosts"))
    sensors = _string_list(candidate.get("sensors") or candidate.get("sensor_ids"))
    evidence = _dict_list(candidate.get("evidence"))
    adjustments = _dict_list(candidate.get("adjustments"))
    traffic: dict[str, Any] = {
        "protocols": candidate.get("protocols") or [],
        "ports": candidate.get("ports") or [],
        "domains": candidate.get("domains") or [],
        "flow_count": int(candidate.get("flow_count", 0) or 0),
        "packet_count": int(candidate.get("packet_count", 0) or 0),
        "byte_count": int(candidate.get("byte_count", 0) or 0),
        "traffic_buckets": candidate.get("traffic_buckets") or [],
        "traffic_series": candidate.get("traffic_series") or [],
    }
    if include_traffic and not traffic["traffic_buckets"]:
        traffic.update(_retained_traffic(job, str(candidate.get("candidate_ip", ""))))
    related_targets = (
        set(_string_list(candidate.get("related_attack_targets")))
        | set(_string_list(traffic.get("related_attack_targets")))
        | {
            str(metrics["attack_target"])
            for item in evidence
            if isinstance(item, dict)
            and isinstance((metrics := item.get("metrics")), dict)
            and metrics.get("attack_target")
        }
    )
    return {
        **candidate,
        "job_id": job["id"],
        "hosts": hosts,
        "internal_hosts": hosts,
        "distinct_internal_hosts": len(hosts),
        "sensors": sensors,
        "sensor_ids": sensors,
        "evidence": evidence,
        "evidence_count": len(evidence),
        "adjustments": adjustments,
        **traffic,
        "related_attack_targets": sorted(related_targets),
        "workflow_status": _candidate_workflow_status(candidate),
        "action_status": _candidate_action_status(candidate),
    }


def _integer(value: object) -> int:
    if not isinstance(value, str | int | float | bool):
        return 0
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _candidate_ti_assessment(candidate: dict[str, Any]) -> dict[str, Any]:
    lookup = candidate.get("threat_intelligence")
    if not isinstance(lookup, dict):
        return {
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
    providers = lookup.get("providers")
    provider_map = providers if isinstance(providers, dict) else {}
    configured_provider_map = {
        name: provider
        for name, provider in provider_map.items()
        if isinstance(provider, dict)
        and str(provider.get("status", "")).upper() != "NOT_CONFIGURED"
    }
    summary = lookup.get("summary")
    summary_map = summary if isinstance(summary, dict) else {}
    raw_vt = provider_map.get("virustotal")
    vt = raw_vt if isinstance(raw_vt, dict) else {}
    raw_abuse = provider_map.get("abuseipdb")
    abuse = raw_abuse if isinstance(raw_abuse, dict) else {}
    raw_misp = provider_map.get("misp")
    misp = raw_misp if isinstance(raw_misp, dict) else {}
    malicious = _integer(vt.get("malicious", summary_map.get("malicious")))
    suspicious = _integer(vt.get("suspicious", summary_map.get("suspicious")))
    abuse_score = _integer(
        abuse.get("abuse_confidence_score", summary_map.get("abuse_confidence_score"))
    )
    misp_events = _integer(misp.get("event_count", summary_map.get("misp_event_count")))
    positive_providers = sum((malicious + suspicious > 0, abuse_score > 0, misp_events > 0))
    status = str(lookup.get("status") or "FAILED").upper()
    signal = "POSITIVE" if positive_providers else "NO_SIGNAL"
    if not configured_provider_map:
        signal = "UNKNOWN"
    elif status in {"PENDING", "PARTIAL", "FAILED"}:
        signal = "INCOMPLETE"
    return {
        "status": status,
        "signal": signal,
        "configured_providers": len(configured_provider_map),
        "successful_providers": sum(
            isinstance(provider, dict) and str(provider.get("status", "")).upper() == "OK"
            for provider in configured_provider_map.values()
        ),
        "positive_providers": positive_providers,
        "virustotal_malicious": malicious,
        "virustotal_suspicious": suspicious,
        "abuse_confidence_score": abuse_score,
        "misp_event_count": misp_events,
        "fetched_at": lookup.get("fetched_at"),
    }


def _candidate_list_projection(candidate: dict[str, Any]) -> dict[str, Any]:
    result = dict(candidate_fields(candidate, reject=False))
    result["ti_assessment"] = _candidate_ti_assessment(result)
    return result


def _collapse_candidate_occurrences(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, tuple[dict[str, Any], int]] = {}
    for item in items:
        candidate_id = str(item.get("id", ""))
        candidate_ip = str(item.get("candidate_ip") or "")
        group_key = candidate_ip or f"candidate:{candidate_id}"
        existing = grouped.get(group_key)
        count = 1 if existing is None else existing[1] + 1
        if existing is None or (str(item.get("last_seen", "")), candidate_id) > (
            str(existing[0].get("last_seen", "")),
            str(existing[0].get("id", "")),
        ):
            grouped[group_key] = (item, count)
        else:
            grouped[group_key] = (existing[0], count)
    collapsed: list[dict[str, Any]] = []
    for item, count in grouped.values():
        projected = dict(item)
        projected["occurrence_count"] = count
        projected["duplicate_count"] = count - 1
        collapsed.append(projected)
    return collapsed


def _candidate_ti_priority(candidate: dict[str, Any]) -> tuple[int, int, int, int, float, str]:
    assessment = candidate["ti_assessment"]
    return (
        int(assessment["misp_event_count"] > 0),
        int(assessment["positive_providers"]),
        int(assessment["virustotal_malicious"]) + int(assessment["virustotal_suspicious"]),
        int(assessment["abuse_confidence_score"]),
        float(candidate.get("score", 0) or 0),
        str(candidate.get("last_seen", "")),
    )


def _filter_candidate_ti(
    items: list[dict[str, Any]], ti_filter: str | None
) -> list[dict[str, Any]]:
    if ti_filter == "POSITIVE":
        return [item for item in items if item["ti_assessment"]["positive_providers"] > 0]
    if ti_filter == "MISP_MATCH":
        return [item for item in items if item["ti_assessment"]["misp_event_count"] > 0]
    if ti_filter == "INCOMPLETE":
        return [item for item in items if item["ti_assessment"]["signal"] == "INCOMPLETE"]
    return items


def _sort_candidate_list(items: list[dict[str, Any]], sort: str) -> None:
    descending = sort.startswith("-")
    field = sort.removeprefix("-")
    if field == "ti_priority":
        items.sort(key=lambda item: str(item.get("id", "")))
        items.sort(key=_candidate_ti_priority, reverse=descending)
        return
    if field not in {"score", "candidate_ip", "first_seen", "last_seen", "severity"}:
        raise ApiError(422, "INVALID_SORT", "허용되지 않은 정렬 필드")
    if field == "score":
        items.sort(key=lambda item: float(item.get(field, 0) or 0), reverse=descending)
    else:
        items.sort(key=lambda item: str(item.get(field, "")), reverse=descending)


def _find_candidate(
    repo: CandidateDetailReader, candidate_id: str
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    workflow = _candidate_workflow_index(repo, candidate_id)
    return _candidate_target(repo, candidate_id, workflow=workflow)


def _candidate_target(
    repo: CandidateDetailReader, candidate_id: str, *, workflow: dict[str, dict[str, Any]]
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    found = repo.get_candidate(candidate_id)
    if found is None:
        return None
    job_id, candidate = found
    job = repo.get_job_summary(job_id)
    if job is None:
        return None
    # Even an empty overlay requires the stored candidate's own ID.
    return job, _with_candidate_workflow(candidate, workflow)


_VALID_CANDIDATE_VERDICTS = {"CONFIRMED_C2", "FALSE_POSITIVE", "UNDER_REVIEW"}
_VALID_CANDIDATE_CONFIDENCES = {"CONFIRMED", "HIGH", "MEDIUM", "LOW"}


def _valid_candidate_decision(decision: object) -> bool:
    if not isinstance(decision, dict):
        return False
    required_string_fields = (
        "id",
        "candidate_id",
        "verdict",
        "confidence",
        "note",
        "created_by",
        "created_at",
    )
    if not all(
        isinstance(decision.get(field), str) and bool(decision.get(field))
        for field in required_string_fields
    ):
        return False
    try:
        created_at = datetime.fromisoformat(decision["created_at"])
    except ValueError:
        return False
    return (
        decision["verdict"] in _VALID_CANDIDATE_VERDICTS
        and decision["confidence"] in _VALID_CANDIDATE_CONFIDENCES
        and created_at.utcoffset() is not None
    )


def _candidate_workflow_index(
    repo: WorkflowReader, candidate_id: str | None = None
) -> dict[str, dict[str, Any]]:
    return _candidate_workflow_index_from_records(
        {
            "decisions": repo.list_candidate_decisions(candidate_id),
            "actions": repo.list_candidate_actions(candidate_id),
            "lookups": repo.list_candidate_ti_lookups(candidate_id),
            "misp_actions": repo.list_candidate_misp_actions(candidate_id),
        }
    )


def _candidate_workflow_index_from_records(
    records: dict[str, list[dict[str, Any]]],
) -> dict[str, dict[str, Any]]:
    workflow: dict[str, dict[str, Any]] = {}
    decisions: list[dict[str, Any]] = []
    for decision in records["decisions"]:
        if not _valid_candidate_decision(decision):
            logger.warning(
                "Ignoring malformed candidate decision id=%r candidate_id=%r",
                decision.get("id") if isinstance(decision, dict) else None,
                decision.get("candidate_id") if isinstance(decision, dict) else None,
            )
            continue
        decisions.append(decision)
    decisions.sort(key=lambda item: item["created_at"])
    for decision in decisions:
        entry = workflow.setdefault(str(decision["candidate_id"]), {})
        entry.setdefault("verdict_history", []).append(decision)
        entry["current_verdict"] = decision
    candidate_actions = sorted(records["actions"], key=lambda item: str(item["created_at"]))
    for action in candidate_actions:
        entry = workflow.setdefault(str(action["candidate_id"]), {})
        entry.setdefault("action_history", []).append(action)
        current_verdict = entry.get("current_verdict")
        if isinstance(current_verdict, dict) and action.get("verdict_id") == current_verdict.get(
            "id"
        ):
            entry["current_action"] = action
    lookups = sorted(records["lookups"], key=lambda item: str(item["fetched_at"]))
    for lookup in lookups:
        workflow.setdefault(str(lookup["candidate_id"]), {})["threat_intelligence"] = lookup
    actions = sorted(records["misp_actions"], key=lambda item: str(item["created_at"]))
    for action in actions:
        entry = workflow.setdefault(str(action["candidate_id"]), {})
        entry.setdefault("misp_exports", []).append(action)
    return workflow


def _with_candidate_workflow(
    candidate: dict[str, Any], workflow: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    return {**candidate, **workflow.get(str(candidate["id"]), {})}


def _candidate_verdict(candidate: dict[str, Any]) -> str:
    current = candidate.get("current_verdict")
    return str(current.get("verdict")) if isinstance(current, dict) else "UNREVIEWED"


def _candidate_workflow_status(candidate: dict[str, Any]) -> str:
    verdict = _candidate_verdict(candidate)
    if verdict == "CONFIRMED_C2":
        return {
            "IN_PROGRESS": "ACTION_IN_PROGRESS",
            "COMPLETED": "ACTION_COMPLETED",
        }.get(_candidate_action_status(candidate), "ACTION_REQUIRED")
    return {
        "UNREVIEWED": "NEEDS_REVIEW",
        "UNDER_REVIEW": "IN_REVIEW",
        "FALSE_POSITIVE": "FALSE_POSITIVE",
    }[verdict]


def _candidate_action_status(candidate: dict[str, Any]) -> str:
    current = candidate.get("current_action")
    if isinstance(current, dict):
        return str(current.get("status") or "PENDING")
    return "PENDING" if _candidate_verdict(candidate) == "CONFIRMED_C2" else "NOT_REQUIRED"


def _candidate_workflow_counts(candidates: list[dict[str, Any]]) -> dict[str, int]:
    statuses = [_candidate_workflow_status(candidate) for candidate in candidates]
    return {
        "needs_review": statuses.count("NEEDS_REVIEW"),
        "in_review": statuses.count("IN_REVIEW"),
        "action_required": statuses.count("ACTION_REQUIRED"),
        "action_in_progress": statuses.count("ACTION_IN_PROGRESS"),
        "action_completed": statuses.count("ACTION_COMPLETED"),
        "false_positive": statuses.count("FALSE_POSITIVE"),
        "done": statuses.count("ACTION_COMPLETED") + statuses.count("FALSE_POSITIVE"),
    }
