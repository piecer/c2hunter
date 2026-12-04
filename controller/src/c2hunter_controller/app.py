from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import secrets
import tempfile
import threading
import uuid
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor, wait
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from time import perf_counter, sleep
from typing import Annotated, Any, Literal, cast
from urllib.parse import urlsplit

from c2hunter_analysis.candidate_selection import candidate_limit
from c2hunter_analysis.network_coverage import (
    attach_network_coverage_context,
    network_coverage_context,
)
from c2hunter_analysis.pcap import (
    PcapParseError,
    bounded_pcap_prefix,
    find_pcap_record,
    parse_pcap,
)
from c2hunter_analysis.pcap_export import open_export_capture
from c2hunter_analysis.pcap_postings import (
    PCAP_FILTER_CONTRACT_VERSION,
    PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION,
    PCAP_POSTING_INDEX_SCHEMA_VERSION,
)
from fastapi import FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response, StreamingResponse
from prometheus_client import (
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
)
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from .ai_analysis import (
    AIAnalysisError,
    AIAnalysisService,
    CandidateAssessment,
    CandidateEvidenceBundle,
    ModelGateway,
)
from .ai_artifacts import AIArtifactError, AIArtifactService, build_ai_artifacts
from .ai_feedback import AIFeedbackError, AIFeedbackService
from .ai_gateway import create_model_gateway
from .ai_queueing import (
    AIAnalysisTaskQueue,
    InlineAIAnalysisTaskQueue,
    RedisAIAnalysisTaskQueue,
)
from .allowlist_api import allowlist_router
from .api_errors import ApiError
from .auth_http import AccountBoundary
from .auth_http_routes import account_router, auth_error_handler
from .auth_job_context import current_job_audit
from .auth_job_runtime import wire_job_audit
from .auth_models import AuthError
from .auth_runtime import build_auth_store
from .auth_store import AuthStore
from .capture_limits import allocate_sensor_limit, limit_flow_records
from .config import Settings
from .detection_guidance import build_detection_guidance
from .detector_weight_presets_api import detector_weight_preset_router
from .flow_review import (
    filter_flows,
    flow_id,
    label_snapshot,
    payload_ascii,
)
from .integrations import (
    IntegrationError,
    JsonHttpClient,
    MispClient,
    MispPublisher,
    SerializedJsonHttpClient,
    SerializedRequestGate,
    ThreatIntelLookup,
    ThreatIntelService,
)
from .jobs import (
    TERMINAL,
    JobState,
    StateMachine,
    build_job,
    calculate,
    summarize_candidate_traffic,
)
from .logging import install_access_log_redaction
from .operations_api import operations_router
from .payload_signatures_api import payload_signature_router
from .pcap import (
    build_capture_result,
    build_capture_to_sink,
    compile_packet_predicate,
    filter_records,
)
from .pcap_export_metrics import PcapExportMetrics
from .pcap_export_queue import (
    ExportPrincipalLimitError,
    ExportQueueFullError,
    ExportQueueStorageError,
    ExportSourceChangedError,
    PcapExportQueue,
)
from .pcap_export_service import (
    PcapExportDependencies,
    PcapExportExecutor,
    adapt_sync_export,
    build_async_job,
    choose_execution_mode,
    public_job,
    request_fingerprint,
)
from .pcap_indexed_export import create_indexed_match_factory_from_settings
from .pcap_offset_index import build_offline_upload_index
from .pcap_offset_index_metrics import PcapOffsetIndexMetrics
from .pcap_preparation_worker import PcapPreparationWorker, attach_ddos_coverage_context
from .pcap_stream import (
    open_bounded_verified_capture,
)
from .production import MinioBlobStore, PostgresRepository
from .queueing import ControllerQueue, MemoryControllerQueue, RedisControllerQueue
from .reanalysis_selection import prepare_reanalysis_traffic
from .repositories import (
    ArtifactMissingError,
    ArtifactStorageError,
    CaptureSource,
    MemoryRepository,
    Repository,
)
from .schemas import (
    AIAnalysisRunCancel,
    AIAnalysisRunCreate,
    AIAnalysisRunListResponse,
    AIAnalysisRunResponse,
    AIArtifactReview,
    AIFeedbackCreate,
    AISelectionPage,
    AnalysisJobCreate,
    AnalysisJobUpdate,
    AnalysisParameters,
    CancelRequest,
    CandidateActionCreate,
    CandidateBulkOperationCreate,
    CandidateUpdate,
    CandidateVerdictCreate,
    CaptureParameters,
    DDoSAttackReport,
    DDoSNormalReference,
    DevLoginRequest,
    EnrollmentClaim,
    EnrollmentClaimResponse,
    EnrollmentCreate,
    EnrollmentCreateResponse,
    FlowBatchCreate,
    FlowLabelCreate,
    Heartbeat,
    IntegrationSettingsUpdate,
    MispExportCreate,
    PcapAnalysisJobCreate,
    PcapExportCancel,
    PcapExportCreate,
    PcapExportJobResponse,
    PcapExportResponse,
    ReanalysisRequest,
    SensorConfigurationResponse,
    SensorConfigurationUpdate,
    SensorPcapListResponse,
    SensorPcapUploadResponse,
    SensorRegistration,
)
from .security import (
    FixedWindowRateLimiter,
    Role,
    SecurityError,
    SessionStore,
    TokenAuthenticator,
    is_enrollment_claim,
    require_role,
    required_role,
    trusted_client_ip,
)
from .sensor_groups_api import sensor_group_router
from .sensor_pcap_api import public_sensor_pcap_metadata
from .storage import ClickHouseFlowStore, FlowStore, MemoryFlowStore

logger = logging.getLogger(__name__)
install_access_log_redaction()


def _request_id(request: Request) -> str:
    return str(getattr(request.state, "request_id", ""))


def _error(
    request: Request, status: int, code: str, message: str, details: Any = None
) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={
            "error": {
                "code": code,
                "message": message,
                "details": details,
                "request_id": _request_id(request),
            }
        },
    )


def _page(items: list[dict[str, Any]], page: int, page_size: int) -> dict[str, Any]:
    start = (page - 1) * page_size
    return {
        "items": items[start : start + page_size],
        "page": page,
        "page_size": page_size,
        "total": len(items),
    }


def _public_job(job: dict[str, Any]) -> dict[str, Any]:
    """Never return retained packets or detector snapshots in control-plane responses."""
    from .pcap_attack_guidance_schema import project_job_guidance

    if "pcap_attack_guidance" in job or "pcap_attack_guidance_summary" not in job:
        job = project_job_guidance(job)
    public = {
        key: value
        for key, value in job.items()
        if key
        not in {
            "flow_records",
            "payload_signatures",
            "volatile_capture",
            "message_id",
            "receipt",
            "preparation_attempt",
            "preparation_lease_token",
            "ddos_reference_snapshot",
            "ddos_reference_binding",
            "ddos_request_binding",
            "reanalysis_request_binding",
        }
    }
    processing = public.get("processing")
    if isinstance(processing, dict):
        public_processing = dict(processing)
        public_processing.pop("lease_token", None)
        public_processing.pop("lease_expires_at", None)
        public_processing.pop("analysis_claim_token", None)
        public_processing.pop("analysis_lease_expires_at", None)
        public_processing["phase"] = {
            "ANALYSIS_ENQUEUE_PENDING": "PARSING",
            "ANALYSIS_CLAIMED": "ANALYSIS_QUEUED",
        }.get(str(public_processing.get("phase")), public_processing.get("phase"))
        public["processing"] = public_processing
    return public


def _public_ai_run(run: dict[str, Any]) -> dict[str, Any]:
    from .historical_ai_http import public_run

    return public_run(run)


def _validated_ddos_report(value: object, job: dict[str, Any] | None = None) -> dict[str, Any]:
    report = DDoSAttackReport.model_validate(value)
    result = report.model_dump(mode="json", exclude_unset=True)
    if job is not None:
        from c2hunter_analysis.ddos_signatures import load_reference

        snapshot = load_reference(job)
        expected = snapshot["reference"] if snapshot is not None else None
        if expected is not None and report.version != "ddos-attack-report-v4":
            raise ValueError("selected reference requires an evaluated report")
        if report.version == "ddos-attack-report-v4" and result["normal_reference"] != expected:
            raise ValueError("report reference disagrees with admitted snapshot")
        for finding in result["findings"]:
            for candidate in finding.get("signature_candidates", []):
                actual = candidate.get("evaluation", {}).get("normal", {}).get("reference")
                if actual != expected:
                    raise ValueError("report reference disagrees with admitted snapshot")
    return result


def _ddos_summary(report: dict[str, Any]) -> dict[str, Any]:
    summary = report["summary"]
    return {
        "verdict": report["verdict"],
        "confidence": report["confidence"],
        "finding_count": summary["finding_count"],
        "primary_attack_type": summary["primary_attack_type"],
        "primary_objective": summary["primary_objective"],
        "coverage_complete": summary["coverage_complete"],
    }


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list | tuple | set):
        return []
    return sorted({str(item) for item in value if item is not None and str(item)})


def _public_candidate(
    candidate: dict[str, Any], job: dict[str, Any], *, include_traffic: bool = False
) -> dict[str, Any]:
    """Expose a stable candidate contract plus bounded traffic-derived context."""
    hosts = _string_list(candidate.get("hosts") or candidate.get("internal_hosts"))
    sensors = _string_list(candidate.get("sensors") or candidate.get("sensor_ids"))
    raw_evidence = candidate.get("evidence")
    evidence: list[dict[str, Any]] = (
        [item for item in raw_evidence if isinstance(item, dict)]
        if isinstance(raw_evidence, list | tuple)
        else []
    )
    raw_adjustments = candidate.get("adjustments")
    adjustments: list[dict[str, Any]] = (
        [item for item in raw_adjustments if isinstance(item, dict)]
        if isinstance(raw_adjustments, list | tuple)
        else []
    )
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
        raw_records = job.get("flow_records")
        records: list[dict[str, Any]] = (
            [item for item in raw_records if isinstance(item, dict)]
            if isinstance(raw_records, list)
            else []
        )
        traffic.update(
            summarize_candidate_traffic(records, {str(candidate.get("candidate_ip", ""))}).get(
                str(candidate.get("candidate_ip", "")), {}
            )
        )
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
    result = dict(candidate)
    result["ti_assessment"] = _candidate_ti_assessment(candidate)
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
    repo: Repository, candidate_id: str
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    workflow = _candidate_workflow_index(repo, candidate_id)
    found = repo.get_candidate(candidate_id)
    if found is None:
        return None
    job_id, candidate = found
    job = repo.get_job_summary(job_id)
    if job is None:
        return None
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
    repo: Repository, candidate_id: str | None = None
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


def _request_actor(request: Request) -> str:
    principal = getattr(request.state, "principal", None)
    return str(getattr(principal, "subject", "system"))


def _utc_datetime(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _dashboard_snapshot(
    repo: Repository,
    now: datetime | None = None,
    heartbeat_timeout_seconds: int = 30,
) -> dict[str, Any]:
    generated_at = (now or datetime.now(UTC)).astimezone(UTC)
    window_start = generated_at - timedelta(hours=24)
    sensors = repo.list_sensors()
    jobs = repo.list_jobs()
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

    active_statuses = {
        "WAITING_FOR_SENSOR",
        "CAPTURING",
        "UPLOADING",
        "INGESTING",
        "ANALYZING",
    }
    sensor_status_by_id: dict[str, str] = {}
    for sensor in sensors:
        status = str(sensor.get("derived_status") or sensor.get("status") or "UNKNOWN").upper()
        last_heartbeat = _utc_datetime(sensor.get("last_heartbeat_at"))
        if last_heartbeat is not None and generated_at - last_heartbeat > timedelta(
            seconds=heartbeat_timeout_seconds
        ):
            status = "OFFLINE"
        sensor_status_by_id[str(sensor["sensor_id"])] = status
    sensor_statuses = list(sensor_status_by_id.values())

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
    severity_counts = {
        severity: sum(
            str(candidate.get("severity", "LOW")).upper() == severity
            for candidate in threat_candidates
        )
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    }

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

    workflow_counts = _candidate_workflow_counts(threat_candidates)
    priority_candidates = sorted(
        (
            candidate
            for candidate in threat_candidates
            if _candidate_workflow_status(candidate)
            in {"NEEDS_REVIEW", "IN_REVIEW", "ACTION_REQUIRED", "ACTION_IN_PROGRESS"}
        ),
        key=lambda candidate: str(candidate.get("last_seen", "")),
        reverse=True,
    )[:5]
    recent_analyses = sorted(
        jobs,
        key=lambda job: str(job.get("created_at", "")),
        reverse=True,
    )[:5]

    sensor_attention: list[dict[str, Any]] = []
    analysis_attention: list[dict[str, Any]] = []
    candidate_attention: list[dict[str, Any]] = []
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

    attention = (
        sensor_attention[:3]
        + analysis_attention[:3]
        + candidate_attention[:2]
        + sensor_attention[3:]
        + analysis_attention[3:]
        + candidate_attention[2:]
    )[:8]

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
        "analyses": {
            "total": len(jobs),
            "active": sum(str(job.get("status")) in active_statuses for job in jobs),
            "by_status": {
                status: sum(job.get("status") == status for job in jobs)
                for status in active_statuses
            },
            "completed_24h": sum(
                job.get("status") == "COMPLETED"
                and (_utc_datetime(job.get("completed_at")) or datetime.min.replace(tzinfo=UTC))
                >= window_start
                for job in jobs
            ),
            "failed_24h": sum(
                job.get("status") == "FAILED"
                and (_utc_datetime(job.get("completed_at")) or datetime.min.replace(tzinfo=UTC))
                >= window_start
                for job in jobs
            ),
            "partially_completed_24h": sum(
                job.get("status") == "PARTIALLY_COMPLETED"
                and (_utc_datetime(job.get("completed_at")) or datetime.min.replace(tzinfo=UTC))
                >= window_start
                for job in jobs
            ),
        },
        "candidates": {
            "total": len(threat_candidates),
            "communication_status": len(communication_status_candidates),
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
        "candidate_trend": [
            {"hour": hour.isoformat(), "count": trend_counts[hour]} for hour in trend_hours
        ],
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
        "attention": attention[:8],
    }


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _metrics_path(path: str) -> str:
    prefix = "/api/v1/sensor-enrollments/"
    if path.startswith(prefix) and path.endswith("/claim"):
        return "/api/v1/sensor-enrollments/{token}/claim"
    return path


def _public_enrollment(enrollment: dict[str, Any], now: datetime) -> dict[str, Any]:
    public = {key: value for key, value in enrollment.items() if key != "token_hash"}
    if enrollment.get("revoked_at"):
        status = "REVOKED"
    elif enrollment.get("claimed_at"):
        status = "CLAIMED"
    elif datetime.fromisoformat(enrollment["expires_at"]) <= now:
        status = "EXPIRED"
    else:
        status = "PENDING"
    return {**public, "status": status}


def _raw_packet_hex_size(value: Any) -> int:
    raw_packet = str(value)
    if len(raw_packet) % 2 or any(
        character not in "0123456789abcdefABCDEF" for character in raw_packet
    ):
        raise ValueError("retained raw packet is not valid hexadecimal data")
    return len(raw_packet) // 2


def _is_sha256_hex_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdefABCDEF" for character in value)
    )


def _close_capture_source_preserving_primary(source: CaptureSource, context: str) -> None:
    if source.closed:
        return
    try:
        source.close()
    except BaseException:
        logger.debug("%s; preserving primary failure", context, exc_info=True)


PCAP_EXPORT_STAGES = ("source_read", "hash", "frame", "decode", "filter", "write", "save")


@contextmanager
def _measure_pcap_export_stage(stage_seconds: dict[str, float], stage: str) -> Iterator[None]:
    started = perf_counter()
    try:
        yield
    finally:
        stage_seconds[stage] = stage_seconds.get(stage, 0.0) + perf_counter() - started


def create_app(
    settings: Settings | None = None,
    repository: Repository | None = None,
    *,
    flow_store: FlowStore | None = None,
    queue: ControllerQueue | None = None,
    threat_intel_service: ThreatIntelLookup | None = None,
    misp_client: MispPublisher | None = None,
    ai_gateway: ModelGateway | None = None,
    ai_task_queue: AIAnalysisTaskQueue | None = None,
    pcap_export_dependencies: PcapExportDependencies | None = None,
    local_analysis_worker_health_path: Path | None = None,
    local_ai_worker_enabled: bool = False,
    auth_store: AuthStore | None = None,
) -> FastAPI:
    config = settings or Settings()
    effective_auth_store = auth_store if auth_store is not None else build_auth_store(config)
    pcap_export_slots = threading.BoundedSemaphore(config.pcap_export_max_concurrent)
    if config.ai_model_endpoint_is_remote:
        logger.warning(
            "AI evidence metadata will be sent to a remote model endpoint: provider=%s host=%s",
            config.ai_model_provider,
            urlsplit(config.ai_model_base_url).hostname,
        )
    if repository is not None:
        repo = repository
    elif config.database_url == "memory://":
        repo = MemoryRepository()
    elif config.database_url.startswith(("postgresql://", "postgres://")):
        if config.s3_endpoint == "memory://":
            raise RuntimeError("PostgreSQL operation requires configured MinIO/S3 storage")
        repo = PostgresRepository(
            config.database_url,
            MinioBlobStore(
                config.s3_endpoint,
                config.s3_access_key,
                config.s3_secret_key,
                config.s3_bucket,
            ),
        )
    else:
        raise RuntimeError(f"unsupported database URL: {config.database_url.split(':', 1)[0]}")
    registry = CollectorRegistry()
    pcap_export_metrics = PcapExportMetrics(registry)
    pcap_export_queue = PcapExportQueue(repo, metrics=pcap_export_metrics)
    default_pcap_export_dependencies = PcapExportDependencies(
        bounded_source_factory=lambda *args, **kwargs: open_bounded_verified_capture(
            *args, **kwargs
        ),
        decoder_factory=lambda *args, **kwargs: open_export_capture(*args, **kwargs),
        predicate_compiler=lambda *args, **kwargs: compile_packet_predicate(*args, **kwargs),
        capture_writer=lambda *args, **kwargs: build_capture_to_sink(*args, **kwargs),
        legacy_prefix_builder=lambda *args, **kwargs: bounded_pcap_prefix(*args, **kwargs),
        legacy_parser=lambda *args, **kwargs: parse_pcap(*args, **kwargs),
        legacy_filter=lambda *args, **kwargs: filter_records(*args, **kwargs),
        legacy_capture_builder=lambda *args, **kwargs: build_capture_result(*args, **kwargs),
        indexed_match_factory=(
            create_indexed_match_factory_from_settings(repo, config)
            if config.pcap_indexed_export_mode != "off"
            else None
        ),
        rollout_observer=pcap_export_metrics.rollout_observer,
        clock=lambda: datetime.now(UTC),
    )
    effective_pcap_export_dependencies = (
        pcap_export_dependencies or default_pcap_export_dependencies
    )
    if effective_pcap_export_dependencies.rollout_observer is None:
        effective_pcap_export_dependencies = replace(
            effective_pcap_export_dependencies,
            rollout_observer=pcap_export_metrics.rollout_observer,
        )
    pcap_export_executor = PcapExportExecutor(
        repo,
        config,
        effective_pcap_export_dependencies,
    )
    if flow_store is not None:
        flows = flow_store
    elif config.clickhouse_url == "memory://":
        flows = MemoryFlowStore()
    else:
        flows = ClickHouseFlowStore(
            config.clickhouse_url,
            database=config.clickhouse_database,
            username=config.clickhouse_user,
            password=config.clickhouse_password,
        )
    if queue is not None:
        work_queue = queue
    elif config.redis_url == "memory://":
        work_queue = MemoryControllerQueue()
    else:
        work_queue = RedisControllerQueue(
            config.redis_url,
            visibility_timeout=config.queue_visibility_timeout_seconds,
        )
    virustotal_key = config.virustotal_api_key.get_secret_value()
    abuseipdb_key = config.abuseipdb_api_key.get_secret_value()
    if threat_intel_service is not None:
        threat_intel = threat_intel_service
    elif virustotal_key or abuseipdb_key:
        threat_intel = ThreatIntelService(
            virustotal_api_key=virustotal_key,
            abuseipdb_api_key=abuseipdb_key,
            abuseipdb_max_age_days=config.abuseipdb_max_age_days,
            http_client=JsonHttpClient(config.threat_intel_timeout_seconds),
        )
    else:
        threat_intel = None
    misp_key = config.misp_api_key.get_secret_value()
    if misp_client is not None:
        misp = misp_client
    elif config.misp_url and misp_key:
        misp = MispClient(
            config.misp_url,
            misp_key,
            http_client=JsonHttpClient(
                config.threat_intel_timeout_seconds,
                verify_tls=config.misp_verify_tls,
            ),
        )
    else:
        misp = None
    gateway = ai_gateway or (
        create_model_gateway(
            provider=config.ai_model_provider,
            base_url=config.ai_model_base_url,
            model=config.ai_model_name,
            api_key=config.ai_model_api_key.get_secret_value(),
            timeout_seconds=config.ai_model_timeout_seconds,
            retries=config.ai_model_retries,
            temperature=config.ai_model_temperature,
            context_tokens=config.ai_model_context_tokens,
            max_output_tokens=config.ai_model_max_output_tokens,
        )
        if config.ai_analysis_enabled
        else None
    )
    ai_service = AIAnalysisService(repo, gateway) if gateway is not None else None
    from .ai_queueing import MemoryAIAnalysisTaskQueue
    from .local_ai_runtime import LocalAIRuntime, LocalAITaskQueue

    if ai_task_queue is not None:
        ai_tasks = ai_task_queue
    elif local_ai_worker_enabled and ai_service is not None:
        if config.redis_url != "memory://":
            raise ValueError("local AI worker requires memory queue configuration")
        ai_tasks = LocalAITaskQueue()
    elif ai_service is not None and config.redis_url == "memory://":
        ai_tasks = InlineAIAnalysisTaskQueue(ai_service.execute)
    elif ai_service is not None:
        ai_tasks = RedisAIAnalysisTaskQueue(config.redis_url)
    else:
        ai_tasks = None
    app = FastAPI(title="C2Hunter Controller", version="0.1.0")
    app.include_router(allowlist_router(repo))
    app.include_router(detector_weight_preset_router(repo))
    app.include_router(payload_signature_router(repo))
    app.include_router(sensor_group_router(repo))
    app.state.settings = config
    app.state.repository = repo
    app.state.flow_store = flows
    app.state.queue = work_queue
    app.state.threat_intel_service = threat_intel
    app.state.misp_client = misp
    app.state.ai_analysis_service = ai_service
    app.state.ai_analysis_queue = ai_tasks
    if local_ai_worker_enabled:
        if ai_service is None or not isinstance(ai_tasks, MemoryAIAnalysisTaskQueue):
            raise ValueError("local AI worker requires enabled AI and a memory task queue")
        local_ai_runtime = LocalAIRuntime(ai_tasks, ai_service)
        app.state.local_ai_runtime = local_ai_runtime
        app.router.add_event_handler("startup", local_ai_runtime.start)
        app.router.add_event_handler("shutdown", local_ai_runtime.stop)

    from .ai_investigation_http import investigation_path, investigation_router
    from .ai_investigation_worker import InvestigationSupervisor, configured_service
    from .ai_job_investigation_http import configured_job_service, job_investigation_router

    investigation_service, investigation_reason = configured_service(
        repo, gateway, bootstrap_local=True
    )
    job_investigation_service, job_investigation_reason = configured_job_service(
        repo,
        gateway,
        bootstrap_local=True,
        enabled=config.ai_job_investigation_enabled and config.ai_analysis_enabled,
    )
    # Distributed/old fleets do not negotiate JOB capability in this slice.
    # configured_job_service already verified explicit schema readiness. Only
    # the actually owned accepting runtime below grants dispatch capability.
    job_dispatch_supported = config.redis_url == "memory://"
    investigation_runtime = (
        InvestigationSupervisor(
            investigation_service,
            job_service=job_investigation_service
            if job_dispatch_supported and config.ai_job_investigation_enabled
            else None,
        )
        if (local_ai_worker_enabled or config.ai_investigation_inline_enabled)
        and config.ai_analysis_enabled
        and investigation_service is not None
        and investigation_service.gateway is not None
        else None
    )
    app.state.investigation_service = investigation_service
    app.state.investigation_runtime = investigation_runtime
    app.state.investigation_drained = True
    app.state.job_investigation_service = job_investigation_service
    if job_investigation_service is not None:
        job_investigation_service.dispatch_available = lambda: (
            config.ai_analysis_enabled
            and job_dispatch_supported
            and investigation_runtime is not None
            and investigation_runtime.accepts_job(job_investigation_service)
        )
    app.include_router(
        job_investigation_router(job_investigation_service, lambda: job_investigation_reason)
    )

    def investigation_dispatch_available() -> bool:
        if not config.ai_analysis_enabled:
            return False
        if investigation_runtime is not None:
            return investigation_runtime.accepting
        # Existing distributed AI-worker owns this durable SQL queue. This is
        # configuration support, NOT a liveness/model-readiness assertion.
        return isinstance(repo, PostgresRepository) and config.redis_url != "memory://"

    if investigation_runtime is not None:

        async def start_investigation_runtime() -> None:
            app.state.investigation_drained = False
            try:
                investigation_runtime.start()
            except BaseException:
                # Failed ASGI startup need not run shutdown handlers. Retain the
                # owner and report its bounded drain here, not a default True.
                if investigation_runtime.owns_thread:
                    # Preserve the primary even if cleanup or its logging fails.
                    try:
                        await stop_investigation_runtime()
                    except BaseException:  # noqa: S110 - logging can mask the primary again
                        # Keep the owner and last proved drain state for shutdown.
                        pass
                else:
                    app.state.investigation_drained = True  # constructor never returned
                raise

        app.router.add_event_handler("startup", start_investigation_runtime)

        async def stop_investigation_runtime() -> None:
            app.state.investigation_drained = await asyncio.to_thread(
                investigation_runtime.close, 2.0
            )
            if not app.state.investigation_drained:
                logger.error("Investigation shutdown retains unresolved worker ownership")

        app.router.add_event_handler("shutdown", stop_investigation_runtime)
    app.include_router(
        investigation_router(
            investigation_service,
            investigation_dispatch_available,
            lambda: investigation_reason,
        )
    )

    def environment_integration_settings() -> dict[str, Any]:
        return {
            "version": 1,
            "virustotal_enabled": bool(virustotal_key or threat_intel_service is not None),
            "abuseipdb_enabled": bool(abuseipdb_key or threat_intel_service is not None),
            "misp_enabled": bool((config.misp_url and misp_key) or misp_client is not None),
            "misp_url": config.misp_url,
            "misp_verify_tls": config.misp_verify_tls,
            "threat_intel_timeout_seconds": config.threat_intel_timeout_seconds,
            "threat_intel_request_delay_seconds": config.threat_intel_request_delay_seconds,
            "abuseipdb_max_age_days": config.abuseipdb_max_age_days,
            "abuseipdb_positive_threshold": 1,
            "candidate_auto_enrichment_enabled": config.candidate_auto_enrichment_limit > 0,
            "candidate_auto_enrichment_limit": config.candidate_auto_enrichment_limit,
            "candidate_auto_enrichment_workers": config.candidate_auto_enrichment_workers,
            "candidate_auto_enrichment_queue_capacity": (
                config.candidate_auto_enrichment_queue_capacity
            ),
            "management_event_id": config.misp_default_event_id,
            "management_auto_register": False,
            "immediate_action_event_id": "",
            "immediate_action_auto_register": False,
            "immediate_action_min_positive_providers": 2,
            "updated_by": "ENVIRONMENT_IMPORT",
            "updated_at": datetime.now(UTC).isoformat(),
        }

    imported_settings = repo.get_integration_settings()
    if imported_settings is None:
        imported_settings, _ = repo.save_integration_settings(
            environment_integration_settings(), expected_version=0
        )

    def integration_settings() -> dict[str, Any]:
        stored = repo.get_integration_settings() or imported_settings
        return {**environment_integration_settings(), **(stored or {})}

    def threat_intel_for(policy: dict[str, Any]) -> ThreatIntelLookup | None:
        if not policy.get("virustotal_enabled") and not policy.get("abuseipdb_enabled"):
            return None
        if threat_intel_service is not None:
            return threat_intel_service
        virustotal = virustotal_key if policy.get("virustotal_enabled") else ""
        abuseipdb = abuseipdb_key if policy.get("abuseipdb_enabled") else ""
        if not virustotal and not abuseipdb:
            return None
        return ThreatIntelService(
            virustotal_api_key=virustotal,
            abuseipdb_api_key=abuseipdb,
            abuseipdb_max_age_days=int(policy["abuseipdb_max_age_days"]),
            http_client=SerializedJsonHttpClient(
                JsonHttpClient(float(policy["threat_intel_timeout_seconds"])),
                external_request_gate,
            ),
        )

    def misp_for(policy: dict[str, Any]) -> MispPublisher | None:
        if not policy.get("misp_enabled"):
            return None
        if misp_client is not None:
            return misp_client
        url = str(policy.get("misp_url", ""))
        if not url or not misp_key:
            return None
        return MispClient(
            url,
            misp_key,
            http_client=SerializedJsonHttpClient(
                JsonHttpClient(
                    float(policy["threat_intel_timeout_seconds"]),
                    verify_tls=bool(policy["misp_verify_tls"]),
                ),
                external_request_gate,
            ),
        )

    app.state.integration_settings = integration_settings
    external_request_gate = SerializedRequestGate(
        lambda: float(integration_settings()["threat_intel_request_delay_seconds"])
    )

    def run_threat_intel_lookup(service: ThreatIntelLookup, ip_address: str) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            return service.lookup_ip(ip_address)

        return (
            external_request_gate.run(operation) if service is threat_intel_service else operation()
        )

    def run_misp_lookup(publisher: MispPublisher, ip_address: str) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            return publisher.lookup_ip(ip_address)

        return external_request_gate.run(operation) if publisher is misp_client else operation()

    def run_misp_export(
        publisher: MispPublisher, event_id: str, ip_address: str, comment: str
    ) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            return publisher.add_ip_attribute(event_id, ip_address, comment)

        return external_request_gate.run(operation) if publisher is misp_client else operation()

    candidate_action_lock = threading.Lock()
    misp_export_lock = threading.Lock()
    startup_integration_settings = integration_settings()
    enrichment_runtime_workers = int(
        startup_integration_settings["candidate_auto_enrichment_workers"]
    )
    enrichment_runtime_queue_capacity = int(
        startup_integration_settings["candidate_auto_enrichment_queue_capacity"]
    )
    enrichment_executor = ThreadPoolExecutor(
        max_workers=enrichment_runtime_workers,
        thread_name_prefix="candidate-ti",
    )
    retired_enrichment_executors: list[ThreadPoolExecutor] = []
    enrichment_futures: set[Future[Any]] = set()
    enrichment_lock = threading.Lock()
    enrichment_lifecycle_lock = threading.Lock()
    enrichment_stopping = threading.Event()
    enrichment_repository_lock = threading.Lock()
    enrichment_repositories: list[PostgresRepository] = []
    enrichment_repository_local = threading.local()
    enrichment_capacity = threading.BoundedSemaphore(enrichment_runtime_queue_capacity)
    sessions = SessionStore()
    authenticator = TokenAuthenticator(
        sessions,
        viewer_token_sha256=config.viewer_token_sha256,
        analyst_token_sha256=config.analyst_token_sha256,
        admin_token_sha256=config.admin_token_sha256,
    )
    rate_limiter = FixedWindowRateLimiter(config.rate_limit_window_seconds)
    pcap_offset_index_metrics = PcapOffsetIndexMetrics(registry)
    requests = Counter(
        "c2hunter_api_requests_total",
        "API requests",
        ["method", "path", "status"],
        registry=registry,
    )
    latency = Histogram(
        "c2hunter_api_request_duration_seconds", "API request latency", ["path"], registry=registry
    )
    pcap_export_stage_duration = Histogram(
        "c2hunter_pcap_export_stage_duration_seconds",
        "PCAP export stage duration",
        ["stage"],
        registry=registry,
    )
    pcap_export_packets = Counter(
        "c2hunter_pcap_export_packets_total",
        "PCAP export packet volume",
        ["kind"],
        registry=registry,
    )
    pcap_export_bytes = Counter(
        "c2hunter_pcap_export_bytes_total",
        "PCAP export byte volume",
        ["kind"],
        registry=registry,
    )
    ai_enqueue_latency = Histogram(
        "c2hunter_ai_enqueue_duration_seconds",
        "Controller AI Run enqueue duration",
        ["provider"],
        buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5),
        registry=registry,
    )
    ai_queue_waiting_depth = Gauge(
        "c2hunter_ai_queue_waiting_depth",
        "AI Runs waiting for a worker",
        registry=registry,
    )
    ai_enqueue_failures = Counter(
        "c2hunter_ai_enqueue_failures_total",
        "Controller AI enqueue failures",
        ["reason"],
        registry=registry,
    )
    ai_feedback = Counter(
        "c2hunter_ai_feedback_total",
        "Immutable analyst feedback records",
        ["verdict"],
        registry=registry,
    )
    ai_queue_waiting_depth.set(0)

    def safe_ai_metric(operation: Callable[[], None]) -> None:
        try:
            operation()
        except Exception:
            # Telemetry must not alter a persisted Run, feedback record, or original exception.
            logger.debug("AI metric update failed", exc_info=True)

    def safe_pcap_export_metric(operation: Callable[[], None]) -> None:
        try:
            operation()
        except Exception:
            # Export telemetry must never alter artifact generation or the original exception.
            logger.debug("PCAP export metric update failed", exc_info=True)

    def observe_pcap_export_stage(stage: str, seconds: float) -> None:
        safe_pcap_export_metric(lambda: pcap_export_stage_duration.labels(stage).observe(seconds))

    def increment_pcap_export_packets(kind: str, count: int) -> None:
        safe_pcap_export_metric(lambda: pcap_export_packets.labels(kind).inc(count))

    def increment_pcap_export_bytes(kind: str, count: int) -> None:
        safe_pcap_export_metric(lambda: pcap_export_bytes.labels(kind).inc(count))

    app.state.ai_metrics = {
        "enqueue_latency": ai_enqueue_latency,
        "queue_waiting_depth": ai_queue_waiting_depth,
        "enqueue_failures": ai_enqueue_failures,
        "feedback": ai_feedback,
    }
    app.state.pcap_export_metrics = pcap_export_metrics
    app.state.pcap_export_executor = pcap_export_executor
    app.state.metrics_registry = registry
    app.include_router(operations_router(repo, flows, work_queue, registry))
    from ._baseline_storage import BaselineStorageError
    from .baseline_admission import BaselineAdmission
    from .historical_ai import HistoricalAIError
    from .historical_ai_access import HistoricalAccessDenied, public_ai_access
    from .historical_ai_http import saved_pages_router
    from .historical_ai_storage import HistoricalStorageError
    from .historical_baseline_api import BaselineTransport, baseline_router

    app.state.baseline_transport = BaselineTransport()
    app.state.baseline_admission = BaselineAdmission()
    app.include_router(
        baseline_router(repo, app.state.baseline_transport, app.state.baseline_admission)
    )
    app.include_router(saved_pages_router(repo, app.state.baseline_transport))
    app.router.add_event_handler("shutdown", app.state.baseline_transport.shutdown)

    @app.middleware("http")
    async def security(request: Request, call_next: Any) -> Response:
        path = request.url.path
        parts = path.strip("/").split("/")
        baseline_page = (
            request.method == "GET"
            and len(parts) == 5
            and parts[:3] == ["api", "v1", "ai-runs"]
            and parts[4] in {"baseline-comparisons", "baseline-sources"}
        )
        peer_ip = request.client.host if request.client is not None else "unknown"
        client_key = trusted_client_ip(
            peer_ip,
            request.headers.get("x-forwarded-for"),
            config.trusted_proxy_networks,
        )
        try:
            if (
                path.startswith("/api/v1/historical-baselines/") or baseline_page
            ) and not config.api_auth_required:
                raise SecurityError(403, "BASELINE_AUTH_REQUIRED", "인증이 필요합니다")
            if request.method == "POST" and path == "/api/v1/auth/dev-login":
                rate_limiter.check("dev-login", client_key, config.dev_login_rate_limit)
            if is_enrollment_claim(request.method, path):
                rate_limiter.check(
                    "enrollment-claim", client_key, config.enrollment_claim_rate_limit
                )
            investigation_request = investigation_path(path)
            minimum_role = (
                Role.ANALYST
                if baseline_page or investigation_request
                else required_role(request.method, path)
            )
            if (config.api_auth_required or investigation_request) and minimum_role is not None:
                if getattr(request.state, "account_boundary_verified", False):
                    principal = getattr(request.state, "principal", None)
                    if principal is None:
                        return cast(Response, await call_next(request))
                else:
                    principal = authenticator.authenticate(request.headers.get("authorization"))
                if not getattr(request.state, "account_boundary_verified", False):
                    require_role(principal, minimum_role)
                request.state.principal = principal
                if request.method == "POST" and path in {
                    "/api/v1/analysis-jobs",
                    "/api/v1/pcap-analysis-jobs",
                    "/api/v1/pcap-exports",
                }:
                    rate_limiter.check(
                        "analysis-job", principal.subject, config.analysis_job_rate_limit
                    )
        except SecurityError as exc:
            response = _error(request, exc.status, exc.code, exc.message)
            if exc.retry_after is not None:
                response.headers["retry-after"] = str(exc.retry_after)
            return response
        public_principal = getattr(request.state, "principal", None)
        compact_runs = request.method == "GET" and (
            (len(parts) == 4 and parts[:3] == ["api", "v1", "ai-runs"])
            or (
                len(parts) == 5
                and parts[:3] == ["api", "v1", "analysis-jobs"]
                and parts[4] == "ai-runs"
            )
        )
        with public_ai_access(getattr(public_principal, "role", None), compact_runs=compact_runs):
            return cast(Response, await call_next(request))

    @app.middleware("http")
    async def observability(request: Request, call_next: Any) -> Response:
        request.state.request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        if investigation_path(request.url.path):
            request.state.request_id = request.state.request_id[:200]
        metric_path = _metrics_path(request.url.path)
        with latency.labels(metric_path).time():
            response = await call_next(request)
        requests.labels(request.method, metric_path, str(response.status_code)).inc()
        response.headers["x-request-id"] = request.state.request_id
        return cast(Response, response)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        if any(
            item.get("type") == "missing"
            and tuple(item.get("loc", ())) == ("header", "X-Sensor-Token")
            for item in exc.errors()
        ):
            return _error(request, 401, "SENSOR_TOKEN_REQUIRED", "X-Sensor-Token 헤더가 필요합니다")
        safe_errors = []
        for item in exc.errors():
            safe = {k: v for k, v in item.items() if k not in {"input", "ctx"}}
            if "ctx" in item:
                safe["context"] = {key: str(value) for key, value in item["ctx"].items()}
            safe_errors.append(safe)
        return _error(request, 422, "VALIDATION_ERROR", "요청 값이 유효하지 않습니다", safe_errors)

    @app.exception_handler(ApiError)
    async def api_error(request: Request, exc: ApiError) -> JSONResponse:
        response = _error(request, exc.status, exc.code, exc.message, exc.details)
        response.headers.update(exc.headers)
        return response

    from .pcap_attack_guidance_schema import GuidanceError

    @app.exception_handler(GuidanceError)
    async def guidance_error(request: Request, exc: GuidanceError) -> JSONResponse:
        return _error(request, 500, "INVALID_PCAP_GUIDANCE", "Stored PCAP guidance is invalid")

    @app.exception_handler(HistoricalAccessDenied)
    async def historical_access_error(
        request: Request, exc: HistoricalAccessDenied
    ) -> JSONResponse:
        return _error(request, exc.status_code, exc.code, exc.message)

    @app.exception_handler(BaselineStorageError)
    @app.exception_handler(HistoricalStorageError)
    @app.exception_handler(HistoricalAIError)
    async def historical_storage_error(request: Request, exc: Exception) -> JSONResponse:
        from .historical_ai_http import transport_error

        error = transport_error(exc)
        return _error(request, error.status, error.code, error.message)

    @app.post(
        "/api/v1/auth/dev-login",
        summary="Mint a short-lived development token",
        description=(
            "Disabled unless C2HUNTER_DEV_LOGIN_ENABLED=true. The opaque token is a local "
            "development convenience with server-side expiry and ADMIN authorization. It does "
            "not provide production identity, refresh, revocation, OIDC, or MFA."
        ),
    )
    def development_login(payload: DevLoginRequest) -> dict[str, Any]:
        if not config.dev_login_enabled:
            # Keep the disabled surface indistinguishable from an unavailable optional feature.
            raise ApiError(404, "DEV_LOGIN_DISABLED", "개발 로그인이 활성화되지 않았습니다")
        token = secrets.token_urlsafe(32)
        sessions.add(token, payload.username, Role.ADMIN, config.dev_token_ttl_seconds)
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": config.dev_token_ttl_seconds,
            "username": payload.username,
            "role": Role.ADMIN.name,
            "limitations": (
                "Development-only in-memory session; no production identity, refresh, OIDC, "
                "MFA, or cross-process session semantics are provided."
            ),
        }

    def enrollment_for_token(token: str) -> dict[str, Any] | None:
        candidate = _token_hash(token)
        for enrollment in repo.list_enrollments():
            if hmac.compare_digest(str(enrollment["token_hash"]), candidate):
                return enrollment
        return None

    def require_sensor_token(sensor_id: str, token: str | None) -> dict[str, Any]:
        if not token:
            raise ApiError(401, "SENSOR_TOKEN_REQUIRED", "X-Sensor-Token 헤더가 필요합니다")
        credential = repo.get_sensor_credential(sensor_id)
        if credential is None or not hmac.compare_digest(
            str(credential["token_hash"]), _token_hash(token)
        ):
            raise ApiError(401, "INVALID_SENSOR_TOKEN", "센서 토큰이 유효하지 않습니다")
        if credential.get("revoked_at") is not None:
            raise ApiError(403, "SENSOR_REVOKED", "폐기된 센서입니다")
        sensor = repo.get_sensor(sensor_id)
        if sensor is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        return sensor

    def capture_participant_sensor_ids(job: dict[str, Any]) -> set[str]:
        capture = job.get("capture", {})
        sensor_ids = sorted({str(value) for value in job.get("sensor_ids", [])})
        participants: set[str] = set()
        for candidate_sensor_id in sensor_ids:
            max_packets = allocate_sensor_limit(
                capture.get("max_packets"), sensor_ids, candidate_sensor_id
            )
            max_bytes = allocate_sensor_limit(
                capture.get("max_bytes"), sensor_ids, candidate_sensor_id
            )
            if max_packets == 0 or max_bytes == 0:
                continue
            participants.add(candidate_sensor_id)
        return participants

    def active_capture_jobs(sensor_id: str) -> list[dict[str, Any]]:
        active: list[dict[str, Any]] = []
        for job in repo.list_active_live_jobs():
            if job.get("status") != JobState.CAPTURING or sensor_id not in job.get(
                "sensor_ids", []
            ):
                continue
            capture = job.get("capture", {})
            sensor_ids = [str(value) for value in job.get("sensor_ids", [])]
            max_packets = allocate_sensor_limit(capture.get("max_packets"), sensor_ids, sensor_id)
            max_bytes = allocate_sensor_limit(capture.get("max_bytes"), sensor_ids, sensor_id)
            # A zero quota means the analysis-wide limit is smaller than the
            # number of selected sensors. Do not send the job to this sensor;
            # zero has historically meant "unlimited" in the agent protocol.
            if max_packets == 0 or max_bytes == 0:
                continue
            active.append(
                {
                    "job_id": str(job["id"]),
                    "start_time": job["start_time"],
                    "end_time": job["end_time"],
                    "store_pcap": bool(capture.get("store_pcap")),
                    "max_packets": max_packets,
                    "max_bytes": max_bytes,
                    "bpf_filter": str(capture.get("bpf_filter", "")),
                }
            )
        return active

    def normalized_capture_bpf(value: object) -> str:
        normalized = str(value or "").strip().lower()
        normalized = normalized.replace("(", " ( ").replace(")", " ) ")
        return " ".join(normalized.split())

    def ensure_live_capture_bpf_compatible(payload: AnalysisJobCreate) -> None:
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
            active_filter = normalized_capture_bpf(
                active_job.get("capture", {}).get("bpf_filter", "")
            )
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

    @app.post(
        "/api/v1/sensor-enrollments",
        status_code=201,
        response_model=EnrollmentCreateResponse,
    )
    def create_sensor_enrollment(payload: EnrollmentCreate) -> dict[str, Any]:
        now = datetime.now(UTC)
        token = secrets.token_urlsafe(32)
        enrollment_id = str(uuid.uuid4())
        enrollment = {
            "enrollment_id": enrollment_id,
            "name": payload.name,
            "token_hash": _token_hash(token),
            "created_at": now.isoformat(),
            "expires_at": (now + timedelta(seconds=payload.expires_in_seconds)).isoformat(),
            "claimed_at": None,
            "revoked_at": None,
            "sensor_id": None,
            "capture_sources": [
                source.model_dump(mode="json") for source in payload.capture_sources
            ],
            "internal_networks": payload.internal_networks,
        }
        repo.create_enrollment(enrollment)
        return {
            "enrollment_id": enrollment_id,
            "enrollment_token": token,
            "install_command": (
                "sudo ./install-sensor.sh --controller-url <CONTROLLER_URL> "
                f"--enrollment-token {token}"
            ),
            "expires_at": enrollment["expires_at"],
        }

    @app.get("/api/v1/sensor-enrollments")
    def list_sensor_enrollments(
        page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200)
    ) -> dict[str, Any]:
        now = datetime.now(UTC)
        items = [_public_enrollment(item, now) for item in repo.list_enrollments()]
        items.sort(key=lambda item: item["created_at"], reverse=True)
        return _page(items, page, page_size)

    @app.get("/api/v1/sensor-enrollments/{enrollment_id}")
    def get_sensor_enrollment(enrollment_id: str) -> dict[str, Any]:
        enrollment = repo.get_enrollment(enrollment_id)
        if enrollment is None:
            raise ApiError(404, "ENROLLMENT_NOT_FOUND", "등록 요청을 찾을 수 없습니다")
        return _public_enrollment(enrollment, datetime.now(UTC))

    @app.delete("/api/v1/sensor-enrollments/{enrollment_id}")
    def revoke_sensor_enrollment(enrollment_id: str) -> dict[str, Any]:
        enrollment = repo.get_enrollment(enrollment_id)
        if enrollment is None:
            raise ApiError(404, "ENROLLMENT_NOT_FOUND", "등록 요청을 찾을 수 없습니다")
        enrollment["revoked_at"] = enrollment.get("revoked_at") or datetime.now(UTC).isoformat()
        return _public_enrollment(repo.save_enrollment(enrollment), datetime.now(UTC))

    @app.post(
        "/api/v1/sensor-enrollments/{token}/claim",
        status_code=201,
        response_model=EnrollmentClaimResponse,
    )
    def claim_sensor_enrollment(token: str, payload: EnrollmentClaim) -> dict[str, Any]:
        preview = enrollment_for_token(token)
        if preview is None:
            raise ApiError(404, "ENROLLMENT_NOT_FOUND", "등록 토큰이 유효하지 않습니다")
        discovered = {item.name for item in payload.discovered_interfaces}
        missing = [
            source["interface"]
            for source in preview["capture_sources"]
            if source["enabled"] and source["interface"] not in discovered
        ]
        if missing:
            raise ApiError(
                422,
                "DESIRED_INTERFACE_NOT_FOUND",
                "설정된 캡처 인터페이스가 센서에서 발견되지 않았습니다",
                {"interfaces": missing},
            )
        now = datetime.now(UTC)
        enrollment, status = repo.claim_enrollment(_token_hash(token), now)
        errors = {
            "NOT_FOUND": (404, "ENROLLMENT_NOT_FOUND", "등록 토큰이 유효하지 않습니다"),
            "REVOKED": (410, "ENROLLMENT_REVOKED", "등록 토큰이 폐기되었습니다"),
            "EXPIRED": (410, "ENROLLMENT_EXPIRED", "등록 토큰이 만료되었습니다"),
            "CLAIMED": (409, "ENROLLMENT_ALREADY_CLAIMED", "이미 사용된 등록 토큰입니다"),
        }
        if status != "OK" or enrollment is None:
            http_status, code, message = errors[status]
            raise ApiError(http_status, code, message)
        sensor_id = enrollment.get("sensor_id") or str(uuid.uuid4())
        agent_token = secrets.token_urlsafe(48)
        capture_sources = [
            {**source, "validation_status": "VALID"} for source in enrollment["capture_sources"]
        ]
        sensor = {
            "sensor_id": sensor_id,
            "name": enrollment["name"],
            **payload.model_dump(mode="json", exclude={"discovered_interfaces"}),
            "observed_interfaces": [
                item.model_dump(mode="json") for item in payload.discovered_interfaces
            ],
            "interfaces": [],
            "capture_sources": capture_sources,
            "internal_networks": enrollment["internal_networks"],
            "config_version": 1,
            "reported_status": "OFFLINE",
            "derived_status": "OFFLINE",
            "enabled": True,
            "tags": {},
            "enrollment_id": enrollment["enrollment_id"],
        }
        repo.upsert_sensor(sensor)
        repo.save_sensor_credential(
            {
                "sensor_id": sensor_id,
                "token_hash": _token_hash(agent_token),
                "created_at": now.isoformat(),
                "rotated_at": None,
                "revoked_at": None,
            }
        )
        enrollment["sensor_id"] = sensor_id
        repo.save_enrollment(enrollment)
        return {
            "sensor_id": sensor_id,
            "agent_token": agent_token,
            "config_version": 1,
            "capture_sources": capture_sources,
            "internal_networks": enrollment["internal_networks"],
            "heartbeat_interval_seconds": 15,
            "config_poll_interval_seconds": 1,
        }

    @app.get(
        "/api/v1/sensors/{sensor_id}/configuration",
        response_model=SensorConfigurationResponse,
    )
    def get_sensor_configuration(sensor_id: str) -> dict[str, Any]:
        sensor = repo.get_sensor(sensor_id)
        if sensor is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        return {
            "config_version": sensor["config_version"],
            "capture_sources": sensor["capture_sources"],
            "capture_jobs": active_capture_jobs(sensor_id),
            "internal_networks": sensor["internal_networks"],
        }

    @app.put(
        "/api/v1/sensors/{sensor_id}/configuration",
        response_model=SensorConfigurationResponse,
    )
    def update_sensor_configuration(
        sensor_id: str, payload: SensorConfigurationUpdate
    ) -> dict[str, Any]:
        sensor = repo.get_sensor(sensor_id)
        if sensor is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        observed = {item["name"] for item in sensor.get("observed_interfaces", [])}
        missing = [
            source.interface
            for source in payload.capture_sources
            if source.enabled and source.interface not in observed
        ]
        if missing:
            raise ApiError(
                422,
                "DESIRED_INTERFACE_NOT_FOUND",
                "설정된 캡처 인터페이스가 센서에서 발견되지 않았습니다",
                {"interfaces": missing},
            )
        configuration = payload.model_dump(mode="json", exclude={"config_version"})
        configuration["capture_sources"] = [
            {**source, "validation_status": "VALID"} for source in configuration["capture_sources"]
        ]
        updated, status = repo.update_sensor_configuration(
            sensor_id, payload.config_version, configuration
        )
        if status == "CONFLICT":
            raise ApiError(
                409,
                "CONFIG_VERSION_CONFLICT",
                "설정 버전이 최신 버전과 일치하지 않습니다",
                {"current_version": updated["config_version"] if updated else None},
            )
        if updated is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        return {
            "config_version": updated["config_version"],
            "capture_sources": updated["capture_sources"],
            "capture_jobs": active_capture_jobs(sensor_id),
            "internal_networks": updated["internal_networks"],
        }

    @app.get("/api/v1/sensors/{sensor_id}/agent-config")
    def get_agent_configuration(
        sensor_id: str,
        sensor_token: str | None = Header(alias="X-Sensor-Token"),
    ) -> dict[str, Any]:
        sensor = require_sensor_token(sensor_id, sensor_token)
        return {
            "sensor_id": sensor_id,
            "config_version": sensor["config_version"],
            "capture_sources": sensor["capture_sources"],
            "capture_jobs": active_capture_jobs(sensor_id),
            "internal_networks": sensor["internal_networks"],
            "heartbeat_interval_seconds": 15,
            "config_poll_interval_seconds": 1,
        }

    @app.post("/api/v1/sensors/{sensor_id}/credentials/rotate")
    def rotate_sensor_credential(sensor_id: str) -> dict[str, Any]:
        credential = repo.get_sensor_credential(sensor_id)
        if credential is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        now = datetime.now(UTC)
        token = secrets.token_urlsafe(48)
        credential.update(
            {"token_hash": _token_hash(token), "rotated_at": now.isoformat(), "revoked_at": None}
        )
        repo.save_sensor_credential(credential)
        return {"sensor_id": sensor_id, "agent_token": token, "rotated_at": now.isoformat()}

    @app.post("/api/v1/sensors/{sensor_id}/revoke")
    def revoke_sensor_credential(sensor_id: str) -> dict[str, Any]:
        credential = repo.get_sensor_credential(sensor_id)
        if credential is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        credential["revoked_at"] = credential.get("revoked_at") or datetime.now(UTC).isoformat()
        repo.save_sensor_credential(credential)
        return {"sensor_id": sensor_id, "revoked_at": credential["revoked_at"]}

    @app.post("/api/v1/sensors/register", status_code=201)
    def register_sensor(
        payload: SensorRegistration,
        sensor_token: str | None = Header(alias="X-Sensor-Token"),
    ) -> dict[str, Any]:
        existing = require_sensor_token(payload.sensor_id, sensor_token)
        now = datetime.now(UTC)
        sensor = payload.model_dump(mode="json")
        offset = (now - payload.current_time).total_seconds() * 1000
        sensor.update(
            {
                "reported_status": "ONLINE",
                "derived_status": "DEGRADED"
                if abs(offset) > config.clock_skew_threshold_seconds * 1000
                else "ONLINE",
                "clock_offset_ms": offset,
                "last_heartbeat_at": now.isoformat(),
                "enabled": True,
                "tags": {},
            }
        )
        for field in (
            "config_version",
            "capture_sources",
            "internal_networks",
            "enrollment_id",
        ):
            if field in existing:
                sensor[field] = existing[field]
        sensor["observed_interfaces"] = sensor["interfaces"]
        return repo.upsert_sensor(sensor)

    @app.post("/api/v1/sensors/{sensor_id}/heartbeat")
    def heartbeat(
        sensor_id: str,
        payload: Heartbeat,
        sensor_token: str | None = Header(alias="X-Sensor-Token"),
    ) -> dict[str, Any]:
        require_sensor_token(sensor_id, sensor_token)
        now = datetime.now(UTC)
        offset = (now - payload.reported_at).total_seconds() * 1000
        fields = payload.model_dump(mode="json", exclude={"discovered_interfaces"})
        if payload.discovered_interfaces is not None:
            fields["observed_interfaces"] = [
                item.model_dump(mode="json") for item in payload.discovered_interfaces
            ]
        fields.update(
            {
                "reported_status": payload.status.value,
                "derived_status": "DEGRADED"
                if abs(offset) > config.clock_skew_threshold_seconds * 1000
                else payload.status.value,
                "clock_offset_ms": offset,
                "last_heartbeat_at": now.isoformat(),
            }
        )
        sensor = repo.update_sensor_heartbeat(
            sensor_id,
            fields,
            clock_skew_threshold_seconds=config.clock_skew_threshold_seconds,
            heartbeat_timeout_seconds=config.heartbeat_timeout_seconds,
        )
        if sensor is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        record_capture_completions(sensor_id, payload, now)
        return sensor

    @app.post("/api/v1/sensors/{sensor_id}/flow-batches", status_code=202)
    def ingest_flow_batch(
        sensor_id: str,
        payload: FlowBatchCreate,
        sensor_token: str | None = Header(alias="X-Sensor-Token"),
    ) -> dict[str, Any]:
        require_sensor_token(sensor_id, sensor_token)
        if any(record.sensor_id != sensor_id for record in payload.records):
            raise ApiError(422, "SENSOR_ID_MISMATCH", "flow record sensor_id가 경로와 다릅니다")
        accepted, count = flows.ingest_batch(
            sensor_id,
            payload.batch_id,
            [record.model_dump(mode="json") for record in payload.records],
        )
        return {
            "batch_id": payload.batch_id,
            "accepted": accepted,
            "duplicate": not accepted,
            "record_count": count,
        }

    @app.put(
        "/api/v1/sensors/{sensor_id}/pcap-segments/{segment_id}",
        status_code=201,
        response_model=SensorPcapUploadResponse,
    )
    async def upload_sensor_pcap(
        sensor_id: str,
        segment_id: str,
        request: Request,
        filename: str = Query(min_length=6, max_length=200),
        analysis_job_id: str | None = Query(default=None, min_length=1, max_length=128),
        sensor_token: str | None = Header(alias="X-Sensor-Token"),
    ) -> dict[str, Any]:
        sensor = require_sensor_token(sensor_id, sensor_token)
        analysis_job: dict[str, Any] | None = None
        analysis_pcap_limit: int | None = None
        stored_analysis_bytes = 0
        if analysis_job_id is not None:
            analysis_job = repo.get_job(analysis_job_id)
            if (
                analysis_job is None
                or analysis_job.get("mode") != "LIVE"
                or sensor_id not in analysis_job.get("sensor_ids", [])
                or not bool(analysis_job.get("capture", {}).get("store_pcap"))
            ):
                raise ApiError(
                    422,
                    "INVALID_PCAP_ANALYSIS_JOB",
                    "PCAP 분석 작업이 sensor 할당과 일치하지 않습니다",
                )
            if analysis_job.get("status") in TERMINAL:
                raise ApiError(
                    409,
                    "PCAP_JOB_CLOSED",
                    "완료되거나 종료된 분석 작업에는 PCAP segment를 추가할 수 없습니다",
                )
            configured_limit = analysis_job.get("capture", {}).get("max_bytes")
            if isinstance(configured_limit, int) and configured_limit > 0:
                analysis_pcap_limit = configured_limit
                stored_analysis_bytes = sum(
                    int(segment.get("size_bytes", 0) or 0)
                    for segment in repo.list_sensor_pcaps()
                    if segment.get("analysis_job_id") == analysis_job_id
                    and segment.get("id") != segment_id
                )
        safe_characters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
        if not filename.endswith(".pcap") or any(
            character not in safe_characters for character in filename
        ):
            raise ApiError(422, "INVALID_PCAP_FILENAME", "PCAP 파일명이 유효하지 않습니다")
        expected_id = hashlib.sha256(f"{sensor_id}\0{filename}".encode()).hexdigest()
        if not hmac.compare_digest(segment_id, expected_id):
            raise ApiError(
                422,
                "INVALID_PCAP_SEGMENT_ID",
                "PCAP segment ID가 파일명과 일치하지 않습니다",
            )
        content_type = request.headers.get("content-type", "").split(";", 1)[0]
        if content_type != "application/vnd.tcpdump.pcap":
            raise ApiError(
                415,
                "UNSUPPORTED_PCAP_MEDIA_TYPE",
                "classic PCAP content type이 필요합니다",
            )
        announced = request.headers.get("content-length")
        announced_size: int | None = None
        if announced is not None:
            try:
                announced_size = int(announced)
            except ValueError as exc:
                raise ApiError(
                    400, "INVALID_CONTENT_LENGTH", "Content-Length가 유효하지 않습니다"
                ) from exc
            if announced_size > config.pcap_upload_max_bytes:
                raise ApiError(413, "PCAP_TOO_LARGE", "PCAP segment가 허용 크기를 초과합니다")
            if (
                analysis_pcap_limit is not None
                and stored_analysis_bytes + announced_size > analysis_pcap_limit
            ):
                raise ApiError(
                    413,
                    "PCAP_ANALYSIS_LIMIT_REACHED",
                    "분석 작업의 PCAP 저장 크기 제한에 도달했습니다",
                    {"limit_bytes": analysis_pcap_limit, "stored_bytes": stored_analysis_bytes},
                )
        uploaded = bytearray()
        async for chunk in request.stream():
            if len(uploaded) + len(chunk) > config.pcap_upload_max_bytes:
                raise ApiError(413, "PCAP_TOO_LARGE", "PCAP segment가 허용 크기를 초과합니다")
            uploaded.extend(chunk)
        content = bytes(uploaded)
        if announced_size is not None and announced_size != len(content):
            raise ApiError(400, "CONTENT_LENGTH_MISMATCH", "Content-Length와 실제 크기가 다릅니다")
        if len(content) < 24 or content[:4] not in {
            b"\xd4\xc3\xb2\xa1",
            b"\xa1\xb2\xc3\xd4",
            b"\x4d\x3c\xb2\xa1",
            b"\xa1\xb2\x3c\x4d",
        }:
            raise ApiError(422, "INVALID_PCAP", "유효한 classic PCAP header가 필요합니다")
        digest = hashlib.sha256(content).hexdigest()

        def admit_index_best_effort() -> None:
            if not config.pcap_offset_index_live_enabled or analysis_job is None:
                return
            try:
                decision = repo.admit_live_segment_index(
                    segment_id,
                    capacity=config.pcap_offset_index_queue_capacity,
                    max_attempts=config.pcap_offset_index_max_attempts,
                )
                try:
                    pcap_offset_index_metrics.admission("LIVE_SEGMENT", str(decision.value).lower())
                except Exception:
                    logger.debug(
                        "LIVE PCAP offset index admission metric unavailable", exc_info=True
                    )
            except Exception:
                try:
                    pcap_offset_index_metrics.admission("LIVE_SEGMENT", "error")
                except Exception:
                    logger.debug(
                        "LIVE PCAP offset index admission metric unavailable", exc_info=True
                    )
                logger.warning(
                    "LIVE PCAP offset index admission unavailable segment_id=%s",
                    segment_id,
                    exc_info=True,
                )

        existing = repo.get_sensor_pcap(segment_id)
        if existing is not None:
            metadata, _ = existing
            if (
                metadata["sensor_id"] != sensor_id
                or metadata["sha256"] != digest
                or metadata.get("analysis_job_id") != analysis_job_id
            ):
                raise ApiError(
                    409,
                    "PCAP_SEGMENT_CONFLICT",
                    "동일 segment ID에 다른 PCAP이 저장되어 있습니다",
                )
            admit_index_best_effort()
            return public_sensor_pcap_metadata(metadata, segment_id=segment_id)
        if (
            analysis_pcap_limit is not None
            and stored_analysis_bytes + len(content) > analysis_pcap_limit
        ):
            raise ApiError(
                413,
                "PCAP_ANALYSIS_LIMIT_REACHED",
                "분석 작업의 PCAP 저장 크기 제한에 도달했습니다",
                {"limit_bytes": analysis_pcap_limit, "stored_bytes": stored_analysis_bytes},
            )
        metadata = {
            "id": segment_id,
            "sensor_id": sensor_id,
            "sensor_name": sensor.get("name", sensor_id),
            "analysis_job_id": analysis_job_id,
            "filename": filename,
            "size_bytes": len(content),
            "sha256": digest,
            "uploaded_at": datetime.now(UTC).isoformat(),
        }
        stored, save_status = repo.save_sensor_pcap_limited(
            metadata,
            content,
            analysis_pcap_limit,
            require_open_job=analysis_job_id is not None,
        )
        if save_status == "LIMIT":
            raise ApiError(
                413,
                "PCAP_ANALYSIS_LIMIT_REACHED",
                "분석 작업의 PCAP 저장 크기 제한에 도달했습니다",
                {"limit_bytes": analysis_pcap_limit},
            )
        if save_status == "JOB_CLOSED":
            raise ApiError(
                409,
                "PCAP_JOB_CLOSED",
                "완료되거나 종료된 분석 작업에는 PCAP segment를 추가할 수 없습니다",
            )
        if save_status == "CONFLICT":
            raise ApiError(
                409,
                "PCAP_SEGMENT_CONFLICT",
                "동일 segment ID에 다른 PCAP이 저장되어 있습니다",
            )
        if stored is None:
            raise RuntimeError(f"unexpected sensor PCAP save status: {save_status}")
        if save_status in {"OK", "EXISTS"}:
            admit_index_best_effort()
        return public_sensor_pcap_metadata(stored, segment_id=segment_id)

    @app.get("/api/v1/sensor-pcaps", response_model=SensorPcapListResponse)
    def list_sensor_pcaps(
        sensor_id: str | None = None,
        analysis_job_id: str | None = None,
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
    ) -> dict[str, Any]:
        segments = repo.list_sensor_pcaps()
        if sensor_id is not None:
            segments = [segment for segment in segments if segment["sensor_id"] == sensor_id]
        if analysis_job_id is not None:
            segments = [
                segment for segment in segments if segment.get("analysis_job_id") == analysis_job_id
            ]
        segments.sort(key=lambda segment: str(segment["uploaded_at"]), reverse=True)
        public = [public_sensor_pcap_metadata(segment) for segment in segments]
        return _page(public, page, page_size)

    @app.get("/api/v1/sensor-pcaps/{segment_id}/download")
    def download_sensor_pcap(segment_id: str) -> Response:
        stored = repo.get_sensor_pcap(segment_id)
        if stored is None:
            raise ApiError(404, "SENSOR_PCAP_NOT_FOUND", "sensor PCAP을 찾을 수 없습니다")
        metadata, content = stored
        public = public_sensor_pcap_metadata(metadata)
        return Response(
            content,
            media_type="application/vnd.tcpdump.pcap",
            headers={
                "Content-Disposition": f'attachment; filename="{public["filename"]}"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.get("/api/v1/dashboard")
    def dashboard() -> dict[str, Any]:
        return _dashboard_snapshot(
            repo,
            heartbeat_timeout_seconds=config.heartbeat_timeout_seconds,
        )

    @app.get("/api/v1/sensors")
    def list_sensors(
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
        status: str | None = None,
        enabled: bool | None = None,
        sort: str = "sensor_id",
    ) -> dict[str, Any]:
        items = repo.list_sensors()
        if status:
            items = [item for item in items if item.get("derived_status") == status]
        if enabled is not None:
            items = [item for item in items if item.get("enabled") is enabled]
        descending = sort.startswith("-")
        field = sort.removeprefix("-")
        if field not in {"sensor_id", "name", "last_heartbeat_at", "derived_status"}:
            raise ApiError(422, "INVALID_SORT", "허용되지 않은 정렬 필드")
        items.sort(key=lambda item: str(item.get(field, "")), reverse=descending)
        return _page(items, page, page_size)

    @app.get("/api/v1/sensors/{sensor_id}")
    def get_sensor(sensor_id: str) -> dict[str, Any]:
        sensor = repo.get_sensor(sensor_id)
        if sensor is None:
            raise ApiError(404, "SENSOR_NOT_FOUND", "센서를 찾을 수 없습니다")
        return sensor

    machine = StateMachine()

    def reserve_analysis(job: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        context = current_job_audit()
        if context is not None:
            return repo.create_job(
                job, before_create=lambda: context.reserve("analysis", str(job["id"]))
            )
        return repo.create_job(job)

    def export_owner_visible(metadata: dict[str, Any], request: Request) -> bool:
        owner = metadata.get("principal_scope")
        subject = _request_actor(request)
        if getattr(request.state, "auth_session", None) is not None:
            return bool(owner == subject)
        return owner in {None, subject}

    def finish_export(export_id: str) -> None:
        if effective_auth_store is None:
            return
        winner = pcap_export_queue.get(export_id)
        if winner is not None:
            effective_auth_store.finish_job("pcap_export", export_id, str(winner["status"]))

    def finish_analysis(job_id: str) -> None:
        if effective_auth_store is None:
            return
        winner = repo.get_job_summary(job_id)
        if winner is not None:
            effective_auth_store.finish_job("analysis", job_id, str(winner["status"]))

    def terminal_analysis(job: dict[str, Any]) -> bool:
        won = repo.transition_job_terminal(job)
        finish_analysis(str(job["id"]))
        return won

    def complete_analysis(job: dict[str, Any], candidates: list[dict[str, Any]]) -> bool:
        won = repo.complete_job_with_candidates(job, candidates)
        finish_analysis(str(job["id"]))
        return won

    def record_capture_completions(sensor_id: str, payload: Heartbeat, now: datetime) -> None:
        for completion in payload.completed_capture_jobs:
            current = repo.get_job_summary(completion.job_id)
            if current is None or current.get("status") != JobState.CAPTURING:
                continue
            capture = current.get("capture", {})
            limit_field = "max_packets" if completion.stop_reason == "MAX_PACKETS" else "max_bytes"
            configured_limit = capture.get(limit_field)
            if not isinstance(configured_limit, int) or configured_limit <= 0:
                continue
            participants = capture_participant_sensor_ids(current)
            if sensor_id not in participants:
                continue
            completions = dict(current.get("capture_completions", {}))
            completions[sensor_id] = {
                "stop_reason": completion.stop_reason,
                "reported_at": payload.reported_at.isoformat(),
            }
            current["capture_completions"] = completions
            if participants and participants.issubset(completions):
                capture = dict(current.get("capture", {}))
                capture.setdefault("requested_end_time", current.get("end_time"))
                current["capture"] = capture
                current["end_time"] = now.isoformat()
                current["capture_stopped_at"] = now.isoformat()
                machine.transition(
                    current,
                    JobState.UPLOADING,
                    "all assigned sensors reached the capture packet/byte limit",
                )
            repo.save_job_metadata(current)

    def payload_signature_snapshot() -> list[dict[str, Any]]:
        return [
            dict(signature)
            for signature in repo.list_payload_signatures()
            if signature.get("enabled") is True
        ]

    def allowlist_snapshot() -> list[dict[str, Any]]:
        return [dict(entry) for entry in repo.list_allowlist()]

    def default_detector_weights() -> dict[str, float] | None:
        preset = next(
            (
                preset
                for preset in repo.list_detector_weight_presets()
                if preset.get("is_default") is True
            ),
            None,
        )
        return dict(preset["detector_weights"]) if preset is not None else None

    def apply_job_packet_limit(job: dict[str, Any]) -> None:
        capture = job.get("capture", {})
        records, summary = limit_flow_records(
            list(job.get("flow_records", [])), capture.get("max_packets")
        )
        job["flow_records"] = records
        if summary["discarded_packets"] <= 0:
            return
        job["capture_limit"] = summary
        warning = (
            "capture.max_packets 제한으로 분석 데이터셋을 "
            f"{summary['retained_packets']} packets로 절단했습니다 "
            f"({summary['discarded_packets']} packets 제외)"
        )
        warnings = job.setdefault("warnings", [])
        if warning not in warnings:
            warnings.append(warning)

    def enqueue_worker_job(job: dict[str, Any]) -> None:
        envelope: dict[str, Any] = {"id": job["id"]}
        for key in ("message_id", "preparation_attempt", "preparation_lease_token"):
            if job.get(key) is not None:
                envelope[key] = job[key]
        if isinstance(work_queue, MemoryControllerQueue):
            envelope["payload"] = job
        work_queue.enqueue(envelope)

    pcap_preparation_worker = PcapPreparationWorker(
        repo,
        enqueue=enqueue_worker_job,
        lease_seconds=config.pcap_preparation_lease_seconds,
        lease_renew_seconds=config.pcap_preparation_lease_renew_seconds,
        max_attempts=config.pcap_preparation_max_attempts,
        max_packets=config.pcap_upload_max_packets,
    )

    pcap_preparation_worker.auth_store = effective_auth_store

    def process_pcap_preparations_once() -> bool:
        return pcap_preparation_worker.run_once()

    app.state.process_pcap_preparations_once = process_pcap_preparations_once

    def begin_live_capture(job: dict[str, Any]) -> dict[str, Any]:
        if local_analysis_worker_health_path is not None and isinstance(flows, MemoryFlowStore):
            job["volatile_capture"] = {"owner": "local-analysis-v1", "store": flows.continuity_id}
        machine.transition(job, JobState.WAITING_FOR_SENSOR, "sensor selection validated")
        machine.transition(job, JobState.CAPTURING, "waiting for live capture range")
        return repo.save_job_metadata(job)

    def enqueue_analysis(job: dict[str, Any]) -> dict[str, Any]:
        job.setdefault("payload_signatures", payload_signature_snapshot())
        snapshot = flows.snapshot(
            list(job["sensor_ids"]),
            datetime.fromisoformat(job["start_time"]),
            datetime.fromisoformat(job["end_time"]),
        )
        job["dataset_id"] = snapshot.dataset_id
        job["flow_records"] = [dict(record) for record in snapshot.records]
        apply_job_packet_limit(job)
        attach_ddos_coverage_context(job)
        attach_network_coverage_context(job)
        job["flow_count"] = len(job["flow_records"])
        job["packet_count"] = sum(
            int(record.get("packet_count", 1)) for record in job["flow_records"]
        )
        transitions: list[tuple[JobState, str]] = []
        current_state = JobState(job["status"])
        if current_state == JobState.CREATED:
            transitions.extend(
                [
                    (JobState.WAITING_FOR_SENSOR, "sensor selection validated"),
                    (JobState.CAPTURING, "stored capture range selected"),
                ]
            )
        if current_state != JobState.UPLOADING:
            transitions.append((JobState.UPLOADING, "persisted flow batches selected"))
        transitions.extend(
            [
                (JobState.INGESTING, "immutable dataset snapshot created"),
                (JobState.ANALYZING, "durable analysis job enqueued"),
            ]
        )
        for state, reason in transitions:
            machine.transition(job, state, reason)
        saved = repo.save_job(job)
        enqueue_worker_job(job)
        return saved

    def apply_immediate_action_automation(
        repository: Repository,
        job_id: str,
        candidate: dict[str, Any],
        lookup: dict[str, Any],
        policy: dict[str, Any],
        publisher: MispPublisher | None,
    ) -> None:
        if candidate.get("candidate_kind") == "COMMUNICATION_STATUS":
            return
        if not policy.get("immediate_action_auto_register") or publisher is None:
            return
        event_id = str(policy.get("immediate_action_event_id", ""))
        if not event_id:
            return
        providers = lookup.get("providers", {})
        if not isinstance(providers, dict):
            return
        positive: list[str] = []
        virustotal = providers.get("virustotal")
        if isinstance(virustotal, dict) and str(virustotal.get("status", "")).upper() == "OK":
            if _integer(virustotal.get("malicious")) + _integer(virustotal.get("suspicious")) > 0:
                positive.append("virustotal")
        abuseipdb = providers.get("abuseipdb")
        if isinstance(abuseipdb, dict) and str(abuseipdb.get("status", "")).upper() == "OK":
            threshold = int(policy.get("abuseipdb_positive_threshold", 1))
            if _integer(abuseipdb.get("abuse_confidence_score")) >= threshold:
                positive.append("abuseipdb")
        misp_result = providers.get("misp")
        if isinstance(misp_result, dict) and str(misp_result.get("status", "")).upper() == "OK":
            excluded_events = {
                str(policy.get("management_event_id", "")),
                event_id,
            }
            matches = misp_result.get("matches", [])
            external_matches = [
                match
                for match in matches
                if isinstance(match, dict) and str(match.get("event_id", "")) not in excluded_events
            ]
            if external_matches:
                positive.append("misp")
        minimum = int(policy.get("immediate_action_min_positive_providers", 2))
        if len(set(positive)) < minimum:
            return
        created_at = datetime.now(UTC).isoformat()
        action_id = f"immediate:{candidate['id']}:{event_id}"
        action = {
            "id": action_id,
            "candidate_id": str(candidate["id"]),
            "job_id": job_id,
            "candidate_ip": str(candidate["candidate_ip"]),
            "kind": "IMMEDIATE_ACTION_REGISTRATION",
            "origin": "AUTO",
            "event_id": event_id,
            "attribute_type": "ip-src",
            "settings_version": policy.get("version"),
            "lookup_id": lookup["id"],
            "positive_providers": sorted(set(positive)),
            "created_by": "SYSTEM",
            "created_at": created_at,
            "status": "PENDING",
        }
        if not repository.claim_candidate_misp_action(action):
            return
        try:
            result = run_misp_export(
                publisher,
                event_id,
                str(candidate["candidate_ip"]),
                "C2Hunter automatic immediate action",
            )
            repository.save_candidate_misp_action(
                {
                    **action,
                    **result,
                    "status": "EXPORTED",
                    "completed_at": datetime.now(UTC).isoformat(),
                }
            )
            existing = repository.list_candidate_decisions(str(candidate["id"]))
            automatic = next(
                (
                    item
                    for item in existing
                    if item.get("origin") == "AUTOMATION"
                    and item.get("settings_version") == policy.get("version")
                    and item.get("verdict") == "CONFIRMED_C2"
                ),
                None,
            )
            if automatic is None:
                automatic = repository.save_candidate_decision(
                    {
                        "id": str(uuid.uuid4()),
                        "candidate_id": str(candidate["id"]),
                        "job_id": job_id,
                        "candidate_ip": str(candidate["candidate_ip"]),
                        "verdict": "CONFIRMED_C2",
                        "confidence": "HIGH",
                        "note": "외부 TI 기준 충족 및 MISP 등록 확인",
                        "origin": "AUTOMATION",
                        "lookup_id": lookup["id"],
                        "settings_version": policy.get("version"),
                        "positive_providers": sorted(set(positive)),
                        "created_by": "SYSTEM",
                        "created_at": created_at,
                    }
                )
                repository.save_candidate_action(
                    {
                        "id": str(uuid.uuid4()),
                        "candidate_id": str(candidate["id"]),
                        "verdict_id": automatic["id"],
                        "job_id": job_id,
                        "candidate_ip": str(candidate["candidate_ip"]),
                        "status": "PENDING",
                        "note": "자동 CONFIRMED_C2 판정으로 후속 조치가 생성되었습니다",
                        "created_by": "SYSTEM",
                        "created_at": created_at,
                    }
                )
        except IntegrationError as exc:
            repository.save_candidate_misp_action(
                {
                    **action,
                    "status": "FAILED",
                    "error_code": exc.provider,
                    "error_message": exc.message,
                }
            )

    def register_candidate_for_management(
        repository: Repository,
        job_id: str,
        candidate: dict[str, Any],
        policy: dict[str, Any],
        publisher: MispPublisher | None,
    ) -> None:
        if not policy.get("management_auto_register") or publisher is None:
            return
        event_id = str(policy.get("management_event_id", ""))
        if not event_id:
            return
        candidate_id = str(candidate["id"])
        action_id = f"management:{candidate_id}:{event_id}"
        action = {
            "id": action_id,
            "candidate_id": candidate_id,
            "job_id": job_id,
            "candidate_ip": str(candidate["candidate_ip"]),
            "kind": "MANAGEMENT_REGISTRATION",
            "origin": "AUTO",
            "event_id": event_id,
            "attribute_type": "ip-src",
            "settings_version": policy.get("version"),
            "created_by": "SYSTEM",
            "created_at": datetime.now(UTC).isoformat(),
            "status": "PENDING",
        }
        if not repository.claim_candidate_misp_action(action):
            return
        try:
            result = run_misp_export(
                publisher,
                event_id,
                str(candidate["candidate_ip"]),
                "C2Hunter candidate management registration",
            )
            repository.save_candidate_misp_action(
                {
                    **action,
                    **result,
                    "status": "EXPORTED",
                    "completed_at": datetime.now(UTC).isoformat(),
                }
            )
        except IntegrationError as exc:
            repository.save_candidate_misp_action(
                {
                    **action,
                    "status": "FAILED",
                    "error_code": exc.provider,
                    "error_message": exc.message,
                }
            )

    def enrich_candidate(
        job_id: str,
        candidate: dict[str, Any],
        *,
        origin: Literal["AUTO", "MANUAL"],
        pending_record: dict[str, Any] | None = None,
        persistence_repository: Repository | None = None,
        settings_snapshot: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        target_repository = persistence_repository or repo
        policy = settings_snapshot or integration_settings()
        lookup_service = threat_intel_for(policy)
        publisher = misp_for(policy)
        candidate_id = str(candidate["id"])
        candidate_ip = str(candidate["candidate_ip"])
        base_record = pending_record or {
            "id": str(uuid.uuid4()),
            "candidate_id": candidate_id,
            "job_id": job_id,
            "candidate_ip": candidate_ip,
            "origin": origin,
            "status": "PENDING",
            "fetched_at": datetime.now(UTC).isoformat(),
            "providers": {},
            "summary": {},
        }
        target_repository.save_candidate_ti_lookup(base_record)
        providers: dict[str, dict[str, Any]] = {}
        summary: dict[str, Any] = {}
        try:
            if lookup_service is not None:
                result = run_threat_intel_lookup(lookup_service, candidate_ip)
                raw_providers = result.get("providers", {})
                if isinstance(raw_providers, dict):
                    providers.update(
                        {
                            str(name): cast(dict[str, Any], value)
                            for name, value in raw_providers.items()
                            if isinstance(value, dict)
                        }
                    )
                raw_summary = result.get("summary", {})
                if isinstance(raw_summary, dict):
                    summary.update(raw_summary)
            if publisher is not None:
                try:
                    providers["misp"] = run_misp_lookup(publisher, candidate_ip)
                except IntegrationError as exc:
                    providers["misp"] = {
                        "status": "ERROR",
                        "provider": exc.provider,
                        "error": exc.message,
                    }
            summary["misp_attribute_count"] = int(
                providers.get("misp", {}).get("attribute_count", 0) or 0
            )
            summary["misp_event_count"] = int(providers.get("misp", {}).get("event_count", 0) or 0)
            failed = any(
                provider.get("status") in {"ERROR", "AUTH_ERROR", "RATE_LIMITED"}
                for provider in providers.values()
            )
            completed = {
                **base_record,
                "status": "PARTIAL" if failed else "COMPLETED",
                "fetched_at": datetime.now(UTC).isoformat(),
                "providers": providers,
                "summary": summary,
            }
        except IntegrationError as exc:
            completed = {
                **base_record,
                "status": "FAILED",
                "fetched_at": datetime.now(UTC).isoformat(),
                "providers": {
                    exc.provider: {
                        "status": "ERROR",
                        "provider": exc.provider,
                        "error": exc.message,
                    }
                },
                "summary": summary,
            }
        except Exception:
            logger.exception(
                "Unexpected candidate enrichment failure candidate_id=%s candidate_ip=%s origin=%s",
                candidate_id,
                candidate_ip,
                origin,
            )
            completed = {
                **base_record,
                "status": "FAILED",
                "fetched_at": datetime.now(UTC).isoformat(),
                "providers": {
                    "internal": {
                        "status": "ERROR",
                        "error": "candidate enrichment failed",
                    }
                },
                "summary": summary,
            }
        target_repository.save_candidate_ti_lookup(completed)
        if completed.get("status") in {"COMPLETED", "PARTIAL"}:
            apply_immediate_action_automation(
                target_repository, job_id, candidate, completed, policy, publisher
            )
        return completed

    def automatic_enrichment_repository() -> Repository:
        if not isinstance(repo, PostgresRepository):
            return repo
        worker_repository = getattr(enrichment_repository_local, "repository", None)
        if isinstance(worker_repository, PostgresRepository):
            return worker_repository
        worker_repository = repo.for_background_worker()
        enrichment_repository_local.repository = worker_repository
        with enrichment_repository_lock:
            enrichment_repositories.append(worker_repository)
        return worker_repository

    def run_automatic_enrichment(
        job_id: str,
        candidate: dict[str, Any],
        pending_record: dict[str, Any],
        settings_snapshot: dict[str, Any],
    ) -> dict[str, Any]:
        return enrich_candidate(
            job_id,
            candidate,
            origin="AUTO",
            pending_record=pending_record,
            persistence_repository=automatic_enrichment_repository(),
            settings_snapshot=settings_snapshot,
        )

    def schedule_candidate_enrichment(job_id: str, candidates: list[dict[str, Any]]) -> None:
        policy = integration_settings()
        publisher = misp_for(policy)
        threat_candidates = [
            candidate
            for candidate in candidates
            if candidate.get("candidate_kind", "C2") != "COMMUNICATION_STATUS"
        ]
        for candidate in threat_candidates:
            register_candidate_for_management(repo, job_id, candidate, policy, publisher)
        if threat_intel_for(policy) is None and publisher is None:
            return
        immediate_enabled = bool(policy.get("immediate_action_auto_register"))
        if not immediate_enabled and (
            not policy.get("candidate_auto_enrichment_enabled")
            or int(policy.get("candidate_auto_enrichment_limit", 0)) == 0
        ):
            return
        ordered = sorted(
            threat_candidates, key=lambda item: int(item.get("score", 0)), reverse=True
        )
        selected = (
            ordered
            if immediate_enabled
            else ordered[: int(policy["candidate_auto_enrichment_limit"])]
        )
        for candidate in selected:
            with enrichment_lifecycle_lock:
                active_executor = enrichment_executor
                active_capacity = enrichment_capacity
            pending_record = {
                "id": str(uuid.uuid4()),
                "candidate_id": str(candidate["id"]),
                "job_id": job_id,
                "candidate_ip": str(candidate["candidate_ip"]),
                "origin": "AUTO",
                "status": "PENDING",
                "fetched_at": datetime.now(UTC).isoformat(),
                "providers": {},
                "summary": {},
            }
            repo.save_candidate_ti_lookup(pending_record)
            if not active_capacity.acquire(blocking=False):
                repo.save_candidate_ti_lookup(
                    {
                        **pending_record,
                        "status": "FAILED",
                        "providers": {
                            "internal": {
                                "status": "ERROR",
                                "error": "automatic enrichment queue capacity exceeded",
                            }
                        },
                    }
                )
                continue
            with enrichment_lifecycle_lock:
                if enrichment_stopping.is_set():
                    active_capacity.release()
                    repo.save_candidate_ti_lookup(
                        {
                            **pending_record,
                            "status": "FAILED",
                            "providers": {
                                "internal": {
                                    "status": "ERROR",
                                    "error": "automatic enrichment is shutting down",
                                }
                            },
                        }
                    )
                    continue
                future = active_executor.submit(
                    run_automatic_enrichment,
                    job_id,
                    candidate,
                    pending_record,
                    dict(policy),
                )
            with enrichment_lock:
                enrichment_futures.add(future)

            def discard_completed(
                completed: Future[Any],
                capacity: threading.BoundedSemaphore = active_capacity,
                cancelled_record: dict[str, Any] = pending_record,
            ) -> None:
                capacity.release()
                with enrichment_lock:
                    enrichment_futures.discard(completed)
                if completed.cancelled():
                    repo.save_candidate_ti_lookup(
                        {
                            **cancelled_record,
                            "status": "FAILED",
                            "providers": {
                                "internal": {
                                    "status": "ERROR",
                                    "error": "automatic enrichment is shutting down",
                                }
                            },
                        }
                    )

            future.add_done_callback(discard_completed)

    def wait_for_candidate_enrichment() -> None:
        with enrichment_lock:
            pending = set(enrichment_futures)
        if pending:
            wait(pending)

    app.state.schedule_candidate_enrichment = schedule_candidate_enrichment
    app.state.wait_for_candidate_enrichment = wait_for_candidate_enrichment

    def candidate_enrichment_runtime() -> dict[str, int]:
        with enrichment_lifecycle_lock:
            return {
                "workers": enrichment_runtime_workers,
                "queue_capacity": enrichment_runtime_queue_capacity,
            }

    app.state.candidate_enrichment_runtime = candidate_enrichment_runtime

    def persist_claimed_result(result: dict[str, Any]) -> None:
        receipt = str(result.get("receipt", ""))
        job = repo.get_job_summary(str(result.get("job_id", "")))
        if job is None:
            work_queue.ack_result(receipt)
            return
        module = job.get("analysis", {}).get("module", "c2")

        def durable_c2_candidates() -> list[dict[str, Any]]:
            parameters = job.get("analysis", {})
            limit = candidate_limit(parameters)
            minimum_score = int(parameters.get("minimum_candidate_score", 0))
            worker_result = result.get("result", {})
            raw_candidates = worker_result.get("candidates", [])
            if not isinstance(raw_candidates, list) or any(
                not isinstance(candidate, dict) for candidate in raw_candidates
            ):
                raise ValueError("invalid C2 candidates")
            eligible = sorted(
                (
                    dict(candidate)
                    for candidate in raw_candidates
                    if candidate.get("score", 0) >= minimum_score
                    or candidate.get("candidate_kind") == "COMMUNICATION_STATUS"
                ),
                key=lambda candidate: (
                    -candidate.get("score", 0),
                    candidate.get("candidate_ip", ""),
                ),
            )
            selected = eligible[:limit]
            eligible_count = len(eligible)
            if "candidate_selection" in worker_result:
                metadata = worker_result["candidate_selection"]
                fields = {"limit", "eligible_count", "selected_count", "omitted_count", "truncated"}
                if not isinstance(metadata, dict) or set(metadata) != fields:
                    raise ValueError("invalid candidate selection fields")
                for field in fields - {"truncated"}:
                    if type(metadata[field]) is not int or metadata[field] < 0:
                        raise ValueError("invalid candidate selection count")
                worker_limit = candidate_limit({"max_candidates": metadata["limit"]})
                if (
                    type(metadata["truncated"]) is not bool
                    or metadata["selected_count"] != len(raw_candidates)
                    or len(eligible) != len(raw_candidates)
                    or metadata["selected_count"] != min(worker_limit, metadata["eligible_count"])
                    or metadata["omitted_count"]
                    != metadata["eligible_count"] - metadata["selected_count"]
                    or metadata["truncated"] != (metadata["omitted_count"] > 0)
                    or len(selected) != min(limit, metadata["eligible_count"])
                ):
                    raise ValueError("inconsistent candidate selection metadata")
                # A new worker already omitted eligible rows. Preserve their count
                # while applying the saved job's authoritative cap once more.
                eligible_count = metadata["eligible_count"]
            omitted = eligible_count - len(selected)
            job["candidate_selection"] = {
                "limit": limit,
                "eligible_count": eligible_count,
                "selected_count": len(selected),
                "omitted_count": omitted,
                "truncated": omitted > 0,
            }
            durable: list[dict[str, Any]] = []
            for index, raw_candidate in enumerate(selected):
                candidate = dict(raw_candidate)
                candidate.setdefault(
                    "id",
                    str(uuid.uuid5(uuid.NAMESPACE_URL, f"c2hunter:{job['id']}:candidate:{index}")),
                )
                durable.append(candidate)
            return durable

        if JobState(job["status"]) in {
            JobState.COMPLETED,
            JobState.PARTIALLY_COMPLETED,
            JobState.FAILED,
            JobState.CANCELLED,
        }:
            finish_analysis(str(job["id"]))
            work_queue.ack_result(receipt)
            return
        if result.get("status") == "EVENT":
            if result.get("event") == "ANALYSIS_STARTED":
                occurred_at = str(result.get("occurred_at") or datetime.now(UTC).isoformat())
                repo.mark_analysis_started(
                    str(job["id"]),
                    occurred_at,
                    attempt=(
                        int(result["preparation_attempt"])
                        if result.get("preparation_attempt") is not None
                        else None
                    ),
                    lease_token=(
                        str(result["preparation_lease_token"])
                        if result.get("preparation_lease_token") is not None
                        else None
                    ),
                )
            work_queue.ack_result(receipt)
            return
        candidates: list[dict[str, Any]] = []
        if result.get("status") == "COMPLETED":
            if module != "ddos_attack" and "pcap_attack_guidance" in result.get("result", {}):
                job["error_code"] = "INVALID_DDOS_RESULT"
                job["error"] = "worker returned PCAP guidance for an incompatible module"
                machine.transition(job, JobState.FAILED, "invalid PCAP guidance owner")
                terminal_analysis(job)
                work_queue.ack_result(receipt)
                return
            if module == "network_anomaly":
                job["network_anomaly"] = result["result"]["network_anomaly"]
                candidates = []
            elif module == "ddos_attack":
                try:
                    report = _validated_ddos_report(result["result"]["ddos_attack"], job)
                    from .pcap_attack_guidance_schema import validate_job_guidance

                    admitted = {**job, "ddos_attack": report}
                    admitted.pop("pcap_attack_guidance", None)
                    if "pcap_attack_guidance" in result["result"]:
                        admitted["pcap_attack_guidance"] = result["result"]["pcap_attack_guidance"]
                    guide = validate_job_guidance(admitted)
                except (KeyError, TypeError, ValueError, ValidationError):
                    job["error_code"] = "INVALID_DDOS_RESULT"
                    job["error"] = "worker returned an invalid DDoS report"
                    machine.transition(job, JobState.FAILED, "invalid DDoS worker result")
                    terminal_analysis(job)
                    work_queue.ack_result(receipt)
                    return
                job["ddos_attack"] = report
                job.pop("pcap_attack_guidance", None)
                if guide is not None:
                    job["pcap_attack_guidance"] = guide
                job["ddos_attack_summary"] = _ddos_summary(report)
                candidates = []
            elif module == "c2":
                try:
                    candidates = durable_c2_candidates()
                except (TypeError, ValueError):
                    job["error_code"] = "INVALID_C2_RESULT"
                    job["error"] = "worker returned an invalid C2 candidate selection"
                    machine.transition(job, JobState.FAILED, "invalid C2 worker result")
                    terminal_analysis(job)
                    work_queue.ack_result(receipt)
                    return
            else:
                job["error_code"] = "UNSUPPORTED_ANALYSIS_MODULE"
                job["error"] = "worker result references an unsupported analysis module"
                machine.transition(job, JobState.FAILED, "unsupported analysis module result")
                terminal_analysis(job)
                work_queue.ack_result(receipt)
                return
            job["candidate_count"] = len(candidates)
            machine.transition(job, JobState.COMPLETED, "worker result persisted")
        else:
            worker_errors = {
                "PAYLOAD_LOAD_FAILED": "worker could not load the analysis payload",
                "ANALYSIS_EXECUTION_FAILED": "worker analysis failed",
                "UNSUPPORTED_ANALYSIS_MODULE": (
                    "worker does not support the requested analysis module"
                ),
                "INVALID_JOB_ENVELOPE": "worker job envelope is invalid",
                "ANALYSIS_WORKER_LOST": "analysis worker stopped before a durable result",
            }
            error_code = str(result.get("error_code", "WORKER_EXECUTION_FAILED"))
            if error_code not in worker_errors:
                error_code = "WORKER_EXECUTION_FAILED"
            job["error_code"] = error_code
            job["error"] = worker_errors.get(error_code, "worker execution failed")
            machine.transition(job, JobState.FAILED, "worker returned an error")
        processing = job.get("processing")
        if isinstance(processing, dict):
            occurred_at = str(job.get("completed_at") or datetime.now(UTC).isoformat())
            job["processing"] = {
                **processing,
                "phase": "COMPLETED" if job["status"] == JobState.COMPLETED else "FAILED",
                "phase_started_at": occurred_at,
                "updated_at": occurred_at,
            }
        if result.get("status") == "COMPLETED":
            won = complete_analysis(job, candidates)
            if won and module == "c2":
                schedule_candidate_enrichment(str(job["id"]), candidates)
        else:
            terminal_analysis(job)
        work_queue.ack_result(receipt)

    def process_results_once() -> bool:
        result = work_queue.claim_result(timeout=0)
        if result is None:
            return False
        persist_claimed_result(result)
        return True

    app.state.process_results_once = process_results_once

    def process_due_live_jobs_once() -> bool:
        now = datetime.now(UTC)
        processed = False
        for candidate in repo.list_active_live_jobs():
            status = candidate.get("status")
            end_time = datetime.fromisoformat(str(candidate["end_time"]))
            if end_time > now:
                continue
            current = repo.get_job(str(candidate["id"]))
            if current is None or current.get("status") != status:
                continue
            if status == "CAPTURING":
                machine.transition(
                    current,
                    JobState.UPLOADING,
                    "capture ended; waiting for sensor flow batches",
                )
                repo.save_job_metadata(current)
            elif end_time + timedelta(seconds=config.flow_ingestion_grace_seconds) <= now:
                enqueue_analysis(current)
            else:
                continue
            processed = True
        return processed

    app.state.process_due_live_jobs_once = process_due_live_jobs_once
    result_stop = threading.Event()
    result_consumer_thread: threading.Thread | None = None

    def consume_results() -> None:
        while not result_stop.is_set():
            try:
                process_due_live_jobs_once()
                process_pcap_preparations_once()
                result = work_queue.claim_result(timeout=1)
                if result is not None:
                    persist_claimed_result(result)
            except Exception:
                result_stop.wait(1)

    from .local_analysis_runtime import LocalAnalysisRuntime

    local_runtime = None
    if local_analysis_worker_health_path is not None:
        if not isinstance(work_queue, MemoryControllerQueue):
            raise ValueError("local analysis worker requires the explicit memory queue")

        from .repositories import SQLiteRepository

        ownership_path = None
        if isinstance(flows, MemoryFlowStore):
            if not isinstance(repo, SQLiteRepository):
                raise ValueError(
                    "local memory runtime requires an owned file-backed SQLite database"
                )
            ownership_path = repo.local_runtime_database_path

        def recover_volatile_captures() -> None:
            if not isinstance(flows, MemoryFlowStore):
                return
            # No inference from empty records/counts: only this runtime's explicit
            # persisted source marker authorizes a restart-loss transition.
            active = repo.list_active_live_jobs()
            for job in active:
                marker = job.get("volatile_capture", {})
                if marker.get("owner") != "local-analysis-v1":
                    raise RuntimeError(
                        "local memory runtime cannot establish ownership of an active LIVE job; "
                        "finish or cancel legacy/foreign captures before startup"
                    )
            for job in active:
                marker = job["volatile_capture"]
                if marker.get("store") == flows.continuity_id:
                    continue
                reason = (
                    "Controller restart interrupted LIVE capture before its dataset was saved; "
                    "accepted in-memory flow batches may have been lost. Start a new capture."
                )
                machine.transition(job, JobState.FAILED, reason)
                job["error_code"] = "LIVE_CAPTURE_RESTART_INCOMPLETE"
                job["error"] = reason
                repo.save_job_metadata(job)
                finish_analysis(str(job["id"]))

        def process_local_due_work() -> bool:
            live_processed = process_due_live_jobs_once()
            pcap_processed = process_pcap_preparations_once()
            return live_processed or pcap_processed

        local_runtime = LocalAnalysisRuntime(
            work_queue,
            repo,
            process_local_due_work,
            persist_claimed_result,
            local_analysis_worker_health_path,
            enqueue_worker_job,
            prepare=recover_volatile_captures,
            ownership_path=ownership_path,
        )
        app.state.local_analysis_runtime = local_runtime
        app.router.add_event_handler("startup", local_runtime.start)
        app.router.add_event_handler("shutdown", local_runtime.stop)

    @app.on_event("startup")
    def start_result_consumer() -> None:
        nonlocal result_consumer_thread
        if local_runtime is None and config.environment != "test":
            result_consumer_thread = threading.Thread(target=consume_results, daemon=True)
            result_consumer_thread.start()

    @app.on_event("shutdown")
    def stop_result_consumer() -> None:
        with enrichment_lifecycle_lock:
            enrichment_stopping.set()
        with enrichment_lock:
            pending_enrichment = set(enrichment_futures)
        for future in pending_enrichment:
            future.cancel()
        external_request_gate.cancel()
        result_stop.set()
        if result_consumer_thread is not None:
            result_consumer_thread.join()
        enrichment_executor.shutdown(wait=True, cancel_futures=True)
        for retired_executor in retired_enrichment_executors:
            retired_executor.shutdown(wait=True, cancel_futures=True)
        with enrichment_repository_lock:
            for worker_repository in enrichment_repositories:
                worker_repository.close()

    def execute_analysis(job: dict[str, Any]) -> dict[str, Any]:
        apply_job_packet_limit(job)
        attach_ddos_coverage_context(job)
        attach_network_coverage_context(job)
        for state, reason in (
            (JobState.WAITING_FOR_SENSOR, "sensors selected"),
            (JobState.CAPTURING, "dataset selected"),
            (JobState.UPLOADING, "flow records received"),
            (JobState.INGESTING, "flow records validated"),
            (JobState.ANALYZING, "detectors started"),
        ):
            machine.transition(job, state, reason)
        module = job.get("analysis", {}).get("module", "c2")
        candidates: list[dict[str, Any]]
        if module == "network_anomaly":
            from c2hunter_analysis.network_coverage import analyze_network_job

            job["network_anomaly"] = analyze_network_job(job)
            candidates = []
        elif module == "ddos_attack":
            from c2hunter_analysis.ddos_job import analyze_ddos_job

            from .pcap_attack_guidance_schema import validate_job_guidance

            try:
                result = analyze_ddos_job(job)
                report = _validated_ddos_report(result["ddos_attack"], job)
                admitted = {**job, "ddos_attack": report}
                admitted.pop("pcap_attack_guidance", None)
                if "pcap_attack_guidance" in result:
                    admitted["pcap_attack_guidance"] = result["pcap_attack_guidance"]
                guide = validate_job_guidance(admitted)
                job["ddos_attack"] = report
                job.pop("pcap_attack_guidance", None)
                if guide is not None:
                    job["pcap_attack_guidance"] = guide
            except Exception as exc:
                job["error"] = "DDoS analyzer returned an invalid result"
                job["error_code"] = "INVALID_DDOS_RESULT"
                machine.transition(job, JobState.FAILED, "invalid DDoS analysis result")
                repo.save_job_metadata(job)
                finish_analysis(str(job["id"]))
                raise ApiError(
                    500,
                    "INVALID_DDOS_RESULT",
                    "DDoS 분석 결과가 계약을 충족하지 않습니다",
                ) from exc
            job["ddos_attack_summary"] = _ddos_summary(job["ddos_attack"])
            candidates = []
        elif module == "c2":
            candidates = calculate(job, job.get("allowlist", []))
        else:
            raise ValueError(f"unsupported analysis module: {module}")
        job["candidate_count"] = len(candidates)
        job["flow_count"] = len(job.get("flow_records", []))
        job["packet_count"] = sum(
            int(record.get("packet_count", 1)) for record in job.get("flow_records", [])
        )
        machine.transition(job, JobState.COMPLETED, "analysis completed")
        if complete_analysis(job, candidates):
            if module == "c2":
                schedule_candidate_enrichment(str(job["id"]), candidates)
            return job
        winner = repo.get_job_summary(str(job["id"]))
        if winner is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        return winner

    def check_reference_replay(saved: dict[str, Any], snapshot: dict[str, Any] | None) -> None:
        from c2hunter_analysis.ddos_signatures import load_reference

        previous = load_reference(saved)

        def selection(value: dict[str, Any] | None) -> Any:
            return (
                (value["reference"]["job_id"], value["reference"]["dataset_id"]) if value else None
            )

        if selection(previous) != selection(snapshot):
            raise ApiError(
                409, "DDOS_REFERENCE_IDEMPOTENCY_CONFLICT", "동일 요청 키의 정상 참조가 다릅니다"
            )

    def job_request_intent(
        payload: AnalysisJobCreate | PcapAnalysisJobCreate, *, inherit_detector_weights: bool
    ) -> dict[str, Any]:
        intent = payload.model_dump(mode="json")
        # None denotes selection of the configured default, not its mutable value.
        # Explicit maps have already passed AnalysisParameters normalization.
        if inherit_detector_weights:
            intent["analysis"]["detector_weights"] = None
        # Preserve pre-option DDoS identities without changing the saved analysis settings.
        if (
            payload.analysis.module == "ddos_attack"
            and payload.analysis.single_host_detection_enabled is False
        ):
            intent["analysis"].pop("single_host_detection_enabled")
        return intent

    def request_binding(route: str, intent: dict[str, Any]) -> str:
        from c2hunter_analysis.ddos_signatures import digest

        return digest({"route": route, "request": intent})

    def check_request_replay(
        saved: dict[str, Any],
        binding: str | None,
        selection: Any,
        *,
        inherit_reference: bool = False,
        reanalysis_binding: str | None = None,
        explicit_traffic_selection: bool = False,
    ) -> None:
        if explicit_traffic_selection and saved.get("reanalysis_request_binding") is None:
            raise ApiError(
                409,
                "REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT",
                "A legacy request cannot adopt traffic selection",
            )
        if saved.get("reanalysis_request_binding") is not None:
            if saved["reanalysis_request_binding"] != reanalysis_binding:
                raise ApiError(
                    409,
                    "REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT",
                    "The reanalysis request intent differs",
                )
            return
        from c2hunter_analysis.ddos_signatures import load_reference

        previous = load_reference(saved)
        selected = selection.model_dump(mode="json") if selection is not None else None
        expected = (
            {key: previous["reference"][key] for key in ("job_id", "dataset_id")}
            if previous is not None
            else None
        )
        if not inherit_reference and selected != expected:
            raise ApiError(
                409, "DDOS_REFERENCE_IDEMPOTENCY_CONFLICT", "동일 요청 키의 정상 참조가 다릅니다"
            )
        if (
            saved.get("ddos_request_binding") is not None
            and saved["ddos_request_binding"] != binding
        ):
            raise ApiError(
                409, "DDOS_REQUEST_IDEMPOTENCY_CONFLICT", "동일 요청 키의 분석 요청이 다릅니다"
            )

    def replay_request(
        key: str | None,
        binding: str | None,
        selection: Any,
        *,
        inherit_reference: bool = False,
        reanalysis_binding: str | None = None,
        explicit_traffic_selection: bool = False,
    ) -> dict[str, Any] | None:
        if key is None:
            return None
        saved = repo.get_job_by_idempotency(key)
        if saved is not None and (
            saved.get("reanalysis_request_binding") is not None
            or explicit_traffic_selection
            or (binding is not None and saved.get("ddos_request_binding") is not None)
        ):
            check_request_replay(
                saved,
                binding,
                selection,
                inherit_reference=inherit_reference,
                reanalysis_binding=reanalysis_binding,
                explicit_traffic_selection=explicit_traffic_selection,
            )
            return _public_job(saved)
        return None

    def bind_ddos_reference(job: dict[str, Any], snapshot: dict[str, Any] | None) -> None:
        from c2hunter_analysis.ddos_signatures import digest, reference_sample

        if snapshot is not None:
            reference_sample(snapshot)
            job["ddos_reference_snapshot"] = snapshot
            job["ddos_reference_binding"] = digest(snapshot)

    def selected_ddos_reference(
        selection: Any, request: Request, source: dict[str, Any] | None = None
    ) -> dict[str, Any] | None:
        from .ddos_reference import ReferenceError

        if selection is None:
            return None
        if source is not None and (
            selection.job_id == source["id"] or selection.dataset_id == source["dataset_id"]
        ):
            raise ApiError(
                422, "DDOS_REFERENCE_SAME_DATASET", "별도 정상 참조 데이터셋이 필요합니다"
            )
        try:
            admitted = repo.read_ddos_reference(selection.job_id, selection.dataset_id)
        except ReferenceError as exc:
            raise ApiError(422, str(exc), "정상 참조 근거를 사용할 수 없습니다") from exc
        return {
            "version": "ddos-normal-reference-v1",
            "reference": {
                "job_id": selection.job_id,
                "dataset_id": selection.dataset_id,
                "content_digest": admitted["content_digest"],
                "record_count": len(admitted["records"]),
                "coverage_limited": admitted["coverage_limited"],
                "selected_by": _request_actor(request),
                "selected_at": datetime.now(UTC).isoformat(),
            },
            "records": admitted["records"],
        }

    @app.post("/api/v1/analysis-jobs", status_code=201)
    def create_analysis_job(payload: AnalysisJobCreate, request: Request) -> dict[str, Any]:
        binding = (
            request_binding(
                "ordinary",
                job_request_intent(
                    payload,
                    inherit_detector_weights="detector_weights"
                    not in payload.analysis.model_fields_set,
                ),
            )
            if payload.analysis.module == "ddos_attack"
            else None
        )
        replay = replay_request(payload.idempotency_key, binding, payload.ddos_normal_reference)
        if replay is not None:
            return replay
        missing = [
            sensor_id for sensor_id in payload.sensor_ids if repo.get_sensor(sensor_id) is None
        ]
        if missing:
            raise ApiError(
                404, "SENSOR_NOT_FOUND", "분석 센서를 찾을 수 없습니다", {"sensor_ids": missing}
            )
        if payload.flow_records and not config.inline_flow_records_enabled:
            raise ApiError(
                409,
                "INLINE_FLOWS_DISABLED",
                "flow_records inline 입력은 테스트/호환 모드에서만 허용됩니다",
            )
        if "detector_weights" not in payload.analysis.model_fields_set:
            configured_default = default_detector_weights()
            if configured_default is not None:
                payload.analysis.detector_weights = configured_default
        ensure_live_capture_bpf_compatible(payload)
        reference_snapshot = selected_ddos_reference(payload.ddos_normal_reference, request)
        requested_job = build_job(payload)
        if binding is not None:
            requested_job["ddos_request_binding"] = binding
        bind_ddos_reference(requested_job, reference_snapshot)
        requested_job["payload_signatures"] = payload_signature_snapshot()
        requested_job["allowlist"] = allowlist_snapshot()
        job, created = reserve_analysis(requested_job)
        if not created:
            check_request_replay(job, binding, payload.ddos_normal_reference)
            check_reference_replay(job, reference_snapshot)
            return _public_job(job)
        if payload.flow_records:
            job = execute_analysis(job)
        elif not config.inline_flow_records_enabled:
            job = begin_live_capture(job) if payload.mode == "LIVE" else enqueue_analysis(job)
        return _public_job(job)

    @app.post("/api/v1/pcap-analysis-jobs/initiate", status_code=201)
    def initiate_pcap_analysis_job(
        payload: PcapAnalysisJobCreate, request: Request
    ) -> dict[str, Any]:
        binding = (
            request_binding("initiate", job_request_intent(payload, inherit_detector_weights=False))
            if payload.analysis_module == "ddos_attack"
            else None
        )
        replay = replay_request(payload.idempotency_key, binding, payload.ddos_normal_reference)
        if replay is not None:
            return replay
        reference_snapshot = selected_ddos_reference(payload.ddos_normal_reference, request)
        now = datetime.now(UTC)
        analysis = payload.analysis.model_dump(mode="json")
        if (
            payload.analysis_module == "c2"
            and "detector_weights" not in payload.analysis.model_fields_set
            and (preset_weights := default_detector_weights()) is not None
        ):
            analysis["detector_weights"] = preset_weights
        requested = AnalysisJobCreate.model_validate(
            {
                "name": payload.name,
                "idempotency_key": payload.idempotency_key,
                "sensor_ids": ["pcap-upload:pending"],
                "mode": "PCAP_UPLOAD",
                "start_time": now,
                "end_time": now + timedelta(microseconds=1),
                "capture": {
                    "max_packets": config.pcap_upload_max_packets,
                    "directions": ["INBOUND", "OUTBOUND", "UNKNOWN"],
                    "store_pcap": True,
                },
                "analysis": analysis,
                "internal_networks": payload.internal_networks,
            }
        )
        job = build_job(requested)
        if binding is not None:
            job["ddos_request_binding"] = binding
        bind_ddos_reference(job, reference_snapshot)
        job["payload_signatures"] = payload_signature_snapshot()
        job["allowlist"] = allowlist_snapshot()
        job["description"] = payload.description
        job["source"] = {
            "filename": payload.filename,
            "packet_bytes_retained": False,
        }
        job["processing"] = {
            "phase": "UPLOAD_PENDING",
            "phase_started_at": now.isoformat(),
            "updated_at": now.isoformat(),
        }
        saved, created = reserve_analysis(job)
        if not created:
            check_request_replay(saved, binding, payload.ddos_normal_reference)
            check_reference_replay(saved, reference_snapshot)
        return _public_job(saved)

    @app.put("/api/v1/pcap-analysis-jobs/{job_id}/capture", status_code=202)
    async def upload_pcap_analysis_capture(job_id: str, request: Request) -> dict[str, Any]:
        job = repo.get_job(job_id)
        if job is None or job.get("mode") != "PCAP_UPLOAD":
            raise ApiError(404, "JOB_NOT_FOUND", "PCAP 분석 작업을 찾을 수 없습니다")
        media_type = request.headers.get("content-type", "").split(";", 1)[0].lower()
        if media_type not in {
            "application/octet-stream",
            "application/vnd.tcpdump.pcap",
            "application/x-pcap",
            "application/x-pcapng",
        }:
            raise ApiError(
                415,
                "UNSUPPORTED_PCAP_MEDIA_TYPE",
                "PCAP 업로드는 binary PCAP/PCAPNG content type이어야 합니다",
            )
        announced = request.headers.get("content-length")
        if announced is not None:
            try:
                announced_size = int(announced)
            except ValueError as exc:
                raise ApiError(
                    400, "INVALID_CONTENT_LENGTH", "Content-Length가 유효하지 않습니다"
                ) from exc
            if announced_size > config.pcap_upload_max_bytes:
                raise ApiError(413, "PCAP_TOO_LARGE", "PCAP 파일이 허용 크기를 초과합니다")

        uploaded = bytearray()
        async for chunk in request.stream():
            if len(uploaded) + len(chunk) > config.pcap_upload_max_bytes:
                raise ApiError(413, "PCAP_TOO_LARGE", "PCAP 파일이 허용 크기를 초과합니다")
            uploaded.extend(chunk)
        if not uploaded:
            raise ApiError(422, "EMPTY_PCAP", "업로드된 PCAP 파일이 비어 있습니다")
        content = bytes(uploaded)
        digest = hashlib.sha256(content).hexdigest()
        current = repo.get_job(job_id)
        if current is None:
            raise ApiError(404, "JOB_NOT_FOUND", "PCAP 분석 작업을 찾을 수 없습니다")
        from c2hunter_analysis.ddos_signatures import load_reference

        try:
            reference = load_reference(current)
        except ValueError as exc:
            raise ApiError(
                422, "DDOS_REFERENCE_INVALID", "정상 참조 근거를 사용할 수 없습니다"
            ) from exc
        if reference is not None and reference["reference"]["dataset_id"] == f"pcap:{digest}":
            raise ApiError(
                422, "DDOS_REFERENCE_SAME_DATASET", "별도 정상 참조 데이터셋이 필요합니다"
            )
        source = dict(current.get("source", {}))
        if source.get("packet_bytes_retained") is True:
            if source.get("sha256") != digest or int(source.get("size_bytes", -1)) != len(content):
                raise ApiError(
                    409,
                    "PCAP_UPLOAD_CONFLICT",
                    "이 작업에는 다른 PCAP 원본이 이미 저장되어 있습니다",
                )
            return _public_job(current)
        current_processing = current.get("processing")
        current_phase = (
            str(current_processing.get("phase", "")) if isinstance(current_processing, dict) else ""
        )
        if current_phase not in {"UPLOAD_PENDING", "UPLOADING"}:
            raise ApiError(409, "INVALID_JOB_STATE", "PCAP 업로드 상태가 변경되었습니다")
        if current_phase == "UPLOAD_PENDING":
            for state, reason in (
                (JobState.WAITING_FOR_SENSOR, "offline upload slot allocated"),
                (JobState.CAPTURING, "offline upload transfer started"),
                (JobState.UPLOADING, "offline capture bytes received"),
            ):
                machine.transition(current, state, reason)
        elif current.get("status") != JobState.UPLOADING:
            raise ApiError(409, "INVALID_JOB_STATE", "PCAP 업로드 상태가 변경되었습니다")
        source.update(
            {
                "size_bytes": len(content),
                "sha256": digest,
                "packet_bytes_retained": True,
            }
        )
        current["source"] = source
        machine.transition(current, JobState.INGESTING, "immutable upload stored")
        occurred_at = datetime.now(UTC).isoformat()
        current["processing"] = {
            "phase": "UPLOAD_STORED",
            "phase_started_at": occurred_at,
            "updated_at": occurred_at,
        }
        try:
            published = repo.publish_job_capture(current, content)
        except Exception as exc:
            raise ApiError(
                503,
                "PCAP_STORAGE_UNAVAILABLE",
                "업로드한 PCAP 원본을 저장하지 못했습니다",
            ) from exc
        if published is not None:
            return _public_job(published)
        latest = repo.get_job(job_id)
        if latest is None:
            raise ApiError(404, "JOB_NOT_FOUND", "PCAP 분석 작업을 찾을 수 없습니다")
        latest_source = latest.get("source")
        if (
            isinstance(latest_source, dict)
            and latest_source.get("packet_bytes_retained") is True
            and latest_source.get("sha256") == digest
            and int(latest_source.get("size_bytes", -1)) == len(content)
        ):
            return _public_job(latest)
        if isinstance(latest_source, dict) and latest_source.get("packet_bytes_retained") is True:
            raise ApiError(
                409,
                "PCAP_UPLOAD_CONFLICT",
                "이 작업에는 다른 PCAP 원본이 이미 저장되어 있습니다",
            )
        raise ApiError(409, "INVALID_JOB_STATE", "PCAP 업로드 상태가 변경되었습니다")

    @app.post("/api/v1/pcap-analysis-jobs", status_code=201)
    async def create_pcap_analysis_job(
        request: Request,
        name: str = Query(min_length=1, max_length=200),
        filename: str = Query(min_length=1, max_length=255),
        analysis_module: Literal["c2", "network_anomaly", "ddos_attack"] = Query(default="c2"),
        internal_networks: str = Query(default="10.0.0.0/8", min_length=1, max_length=10000),
        description: str = Query(default="", max_length=5000),
        idempotency_key: str | None = Query(default=None, min_length=1, max_length=200),
        minimum_candidate_score: int = Query(default=0, ge=0, le=100),
        max_candidates: int = Query(default=100, ge=1, le=10000),
        minimum_distinct_clients: int = Query(default=3, ge=2, le=100000),
        single_host_detection_enabled: bool = Query(default=False),
        periodicity_min_samples: int = Query(default=5, ge=3, le=100000),
        detector_weights: str | None = Query(default=None, max_length=2000),
        ml_anomaly_enabled: bool = Query(default=False),
        ml_anomaly_allow_standalone: bool = Query(default=False),
        ml_anomaly_min_population: int = Query(default=30, ge=8, le=100000),
        ml_anomaly_min_candidate_samples: int = Query(default=5, ge=3, le=100000),
        ml_anomaly_z_threshold: float = Query(default=3.5, ge=2.0, le=20.0),
        ml_anomaly_feature_z_floor: float = Query(default=1.0, ge=0.0, le=10.0),
        ml_anomaly_min_directional_features: int = Query(default=2, ge=1, le=6),
        ml_anomaly_contribution_cap: float = Query(default=5.0, ge=0.0, le=5.0),
        ddos_min_source_count: int = Query(default=20, ge=2, le=100000),
        ddos_min_packet_count: int = Query(default=1000, ge=1, le=2**63 - 1),
        ddos_min_packets_per_second: int = Query(default=100, ge=1, le=10_000_000),
        ddos_min_bits_per_second: int = Query(default=1_000_000, ge=1, le=10**13),
        ddos_bucket_seconds: int = Query(default=1, ge=1, le=60),
        ddos_min_duration_seconds: int = Query(default=3, ge=1, le=3600),
        ddos_baseline_min_buckets: int = Query(default=20, ge=5, le=3600),
        ddos_baseline_ratio: float = Query(default=5, ge=1, le=1000),
        ddos_mad_z_threshold: float = Query(default=6, ge=2, le=100),
        ddos_protocol_share_threshold: float = Query(default=0.8, ge=0.5, le=1),
        ddos_tcp_flag_share_threshold: float = Query(default=0.8, ge=0.5, le=1),
        ddos_response_ratio_max: float = Query(default=0.2, ge=0, le=1),
        ddos_reflection_port_share_threshold: float = Query(default=0.6, ge=0.5, le=1),
        ddos_reflection_min_average_packet_bytes: int = Query(default=256, ge=1, le=65535),
        ddos_overlap_window_seconds: int = Query(default=10, ge=1, le=300),
        ddos_normal_reference_job_id: str | None = Query(
            default=None, min_length=1, max_length=200
        ),
        ddos_normal_reference_dataset_id: str | None = Query(
            default=None, min_length=1, max_length=200
        ),
    ) -> dict[str, Any]:
        selection = None
        if ddos_normal_reference_job_id is not None or ddos_normal_reference_dataset_id is not None:
            if (
                analysis_module != "ddos_attack"
                or ddos_normal_reference_job_id is None
                or ddos_normal_reference_dataset_id is None
            ):
                raise ApiError(
                    422,
                    "INVALID_DDOS_REFERENCE_SELECTION",
                    "DDoS 참조 작업과 데이터셋 ID가 필요합니다",
                )
            selection = DDoSNormalReference(
                job_id=ddos_normal_reference_job_id, dataset_id=ddos_normal_reference_dataset_id
            )
        try:
            if detector_weights is None:
                normalized_detector_weights = AnalysisParameters().detector_weights
            else:
                raw_detector_weights = json.loads(detector_weights)
                normalized_detector_weights = AnalysisParameters(
                    detector_weights=raw_detector_weights
                ).detector_weights
        except (json.JSONDecodeError, ValidationError) as exc:
            raise ApiError(
                422,
                "INVALID_DETECTOR_WEIGHTS",
                "탐지 가중치는 알려진 detector 이름과 0~2 사이 숫자를 가진 JSON object여야 합니다",
            ) from exc
        media_type = request.headers.get("content-type", "").split(";", 1)[0].lower()
        supported_media_types = {
            "application/octet-stream",
            "application/vnd.tcpdump.pcap",
            "application/x-pcap",
            "application/x-pcapng",
        }
        if media_type not in supported_media_types:
            raise ApiError(
                415,
                "UNSUPPORTED_PCAP_MEDIA_TYPE",
                "PCAP 업로드는 binary PCAP/PCAPNG content type이어야 합니다",
            )
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                announced_size = int(content_length)
            except ValueError as exc:
                raise ApiError(
                    400, "INVALID_CONTENT_LENGTH", "Content-Length가 유효하지 않습니다"
                ) from exc
            if announced_size > config.pcap_upload_max_bytes:
                raise ApiError(
                    413,
                    "PCAP_TOO_LARGE",
                    f"PCAP 파일은 {config.pcap_upload_max_bytes} bytes 이하여야 합니다",
                )
        uploaded = bytearray()
        async for chunk in request.stream():
            if len(uploaded) + len(chunk) > config.pcap_upload_max_bytes:
                raise ApiError(
                    413,
                    "PCAP_TOO_LARGE",
                    f"PCAP 파일은 {config.pcap_upload_max_bytes} bytes 이하여야 합니다",
                )
            uploaded.extend(chunk)
        if not uploaded:
            raise ApiError(422, "EMPTY_PCAP", "업로드된 PCAP 파일이 비어 있습니다")
        uploaded_bytes = bytes(uploaded)
        del uploaded

        normalized_name = name.strip()
        if not normalized_name:
            raise ApiError(422, "INVALID_ANALYSIS_NAME", "분석 이름은 공백일 수 없습니다")
        safe_filename = filename.replace("\\", "/").rsplit("/", 1)[-1].strip()
        if not safe_filename:
            raise ApiError(422, "INVALID_FILENAME", "PCAP 파일명이 유효하지 않습니다")
        cidrs = [value.strip() for value in internal_networks.split(",") if value.strip()]
        digest = hashlib.sha256(uploaded_bytes).hexdigest()
        analysis_parameters = {
            "profile": "ddos_botnet",
            "module": analysis_module,
            "minimum_candidate_score": minimum_candidate_score,
            "max_candidates": max_candidates,
            "minimum_distinct_clients": minimum_distinct_clients,
            "single_host_detection_enabled": single_host_detection_enabled,
            "periodicity_min_samples": periodicity_min_samples,
            "detector_weights": normalized_detector_weights,
            "ml_anomaly_enabled": ml_anomaly_enabled,
            "ml_anomaly_allow_standalone": ml_anomaly_allow_standalone,
            "ml_anomaly_min_population": ml_anomaly_min_population,
            "ml_anomaly_min_candidate_samples": ml_anomaly_min_candidate_samples,
            "ml_anomaly_z_threshold": ml_anomaly_z_threshold,
            "ml_anomaly_feature_z_floor": ml_anomaly_feature_z_floor,
            "ml_anomaly_min_directional_features": ml_anomaly_min_directional_features,
            "ml_anomaly_contribution_cap": ml_anomaly_contribution_cap,
            "ddos_min_source_count": ddos_min_source_count,
            "ddos_min_packet_count": ddos_min_packet_count,
            "ddos_min_packets_per_second": ddos_min_packets_per_second,
            "ddos_min_bits_per_second": ddos_min_bits_per_second,
            "ddos_bucket_seconds": ddos_bucket_seconds,
            "ddos_min_duration_seconds": ddos_min_duration_seconds,
            "ddos_baseline_min_buckets": ddos_baseline_min_buckets,
            "ddos_baseline_ratio": ddos_baseline_ratio,
            "ddos_mad_z_threshold": ddos_mad_z_threshold,
            "ddos_protocol_share_threshold": ddos_protocol_share_threshold,
            "ddos_tcp_flag_share_threshold": ddos_tcp_flag_share_threshold,
            "ddos_response_ratio_max": ddos_response_ratio_max,
            "ddos_reflection_port_share_threshold": ddos_reflection_port_share_threshold,
            "ddos_reflection_min_average_packet_bytes": (ddos_reflection_min_average_packet_bytes),
            "ddos_overlap_window_seconds": ddos_overlap_window_seconds,
        }
        binding = None
        if analysis_module == "ddos_attack":
            try:
                intent_payload = PcapAnalysisJobCreate.model_validate(
                    {
                        "name": normalized_name,
                        "filename": safe_filename,
                        "description": description,
                        "idempotency_key": idempotency_key or "pcap-upload",
                        "analysis_module": analysis_module,
                        "analysis": analysis_parameters,
                        "internal_networks": cidrs,
                        "ddos_normal_reference": selection,
                    }
                )
            except ValidationError as exc:
                raise ApiError(
                    422, "INVALID_PCAP_ANALYSIS_PARAMETER", "PCAP 분석 설정이 유효하지 않습니다"
                ) from exc
            cidrs = intent_payload.internal_networks
            binding = request_binding(
                "binary",
                {
                    **job_request_intent(
                        intent_payload, inherit_detector_weights=detector_weights is None
                    ),
                    "capture_sha256": digest,
                },
            )
        replay = replay_request(idempotency_key, binding, selection)
        if replay is not None:
            return replay
        if detector_weights is None:
            analysis_parameters["detector_weights"] = (
                default_detector_weights() or normalized_detector_weights
            )
        reference_snapshot = selected_ddos_reference(selection, request)
        sensor_id = f"pcap-upload:{digest[:12]}"
        try:
            parsed = await run_in_threadpool(
                parse_pcap,
                uploaded_bytes,
                sensor_id=sensor_id,
                internal_networks=cidrs,
                max_packets=config.pcap_upload_max_packets,
                retain_packet_bytes=False,
                retain_network_evidence=analysis_module in {"network_anomaly", "ddos_attack"},
            )
        except PcapParseError as exc:
            status = 413 if exc.code == "PCAP_PACKET_LIMIT_EXCEEDED" else 422
            raise ApiError(status, exc.code, str(exc)) from exc

        end_time = parsed.end_time
        if end_time <= parsed.start_time:
            end_time = parsed.start_time + timedelta(microseconds=1)
        payload = AnalysisJobCreate.model_validate(
            {
                "name": normalized_name,
                "idempotency_key": idempotency_key or f"pcap-{digest}-{uuid.uuid4()}",
                "sensor_ids": [sensor_id],
                "mode": "PCAP_UPLOAD",
                "start_time": parsed.start_time,
                "end_time": end_time,
                "capture": {
                    "max_packets": parsed.captured_packet_count,
                    "directions": ["INBOUND", "OUTBOUND", "UNKNOWN"],
                    "store_pcap": True,
                },
                "analysis": analysis_parameters,
                "internal_networks": cidrs,
                "flow_records": list(parsed.records),
            }
        )
        if (
            reference_snapshot is not None
            and reference_snapshot["reference"]["dataset_id"] == f"pcap:{digest}"
        ):
            raise ApiError(
                422, "DDOS_REFERENCE_SAME_DATASET", "별도 정상 참조 데이터셋이 필요합니다"
            )
        job = build_job(payload, dataset_id=f"pcap:{digest}")
        if binding is not None:
            job["ddos_request_binding"] = binding
        bind_ddos_reference(job, reference_snapshot)
        job["payload_signatures"] = payload_signature_snapshot()
        job["allowlist"] = allowlist_snapshot()
        job["description"] = description
        job["source"] = {
            "filename": safe_filename,
            "capture_format": parsed.capture_format,
            "size_bytes": len(uploaded_bytes),
            "sha256": digest,
            "packet_bytes_retained": True,
            "captured_packet_count": parsed.captured_packet_count,
            "parsed_packet_count": parsed.parsed_packet_count,
            "skipped_packet_count": parsed.skipped_packet_count,
            "link_types": list(parsed.link_types),
        }
        attach_ddos_coverage_context(job)
        attach_network_coverage_context(job)
        job, created = await run_in_threadpool(reserve_analysis, job)
        if not created:
            check_request_replay(job, binding, selection)
            check_reference_replay(job, reference_snapshot)
            return _public_job(job)
        try:
            repo.save_job_capture(job["id"], uploaded_bytes)
        except Exception as exc:
            repo.delete_job(job["id"])
            raise ApiError(
                503,
                "PCAP_STORAGE_UNAVAILABLE",
                "업로드한 PCAP 원본을 저장하지 못했습니다",
            ) from exc
        build_offline_upload_index(
            repo,
            str(job["id"]),
            max_packets=cast(int, config.pcap_offset_index_max_packets),
            max_interfaces=config.pcap_offset_index_max_interfaces,
            batch_size=config.pcap_offset_index_batch_size,
            request_postings=config.pcap_posting_index_enabled,
            posting_schema_version=PCAP_POSTING_INDEX_SCHEMA_VERSION,
            posting_parser_contract_version=PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION,
            filter_contract_version=PCAP_FILTER_CONTRACT_VERSION,
            posting_queue_capacity=config.pcap_posting_index_queue_capacity,
            posting_max_attempts=config.pcap_posting_index_max_attempts,
        )
        del uploaded_bytes
        if isinstance(work_queue, MemoryControllerQueue):
            return _public_job(await run_in_threadpool(execute_analysis, job))
        for state, reason in (
            (JobState.WAITING_FOR_SENSOR, "uploaded capture accepted"),
            (JobState.CAPTURING, "uploaded immutable capture selected"),
            (JobState.UPLOADING, "uploaded packet records decoded"),
            (JobState.INGESTING, "uploaded flow records validated"),
            (JobState.ANALYZING, "uploaded capture analysis enqueued"),
        ):
            machine.transition(job, state, reason)
        saved = repo.save_job_metadata(job)
        enqueue_worker_job(job)
        return _public_job(saved)

    @app.get("/api/v1/analysis-jobs")
    def list_analysis_jobs(
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
        status: str | None = None,
        source_type: str | None = None,
        search: str | None = Query(default=None, max_length=200),
        sort: str = "-created_at",
    ) -> dict[str, Any]:
        items = repo.list_jobs()
        if status:
            items = [item for item in items if item["status"] == status]
        if source_type:
            items = [item for item in items if item.get("source_type") == source_type]
        if search:
            normalized = search.casefold()
            items = [
                item
                for item in items
                if normalized in str(item.get("name", "")).casefold()
                or normalized in str(item.get("description", "")).casefold()
            ]
        descending = sort.startswith("-")
        field = sort.removeprefix("-")
        if field not in {"created_at", "updated_at", "name", "status", "source_type"}:
            raise ApiError(422, "INVALID_SORT", "허용되지 않은 정렬 필드")
        items.sort(key=lambda item: str(item.get(field, "")), reverse=descending)
        summaries = []
        for item in items:
            summary = {
                key: value
                for key, value in item.items()
                if key
                not in {
                    "flow_records",
                    "transitions",
                    "volatile_capture",
                    "ddos_attack",
                    "pcap_attack_guidance",
                }
            }
            candidate_count = item.get("candidate_count")
            if candidate_count is None:
                candidate_count = len(repo.get_candidates(item["id"]))
            summary["candidate_count"] = int(candidate_count)
            summaries.append(_public_job(summary))
        return _page(summaries, page, page_size)

    @app.get("/api/v1/analysis-jobs/{job_id}")
    def get_analysis_job(job_id: str) -> dict[str, Any]:
        job = repo.get_job_summary(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        return _public_job(job)

    @app.get("/api/v1/ai-capabilities")
    def ai_capabilities() -> dict[str, Any]:
        endpoint = urlsplit(config.ai_model_base_url)
        network_supported = callable(getattr(gateway, "interpret_network_cancellable", None))
        ddos_supported = callable(getattr(gateway, "interpret_ddos_cancellable", None))
        supported = network_supported or ddos_supported
        enabled = config.ai_analysis_enabled and ai_service is not None and ai_tasks is not None
        available = False
        if enabled and supported:
            try:
                ready = getattr(gateway, "ready", None)
                available = (
                    callable(ready) and bool(ready()) and ai_tasks is not None and ai_tasks.ready()
                )
            except Exception:
                available = False
        reason = (
            None
            if available
            else ("AI_ANALYSIS_DISABLED" if not enabled else "AI_MODEL_UNAVAILABLE")
        )
        return {
            "network_interpretation": network_supported,
            "ddos_interpretation": ddos_supported,
            "available": available,
            "provider": config.ai_model_provider,
            "model_name": config.ai_model_name,
            "destination": f"{endpoint.scheme}://{endpoint.netloc}" if supported else None,
            "remote": config.ai_model_endpoint_is_remote,
            "reason": reason,
        }

    @app.post(
        "/api/v1/analysis-jobs/{job_id}/ai-runs",
        status_code=201,
        response_model=AIAnalysisRunResponse,
        response_model_exclude_unset=True,
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {"schema": AIAnalysisRunCreate.model_json_schema()}
                },
            }
        },
    )
    async def create_ai_analysis_run(
        job_id: str,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        from . import historical_ai as historical_dto
        from .historical_ai_http import create_payload, domain_errors, transport_error
        from .historical_ai_storage import HISTORICAL_STORAGE_ERRORS

        payload = await create_payload(request)
        try:
            if payload.baseline_mode == "historical":

                def historical_create() -> dict[str, Any]:
                    with domain_errors():
                        return create_ai_analysis_run_sync(job_id, payload, request, response)

                return cast(
                    dict[str, Any],
                    await app.state.baseline_transport.call(historical_create),
                )
            return await run_in_threadpool(
                create_ai_analysis_run_sync, job_id, payload, request, response
            )
        except (historical_dto.HistoricalAIError, *HISTORICAL_STORAGE_ERRORS) as error:
            raise transport_error(error) from None

    def create_ai_analysis_run_sync(
        job_id: str,
        payload: AIAnalysisRunCreate,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        if not config.ai_analysis_enabled or ai_service is None or ai_tasks is None:
            raise ApiError(503, "AI_ANALYSIS_DISABLED", "AI 분석 기능이 비활성화되어 있습니다")
        source_job = repo.get_job_summary(job_id) if payload.baseline_mode == "off" else None
        source_module = (
            source_job.get("analysis", {}).get("module") if source_job is not None else None
        )
        expected_kind = {
            "c2": "C2",
            "network_anomaly": "NETWORK_ANOMALY",
            "ddos_attack": "DDOS_ATTACK",
        }.get(str(source_module))
        if expected_kind is not None and payload.analysis_kind != expected_kind:
            if source_module == "ddos_attack":
                raise ApiError(
                    409,
                    "ANALYSIS_MODULE_NOT_C2",
                    "DDoS 분석에는 DDOS_ATTACK AI 분석 유형이 필요합니다",
                )
            raise ApiError(
                409,
                "ANALYSIS_KIND_MISMATCH",
                "AI 분석 유형이 원본 분석 모듈과 일치하지 않습니다",
            )
        if config.ai_model_endpoint_is_remote and not payload.allow_remote:
            raise ApiError(409, "AI_REMOTE_CONSENT_REQUIRED", "Remote model consent required")
        if payload.analysis_kind in {"NETWORK_ANOMALY", "DDOS_ATTACK"}:
            capabilities = ai_capabilities()
            capability_name = (
                "network_interpretation"
                if payload.analysis_kind == "NETWORK_ANOMALY"
                else "ddos_interpretation"
            )
            if not capabilities[capability_name] or not capabilities["available"]:
                label = (
                    "Network interpretation"
                    if payload.analysis_kind == "NETWORK_ANOMALY"
                    else "DDoS interpretation"
                )
                raise ApiError(503, "AI_MODEL_UNAVAILABLE", f"{label} model unavailable")
        principal = getattr(request.state, "principal", None)
        created_by = str(getattr(principal, "subject", "anonymous"))
        try:
            run, created = ai_service.create_run(
                analysis_job_id=job_id,
                idempotency_key=payload.idempotency_key,
                candidate_limit=payload.candidate_limit,
                created_by=created_by,
                analysis_kind=payload.analysis_kind,
                language=payload.language,
                discovery_mode=payload.discovery_mode,
                baseline_mode=payload.baseline_mode,
                baseline_reference=payload.baseline_reference,
                allow_remote=payload.allow_remote,
                baseline_admission=app.state.baseline_admission,
            )
        except AIAnalysisError as exc:
            message = str(exc)
            if message == "analysis job not found":
                raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다") from exc
            raise ApiError(409, "AI_RUN_NOT_ALLOWED", message) from exc
        if not created:
            response.status_code = 200
        historical_dispatch = payload.baseline_mode == "historical" and run["status"] == "QUEUED"
        if created or historical_dispatch:
            started = perf_counter()
            try:
                if historical_dispatch:
                    ai_tasks.ensure_enqueued(run["id"])
                else:
                    ai_tasks.enqueue(run["id"])
            except OverflowError as exc:
                if not local_ai_worker_enabled:
                    raise
                ai_service.cancel(run["id"], "local AI queue capacity exceeded")
                raise ApiError(503, "AI_QUEUE_FULL", "Local AI queue capacity exceeded") from exc
            except Exception as exc:
                from .historical_ai_storage import HISTORICAL_STORAGE_ERRORS

                reason = type(exc).__name__
                safe_ai_metric(lambda: ai_enqueue_failures.labels(reason=reason).inc())
                # Inline dispatch may fail in storage, not in the queue. Preserve
                # its uncertain outcome and the existing domain error mapping.
                if historical_dispatch and not isinstance(exc, HISTORICAL_STORAGE_ERRORS):
                    raise ApiError(
                        503, "AI_QUEUE_UNAVAILABLE", "AI queue dispatch could not be confirmed"
                    ) from None
                raise
            finally:
                waiting_depth: int | None
                try:
                    waiting_depth = ai_tasks.depth()
                except Exception:
                    waiting_depth = None
                if waiting_depth is not None:
                    safe_ai_metric(lambda: ai_queue_waiting_depth.set(waiting_depth))
                safe_ai_metric(
                    lambda: ai_enqueue_latency.labels(provider=config.ai_model_provider).observe(
                        perf_counter() - started
                    )
                )
            stored_run = repo.get_ai_run(run["id"])
            if stored_run is None:
                raise ApiError(
                    500,
                    "AI_RUN_PERSISTENCE_ERROR",
                    "AI Run 저장 상태를 읽을 수 없습니다",
                )
            run = stored_run
        repo.append_audit_event(
            "ai-run-create",
            run["id"],
            {
                "analysis_job_id": job_id,
                "created_by": created_by,
                "created": created,
                "status": run["status"],
            },
        )
        return _public_ai_run(run)

    @app.get(
        "/api/v1/analysis-jobs/{job_id}/ai-runs",
        response_model=AIAnalysisRunListResponse,
        response_model_exclude_unset=True,
    )
    def list_ai_analysis_runs(
        job_id: str,
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
    ) -> dict[str, Any]:
        from .historical_ai_http import domain_errors
        from .historical_ai_storage import historical_marker

        with domain_errors():
            saved = repo.list_ai_runs(job_id)
            if (
                not any(historical_marker(run) for run in saved)
                and repo.get_job_summary(job_id) is None
            ):
                raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
            runs = [_public_ai_run(run) for run in saved]
        return _page(runs, page, page_size)

    @app.get(
        "/api/v1/ai-runs/{run_id}",
        response_model=AIAnalysisRunResponse,
        response_model_exclude_unset=True,
    )
    def get_ai_analysis_run(run_id: str) -> dict[str, Any]:
        from .historical_ai_http import domain_errors

        with domain_errors():
            run = repo.get_ai_run(run_id)
            if run is None:
                raise ApiError(404, "AI_RUN_NOT_FOUND", "AI 분석 Run을 찾을 수 없습니다")
            return _public_ai_run(run)

    @app.get("/api/v1/ai-runs/{run_id}/selection", response_model=AISelectionPage)
    def list_ai_run_selection(
        run_id: str,
        offset: int = Query(0, ge=0, le=2048),
        limit: int = Query(20, ge=1, le=50),
    ) -> dict[str, Any]:
        run = repo.get_ai_run(run_id)
        if run is None:
            raise ApiError(404, "AI_RUN_NOT_FOUND", "AI 분석 Run을 찾을 수 없습니다")
        from .historical_ai_storage import historical_marker, materialize_historical_run

        if historical_marker(run):
            run, _ = materialize_historical_run(run)
        inventory = run.get("selection_inventory", [])
        total = len(inventory)
        items = inventory[offset : offset + limit]
        next_offset = offset + len(items)
        return {
            "items": items,
            "total": total,
            "offset": offset,
            "limit": limit,
            "next_offset": next_offset if next_offset < total else None,
        }

    @app.get("/api/v1/ai-runs/{run_id}/assessments")
    def list_ai_analysis_assessments(
        run_id: str,
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
    ) -> dict[str, Any]:
        if repo.get_ai_run(run_id) is None:
            raise ApiError(404, "AI_RUN_NOT_FOUND", "AI 분석 Run을 찾을 수 없습니다")
        assessments = sorted(
            repo.list_ai_assessments(run_id),
            key=lambda item: (
                -int(item.get("review_priority", 0)),
                str(item.get("created_at", "")),
            ),
        )
        return _page(assessments, page, page_size)

    @app.get("/api/v1/ai-assessments/{assessment_id}")
    def get_ai_analysis_assessment(assessment_id: str) -> dict[str, Any]:
        assessment = repo.get_ai_assessment(assessment_id)
        if assessment is None:
            raise ApiError(404, "AI_ASSESSMENT_NOT_FOUND", "AI 후보 판정을 찾을 수 없습니다")
        return assessment

    @app.get("/api/v1/ai-assessments/{assessment_id}/feedback")
    def list_ai_feedback(assessment_id: str) -> dict[str, Any]:
        try:
            feedback = AIFeedbackService(repo).list(assessment_id)
        except AIFeedbackError as exc:
            raise ApiError(404, "AI_ASSESSMENT_NOT_FOUND", str(exc)) from exc
        return {"items": feedback, "total": len(feedback)}

    @app.post("/api/v1/ai-assessments/{assessment_id}/feedback", status_code=201)
    def create_ai_feedback(
        assessment_id: str, payload: AIFeedbackCreate, request: Request
    ) -> dict[str, Any]:
        principal = getattr(request.state, "principal", None)
        created_by = str(getattr(principal, "subject", "anonymous"))
        try:
            feedback = AIFeedbackService(repo).append(
                assessment_id=assessment_id,
                verdict=payload.verdict,
                corrected_confidence=payload.corrected_confidence,
                note=payload.note,
                created_by=created_by,
            )
        except AIFeedbackError as exc:
            raise ApiError(404, "AI_ASSESSMENT_NOT_FOUND", str(exc)) from exc
        repo.append_audit_event(
            "ai-feedback-create",
            feedback["id"],
            {
                "assessment_id": assessment_id,
                "verdict": payload.verdict,
                "created_by": created_by,
            },
        )
        safe_ai_metric(lambda: ai_feedback.labels(verdict=payload.verdict).inc())
        return feedback

    @app.get("/api/v1/ai-assessments/{assessment_id}/evidence-bundle")
    def get_ai_analysis_evidence_bundle(assessment_id: str, request: Request) -> dict[str, Any]:
        assessment = repo.get_ai_assessment(assessment_id)
        if assessment is None:
            raise ApiError(404, "AI_ASSESSMENT_NOT_FOUND", "AI 후보 판정을 찾을 수 없습니다")
        bundle = assessment.get("evidence_bundle")
        if not isinstance(bundle, dict):
            raise ApiError(404, "EVIDENCE_BUNDLE_NOT_FOUND", "Evidence Bundle을 찾을 수 없습니다")
        principal = getattr(request.state, "principal", None)
        repo.append_audit_event(
            "ai-evidence-bundle-view",
            assessment_id,
            {"viewed_by": str(getattr(principal, "subject", "anonymous"))},
        )
        return bundle

    @app.get("/api/v1/ai-assessments/{assessment_id}/artifacts")
    def list_ai_artifacts(
        assessment_id: str,
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
    ) -> dict[str, Any]:
        if repo.get_ai_assessment(assessment_id) is None:
            raise ApiError(404, "AI_ASSESSMENT_NOT_FOUND", "AI 후보 판정을 찾을 수 없습니다")
        return _page(repo.list_ai_artifacts(assessment_id), page, page_size)

    @app.get("/api/v1/ai-artifacts/{artifact_id}")
    def get_ai_artifact(artifact_id: str) -> dict[str, Any]:
        artifact = repo.get_ai_artifact(artifact_id)
        if artifact is None:
            raise ApiError(404, "AI_ARTIFACT_NOT_FOUND", "AI 생성 초안을 찾을 수 없습니다")
        return artifact

    @app.post("/api/v1/ai-assessments/{assessment_id}/artifacts/regenerate", status_code=201)
    def regenerate_ai_artifacts(assessment_id: str, request: Request) -> dict[str, Any]:
        stored = repo.get_ai_assessment(assessment_id)
        if stored is None:
            raise ApiError(404, "AI_ASSESSMENT_NOT_FOUND", "AI 후보 판정을 찾을 수 없습니다")
        from .historical_ai_mutations import saved_bundle
        from .historical_ai_storage import historical_marker

        historical = historical_marker(stored)
        historical_bundle = saved_bundle(repo, stored) if historical else None
        try:
            assessment = CandidateAssessment.model_validate(stored.get("assessment"))
            bundle = historical_bundle or CandidateEvidenceBundle.model_validate(
                stored.get("evidence_bundle")
            )
            artifacts = build_ai_artifacts(
                assessment_id=assessment_id,
                ai_run_id=str(stored["ai_run_id"]),
                analysis_job_id=str(stored["analysis_job_id"]),
                assessment=assessment,
                bundle=bundle,
            )
        except (AIArtifactError, ValidationError, KeyError, TypeError, ValueError) as exc:
            if historical:
                raise ApiError(
                    503, "BASELINE_STORAGE_UNAVAILABLE", "기준선 저장소를 사용할 수 없습니다"
                ) from None
            raise ApiError(409, "AI_ARTIFACT_REGENERATION_FAILED", str(exc)) from exc
        artifacts = [repo.save_ai_artifact(artifact) for artifact in artifacts]
        principal = getattr(request.state, "principal", None)
        repo.append_audit_event(
            "ai-artifacts-regenerate",
            assessment_id,
            {
                "regenerated_by": str(getattr(principal, "subject", "anonymous")),
                "artifact_ids": [artifact["id"] for artifact in artifacts],
            },
        )
        return {"items": artifacts, "total": len(artifacts)}

    def review_ai_artifact(
        artifact_id: str,
        payload: AIArtifactReview,
        request: Request,
        status: Literal["APPROVED", "REJECTED"],
    ) -> dict[str, Any]:
        principal = getattr(request.state, "principal", None)
        reviewed_by = str(getattr(principal, "subject", "anonymous"))
        try:
            artifact = AIArtifactService(repo).review(
                artifact_id,
                status=status,
                reviewed_by=reviewed_by,
                note=payload.note,
            )
        except AIArtifactError as exc:
            code = (
                "AI_ARTIFACT_NOT_FOUND"
                if str(exc) == "AI artifact not found"
                else "AI_ARTIFACT_REVIEW_CONFLICT"
            )
            status_code = 404 if code == "AI_ARTIFACT_NOT_FOUND" else 409
            raise ApiError(status_code, code, str(exc)) from exc
        repo.append_audit_event(
            f"ai-artifact-{status.lower()}",
            artifact_id,
            {"reviewed_by": reviewed_by, "note": payload.note},
        )
        return artifact

    @app.post("/api/v1/ai-artifacts/{artifact_id}/approve")
    def approve_ai_artifact(
        artifact_id: str, payload: AIArtifactReview, request: Request
    ) -> dict[str, Any]:
        return review_ai_artifact(artifact_id, payload, request, "APPROVED")

    @app.post("/api/v1/ai-artifacts/{artifact_id}/reject")
    def reject_ai_artifact(
        artifact_id: str, payload: AIArtifactReview, request: Request
    ) -> dict[str, Any]:
        return review_ai_artifact(artifact_id, payload, request, "REJECTED")

    @app.post(
        "/api/v1/ai-runs/{run_id}/cancel",
        response_model=AIAnalysisRunResponse,
        response_model_exclude_unset=True,
    )
    def cancel_ai_analysis_run(
        run_id: str, payload: AIAnalysisRunCancel, request: Request
    ) -> dict[str, Any]:
        if ai_service is None:
            raise ApiError(503, "AI_ANALYSIS_DISABLED", "AI 분석 기능이 비활성화되어 있습니다")
        try:
            run = ai_service.cancel(run_id, payload.reason)
        except AIAnalysisError as exc:
            raise ApiError(404, "AI_RUN_NOT_FOUND", "AI 분석 Run을 찾을 수 없습니다") from exc
        principal = getattr(request.state, "principal", None)
        repo.append_audit_event(
            "ai-run-cancel",
            run_id,
            {
                "cancelled_by": str(getattr(principal, "subject", "anonymous")),
                "reason": payload.reason,
                "status": run["status"],
            },
        )
        return _public_ai_run(run)

    @app.get("/api/v1/analysis-jobs/{job_id}/flows")
    def list_analysis_flows(
        job_id: str,
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
        candidate_ip: str | None = Query(default=None, max_length=49),
        direction: str | None = Query(
            default=None, pattern=r"^(INBOUND|OUTBOUND|BIDIRECTIONAL|UNKNOWN)$"
        ),
        protocol: str | None = Query(default=None, min_length=1, max_length=32),
        port: int | None = Query(default=None, ge=0, le=65535),
        source_port: int | None = Query(default=None, ge=0, le=65535),
        destination_port: int | None = Query(default=None, ge=0, le=65535),
        has_payload: bool | None = None,
        exclude_matches: bool = False,
        include_filter: Annotated[list[str] | None, Query(max_length=512)] = None,
        exclude_filter: Annotated[list[str] | None, Query(max_length=512)] = None,
    ) -> dict[str, Any]:
        job = repo.get_job(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        try:
            matched = filter_flows(
                job,
                labels=repo.list_flow_labels(job_id),
                candidate_ip=candidate_ip,
                direction=direction,
                protocol=protocol,
                port=port,
                source_port=source_port,
                destination_port=destination_port,
                has_payload=has_payload,
                exclude_matches=exclude_matches,
                include_filters=[json.loads(value) for value in include_filter or []],
                exclude_filters=[json.loads(value) for value in exclude_filter or []],
            )
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            if exclude_matches and "exclusion condition" in str(exc):
                raise ApiError(
                    422,
                    "INVALID_FLOW_EXCLUSION",
                    "제외 모드에는 하나 이상의 flow 조건이 필요합니다",
                ) from exc
            raise ApiError(
                422,
                "INVALID_ENDPOINT_FILTER",
                "Endpoint IP 또는 CIDR 형식이 올바르지 않습니다",
            ) from exc
        return _page(matched, page, page_size)

    @app.get("/api/v1/analysis-jobs/{job_id}/flows/{requested_flow_id}/payload-preview")
    def get_flow_payload_preview(job_id: str, requested_flow_id: str) -> dict[str, Any]:
        job = repo.get_job(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        record = next(
            (
                dict(item)
                for item in job.get("flow_records", [])
                if flow_id(job_id, dict(item)) == requested_flow_id
            ),
            None,
        )
        if record is None:
            raise ApiError(404, "FLOW_NOT_FOUND", "분석 작업에서 Flow를 찾을 수 없습니다")

        sample = str(record.get("payload_sample_hex") or "")
        if not sample:
            retained_capture = repo.get_job_capture(job_id)
            if retained_capture is None:
                raise ApiError(
                    409,
                    "PAYLOAD_PREVIEW_UNAVAILABLE",
                    (
                        "보존된 source PCAP 또는 Sensor payload sample이 없습니다. "
                        "Sensor capture.payload_preview_bytes를 1~256으로 설정한 뒤 "
                        "새 트래픽을 수집해야 합니다"
                    ),
                )
            try:
                decoded = find_pcap_record(
                    retained_capture,
                    sensor_id=str(job["sensor_ids"][0]),
                    internal_networks=list(job["internal_networks"]),
                    max_packets=config.pcap_upload_max_packets,
                    retain_payload_sample_bytes=256,
                    predicate=lambda item: flow_id(job_id, item) == requested_flow_id,
                )
            except PcapParseError as exc:
                raise ApiError(422, exc.code, str(exc)) from exc
            if decoded is None:
                raise ApiError(404, "FLOW_NOT_FOUND", "분석 작업에서 Flow를 찾을 수 없습니다")
            record = decoded
            sample = str(record.get("payload_sample_hex") or "")
        if not sample:
            raise ApiError(
                409,
                "PAYLOAD_PREVIEW_UNAVAILABLE",
                "선택한 Flow에 미리볼 Payload가 없습니다",
            )
        try:
            sample_bytes = bytes.fromhex(sample)
        except ValueError as exc:
            raise ApiError(
                409,
                "PAYLOAD_PREVIEW_CORRUPT",
                "저장된 Payload sample 형식이 올바르지 않습니다",
            ) from exc
        return {
            "flow_id": requested_flow_id,
            "payload_hex": sample,
            "payload_ascii": payload_ascii(sample),
            "sample_bytes": len(sample_bytes),
            "payload_length": record.get("payload_length"),
            "truncated": int(record.get("payload_length", 0)) > len(sample_bytes),
            "payload_hash": record.get("payload_hash"),
        }

    @app.get("/api/v1/analysis-jobs/{job_id}/flow-labels")
    def list_job_flow_labels(
        job_id: str,
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
    ) -> dict[str, Any]:
        if repo.get_job_summary(job_id) is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        labels = repo.list_flow_labels(job_id)
        return _page(labels, page, page_size)

    @app.post("/api/v1/analysis-jobs/{job_id}/flow-labels", status_code=201)
    def create_flow_label(job_id: str, payload: FlowLabelCreate) -> dict[str, Any]:
        job = repo.get_job(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        selected = next(
            (
                item
                for item in filter_flows(job, labels=repo.list_flow_labels(job_id))
                if item["flow_id"] == payload.flow_id
            ),
            None,
        )
        if selected is None:
            raise ApiError(404, "FLOW_NOT_FOUND", "분석 작업에서 Flow를 찾을 수 없습니다")
        if payload.create_signature and not selected.get("payload_hash"):
            raise ApiError(
                422,
                "PAYLOAD_FEATURES_UNAVAILABLE",
                "Payload hash가 없는 Flow에서는 signature를 만들 수 없습니다",
            )
        if payload.create_signature:
            latest: dict[tuple[str, str], dict[str, Any]] = {}
            for stored_label in repo.list_flow_labels():
                key = (
                    str(stored_label["job_id"]),
                    str(stored_label["flow_id"]),
                )
                if str(stored_label.get("created_at", "")) >= str(
                    latest.get(key, {}).get("created_at", "")
                ):
                    latest[key] = stored_label
            conflict = next(
                (
                    label
                    for label in latest.values()
                    if label.get("verdict") == "BENIGN"
                    and label.get("flow_snapshot", {}).get("payload_hash")
                    == selected.get("payload_hash")
                ),
                None,
            )
            if conflict is not None:
                raise ApiError(
                    409,
                    "BENIGN_SIGNATURE_CONFLICT",
                    "동일 Payload hash에 대한 최신 BENIGN 라벨이 있습니다",
                    {
                        "job_id": conflict["job_id"],
                        "flow_id": conflict["flow_id"],
                    },
                )
        now = datetime.now(UTC).isoformat()
        label = repo.save_flow_label(
            {
                "id": str(uuid.uuid4()),
                "job_id": job_id,
                "flow_id": payload.flow_id,
                "verdict": payload.verdict,
                "confidence": payload.confidence,
                "note": payload.note,
                "flow_snapshot": label_snapshot(selected),
                "created_by": "analyst",
                "created_at": now,
            }
        )
        signature = None
        if payload.create_signature:
            feature_fields = (
                "payload_hash",
                "payload_prefix_hash",
                "payload_length",
                "payload_entropy",
                "payload_printable_ratio",
                "payload_simhash",
                "payload_feature_version",
            )
            signature = {
                "id": str(uuid.uuid4()),
                "name": payload.signature_name
                or f"{selected.get('protocol', 'payload')} {str(selected['payload_hash'])[:12]}",
                "description": payload.signature_description or payload.note,
                "version": 1,
                "enabled": True,
                "source_job_id": job_id,
                "source_flow_id": payload.flow_id,
                "source_label_id": label["id"],
                "protocol": selected.get("protocol"),
                "direction": selected.get("direction"),
                "service_port": selected.get("service_port"),
                "length_tolerance_ratio": 0.15,
                "entropy_tolerance": 0.75,
                "simhash_max_distance": 8,
                "created_by": "analyst",
                "created_at": now,
                "updated_at": now,
                **{
                    field: selected[field]
                    for field in feature_fields
                    if selected.get(field) is not None
                },
            }
            signature = repo.save_payload_signature(signature)
        return {"label": label, "signature": signature}

    @app.get("/api/v1/analysis-jobs/{job_id}/flows/{requested_flow_id}/detection-guidance")
    def get_detection_guidance(job_id: str, requested_flow_id: str) -> dict[str, Any]:
        job = repo.get_job(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        labels = [
            label
            for label in repo.list_flow_labels(job_id)
            if str(label.get("flow_id")) == requested_flow_id
        ]
        latest = max(labels, key=lambda item: str(item.get("created_at", "")), default=None)
        if latest is None or latest.get("verdict") != "C2":
            raise ApiError(
                409,
                "C2_LABEL_REQUIRED",
                "최신 수동 판정이 C2인 Flow에서만 탐지 조정 가이드를 만들 수 있습니다",
            )
        try:
            return build_detection_guidance(
                job,
                requested_flow_id,
                allowlist=list(job.get("allowlist", [])),
            )
        except LookupError as exc:
            raise ApiError(404, "FLOW_NOT_FOUND", "분석 작업에서 Flow를 찾을 수 없습니다") from exc
        except ValueError as exc:
            raise ApiError(
                422,
                "EXTERNAL_ENDPOINT_UNAVAILABLE",
                "내부·외부 endpoint를 구분할 수 없는 Flow입니다",
            ) from exc

    @app.patch("/api/v1/analysis-jobs/{job_id}")
    def update_analysis_job(job_id: str, payload: AnalysisJobUpdate) -> dict[str, Any]:
        job = repo.get_job_summary(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        changes: dict[str, dict[str, Any]] = {}
        for field in payload.model_fields_set:
            value = getattr(payload, field)
            if job.get(field) != value:
                changes[field] = {"from": job.get(field), "to": value}
                job[field] = value
        if changes:
            occurred_at = datetime.now(UTC).isoformat()
            job["updated_at"] = occurred_at
            job.setdefault("metadata_updates", []).append(
                {"occurred_at": occurred_at, "changes": changes}
            )
            return _public_job(repo.save_job_metadata(job))
        return _public_job(job)

    @app.delete("/api/v1/analysis-jobs/{job_id}", status_code=204)
    def delete_analysis_job(job_id: str) -> Response:
        job = repo.get_job_summary(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        if JobState(job["status"]) not in {
            JobState.COMPLETED,
            JobState.PARTIALLY_COMPLETED,
            JobState.FAILED,
            JobState.CANCELLED,
        }:
            raise ApiError(409, "JOB_NOT_TERMINAL", "진행 중인 분석 작업은 삭제할 수 없습니다")
        try:
            has_active_exports = repo.has_active_pcap_exports(job_id)
        except ExportQueueStorageError as exc:
            raise ApiError(
                503,
                "PCAP_EXPORT_STORAGE_ERROR",
                "PCAP export storage is temporarily unavailable",
            ) from exc
        if has_active_exports:
            raise ApiError(
                409,
                "JOB_HAS_ACTIVE_PCAP_EXPORT",
                "활성 PCAP export가 있는 분석 작업은 삭제할 수 없습니다",
            )
        if not repo.delete_job(job_id):
            if repo.get_job_summary(job_id) is not None:
                raise ApiError(
                    409,
                    "AI_RUN_ACTIVE",
                    "진행 중인 AI 분석 Run이 있는 작업은 삭제할 수 없습니다",
                )
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        return Response(status_code=204)

    @app.post("/api/v1/analysis-jobs/{job_id}/cancel")
    def cancel_analysis_job(job_id: str, payload: CancelRequest) -> dict[str, Any]:
        job = repo.get_job_summary(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        if job["status"] == JobState.CANCELLED:
            finish_analysis(job_id)
            return _public_job(job)
        if JobState(job["status"]) in {
            JobState.COMPLETED,
            JobState.PARTIALLY_COMPLETED,
            JobState.FAILED,
        }:
            raise ApiError(409, "INVALID_JOB_STATE", "종료된 작업은 취소할 수 없습니다")
        machine.transition(job, JobState.CANCELLED, payload.reason)
        processing = job.get("processing")
        if isinstance(processing, dict):
            occurred_at = str(job["completed_at"])
            job["processing"] = {
                **processing,
                "phase": "CANCELLED",
                "phase_started_at": occurred_at,
                "updated_at": occurred_at,
            }
        if terminal_analysis(job):
            return _public_job(job)
        winner = repo.get_job_summary(job_id)
        if winner is not None and winner.get("status") == JobState.CANCELLED:
            return _public_job(winner)
        raise ApiError(409, "INVALID_JOB_STATE", "작업 상태가 이미 종료되었습니다")

    @app.post("/api/v1/analysis-jobs/{job_id}/reanalyze", status_code=201)
    def reanalyze(job_id: str, payload: ReanalysisRequest, http_request: Request) -> dict[str, Any]:
        inherit_reference = "ddos_normal_reference" not in payload.model_fields_set
        inherit_traffic = "traffic_selection" not in payload.model_fields_set
        intent_payload = payload.model_dump(mode="json")
        if inherit_traffic:
            # Preserve legacy DDoS hashes by removing ONLY the new omitted sentinel.
            intent_payload.pop("traffic_selection")
        elif payload.traffic_selection is not None:
            intent_payload["traffic_selection"] = payload.traffic_selection.model_dump(
                mode="json", exclude_none=True
            )
        # Only omission has the old identity; explicit overrides must still conflict
        # before early replay can bypass the non-C2 source-module admission guard.
        if payload.single_host_detection_enabled is None:
            intent_payload.pop("single_host_detection_enabled")
        binding = request_binding(
            "reanalyze",
            {
                "parent_job_id": job_id,
                "inherit_reference": inherit_reference,
                "payload": intent_payload,
            },
        )
        reanalysis_binding = request_binding(
            "reanalyze",
            {
                "parent_job_id": job_id,
                "inherit_reference": inherit_reference,
                "inherit_traffic_selection": inherit_traffic,
                "payload": intent_payload,
            },
        )
        replay = replay_request(
            payload.idempotency_key,
            binding,
            payload.ddos_normal_reference,
            inherit_reference=inherit_reference,
            reanalysis_binding=reanalysis_binding,
            explicit_traffic_selection=not inherit_traffic,
        )
        if replay is not None:
            return replay
        source = repo.get_job(job_id)
        if source is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        source_capture = source.get("capture", {})
        if not isinstance(source_capture, dict):
            raise ApiError(
                409,
                "REANALYSIS_SOURCE_INVALID",
                "저장된 분석 작업의 capture 설정이 올바르지 않습니다",
            )
        try:
            capture_parameters = CaptureParameters.model_validate(
                {
                    field: source_capture[field]
                    for field in CaptureParameters.model_fields
                    if field in source_capture
                }
            ).model_dump(mode="json")
        except ValidationError as exc:
            raise ApiError(
                409,
                "REANALYSIS_SOURCE_INVALID",
                "저장된 분석 작업의 capture 설정이 올바르지 않습니다",
            ) from exc
        parameters = dict(source["analysis"])
        module = parameters.get("module", "c2")
        if module != "c2" and not inherit_traffic:
            raise ApiError(
                422,
                "INVALID_REANALYSIS_TRAFFIC_SELECTION",
                "Traffic selection is available only for C2",
            )
        if module != "c2" and payload.single_host_detection_enabled is not None:
            raise ApiError(
                422,
                "INVALID_DDOS_REANALYSIS_PARAMETER"
                if module == "ddos_attack"
                else "INVALID_C2_REANALYSIS_PARAMETER",
                "단일 호스트 탐지는 C2 분석 재실행에서만 사용할 수 있습니다",
            )
        ddos_fields = (
            "ddos_bucket_seconds",
            "ddos_min_duration_seconds",
            "ddos_min_source_count",
            "ddos_min_packet_count",
            "ddos_min_packets_per_second",
            "ddos_min_bits_per_second",
            "ddos_baseline_min_buckets",
            "ddos_baseline_ratio",
            "ddos_mad_z_threshold",
            "ddos_protocol_share_threshold",
            "ddos_tcp_flag_share_threshold",
            "ddos_response_ratio_max",
            "ddos_reflection_port_share_threshold",
            "ddos_reflection_min_average_packet_bytes",
            "ddos_overlap_window_seconds",
        )
        if module == "ddos_attack":
            if (
                payload.minimum_candidate_score is not None
                or payload.max_candidates is not None
                or payload.minimum_distinct_clients is not None
                or payload.detector_weights is not None
            ):
                raise ApiError(
                    422,
                    "INVALID_DDOS_REANALYSIS_PARAMETER",
                    "DDoS 재분석에는 C2 점수 또는 detector weight를 사용할 수 없습니다",
                )
            for field in ddos_fields:
                value = getattr(payload, field)
                if value is not None:
                    parameters[field] = value
        else:
            if any(getattr(payload, field) is not None for field in ddos_fields):
                raise ApiError(
                    422,
                    "INVALID_C2_REANALYSIS_PARAMETER",
                    "DDoS threshold는 DDoS 분석 재실행에서만 사용할 수 있습니다",
                )
            for field in (
                "minimum_candidate_score",
                "minimum_distinct_clients",
                "max_candidates",
                "single_host_detection_enabled",
            ):
                value = getattr(payload, field)
                if value is not None:
                    parameters[field] = value
            if payload.detector_weights is not None:
                parameters["detector_weights"] = payload.detector_weights
        from c2hunter_analysis.ddos_signatures import load_reference

        reference_snapshot = load_reference(source)
        if "ddos_normal_reference" in payload.model_fields_set:
            if module != "ddos_attack":
                raise ApiError(
                    422, "INVALID_C2_REANALYSIS_PARAMETER", "정상 참조는 DDoS 전용입니다"
                )
            reference_snapshot = selected_ddos_reference(
                payload.ddos_normal_reference, http_request, source
            )
        flow_records, selection_metadata = prepare_reanalysis_traffic(
            source, payload.traffic_selection, repo.get_job
        )
        request = AnalysisJobCreate.model_validate(
            {
                "name": f"{source['name']}-reanalyze",
                "idempotency_key": payload.idempotency_key,
                "sensor_ids": source["sensor_ids"],
                "mode": "REANALYSIS",
                "start_time": source["start_time"],
                "end_time": source["end_time"],
                "capture": capture_parameters,
                "analysis": parameters,
                "internal_networks": source["internal_networks"],
                "flow_records": flow_records,
            }
        )
        reanalysis_job = build_job(request, parent_job_id=job_id, dataset_id=source["dataset_id"])
        if selection_metadata is not None:
            reanalysis_job["traffic_selection"] = selection_metadata
        if module == "c2":
            reanalysis_job["reanalysis_request_binding"] = reanalysis_binding
        if module == "ddos_attack":
            reanalysis_job["ddos_request_binding"] = binding
        bind_ddos_reference(reanalysis_job, reference_snapshot)
        reanalysis_job["payload_signatures"] = payload_signature_snapshot()
        reanalysis_job["allowlist"] = allowlist_snapshot()
        reanalysis_job["source_type"] = source.get("source_type", "SENSOR_CAPTURE")
        if source.get("source"):
            reanalysis_job["source"] = dict(source["source"])
        for quality_key in (
            "capture_quality",
            "capture_limit",
            "capture_incomplete",
            "ddos_coverage_context",
            "network_coverage_context",
        ):
            if quality_key in source:
                reanalysis_job[quality_key] = deepcopy(source[quality_key])
        if source.get("error_code") == "LIVE_CAPTURE_RESTART_INCOMPLETE":
            reanalysis_job["capture_incomplete"] = True
        if module == "ddos_attack":
            source_coverage = dict(source)
            attach_ddos_coverage_context(source_coverage)
            reanalysis_job["ddos_coverage_context"] = source_coverage["ddos_coverage_context"]
        if module == "network_anomaly":
            reanalysis_job["network_coverage_context"] = network_coverage_context(source)
        attach_ddos_coverage_context(reanalysis_job)
        attach_network_coverage_context(reanalysis_job)
        job, created = reserve_analysis(reanalysis_job)
        if not created:
            check_request_replay(
                job,
                binding,
                payload.ddos_normal_reference,
                inherit_reference=inherit_reference,
                reanalysis_binding=reanalysis_binding,
                explicit_traffic_selection=not inherit_traffic,
            )
            check_reference_replay(job, reference_snapshot)
            return _public_job(job)
        if not config.inline_flow_records_enabled:
            for state, reason in (
                (JobState.WAITING_FOR_SENSOR, "source sensors reused"),
                (JobState.CAPTURING, "source immutable dataset reused"),
                (JobState.UPLOADING, "source flow snapshot selected"),
                (JobState.INGESTING, "reanalysis parameters validated"),
                (JobState.ANALYZING, "durable reanalysis job enqueued"),
            ):
                machine.transition(job, state, reason)
            saved = repo.save_job_metadata(job)
            enqueue_worker_job(job)
            return _public_job(saved)
        return _public_job(execute_analysis(job) if job["flow_records"] else job)

    @app.get("/api/v1/analysis-jobs/{job_id}/candidates")
    def list_candidates(
        job_id: str,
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
        job = repo.get_job_summary(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        candidates = repo.get_candidates(job_id)
        workflow = _candidate_workflow_index_from_records(
            repo.list_candidate_workflow_records([str(item["id"]) for item in candidates])
        )
        items = [
            _candidate_list_projection(
                _public_candidate(_with_candidate_workflow(item, workflow), job)
            )
            for item in candidates
            if item["score"] >= minimum_score
            and (
                include_suppressed or verdict == "FALSE_POSITIVE" or not item.get("excluded", False)
            )
        ]
        workflow_counts = _candidate_workflow_counts(items)
        if severity:
            items = [item for item in items if item["severity"] == severity]
        if verdict:
            items = [item for item in items if _candidate_verdict(item) == verdict]
        if workflow_status:
            items = [item for item in items if _candidate_workflow_status(item) == workflow_status]
        items = _filter_candidate_ti(items, ti_filter)
        _sort_candidate_list(items, sort)
        response = _page(items, page, page_size)
        response["workflow_counts"] = workflow_counts
        return response

    @app.get("/api/v1/analysis-jobs/{job_id}/candidates/{candidate_id}")
    def get_candidate(job_id: str, candidate_id: str) -> dict[str, Any]:
        job = repo.get_job_summary(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        found = repo.get_candidate(candidate_id)
        if found is None or found[0] != job_id:
            raise ApiError(404, "CANDIDATE_NOT_FOUND", "후보를 찾을 수 없습니다")
        candidate = found[1]
        if "traffic_buckets" not in candidate:
            job = repo.get_job(job_id) or job
        workflow = _candidate_workflow_index(repo, candidate_id)
        return _public_candidate(
            _with_candidate_workflow(candidate, workflow), job, include_traffic=True
        )

    @app.get("/api/v1/candidates")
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
        sort_field = sort.removeprefix("-")
        if sort_field not in {
            "score",
            "candidate_ip",
            "first_seen",
            "last_seen",
            "severity",
            "ti_priority",
        }:
            raise ApiError(422, "INVALID_SORT", "허용되지 않은 정렬 필드")
        derived_filter = verdict is not None or workflow_status is not None or ti_filter is not None
        database_sort = sort_field != "ti_priority"
        if not derived_filter and database_sort:
            candidate_rows, total = repo.query_candidate_page(
                minimum_score=minimum_score,
                severity=severity,
                include_suppressed=include_suppressed,
                sort=sort,
                page=page,
                page_size=page_size,
            )
            candidate_ids = [str(candidate["id"]) for _, candidate in candidate_rows]
            jobs = repo.get_job_summaries([job_id for job_id, _ in candidate_rows])
            workflow = _candidate_workflow_index_from_records(
                repo.list_candidate_workflow_records(candidate_ids)
            )
            page_items = [
                _candidate_list_projection(
                    _public_candidate(_with_candidate_workflow(candidate, workflow), jobs[job_id])
                )
                for job_id, candidate in candidate_rows
                if job_id in jobs
            ]
            workflow_counts = repo.candidate_workflow_counts(
                minimum_score=minimum_score,
                severity=severity,
                include_suppressed=include_suppressed,
            )
            return {
                "items": page_items,
                "page": page,
                "page_size": page_size,
                "total": total,
                "total_pages": max(1, (total + page_size - 1) // page_size),
                "workflow_counts": workflow_counts,
            }
        candidate_rows = repo.query_candidates(
            minimum_score=minimum_score,
            severity=severity,
            include_suppressed=include_suppressed or verdict == "FALSE_POSITIVE",
        )
        jobs = repo.get_job_summaries([job_id for job_id, _ in candidate_rows])
        workflow = _candidate_workflow_index_from_records(
            repo.list_candidate_workflow_records(
                [str(candidate["id"]) for _, candidate in candidate_rows]
            )
        )
        items: list[dict[str, Any]] = []
        for job_id, candidate in candidate_rows:
            job = jobs.get(job_id)
            if job is None:
                continue
            items.append(
                _candidate_list_projection(
                    _public_candidate(_with_candidate_workflow(candidate, workflow), job)
                )
            )
        items = _collapse_candidate_occurrences(items)
        workflow_counts = _candidate_workflow_counts(items)
        if verdict:
            items = [item for item in items if _candidate_verdict(item) == verdict]
        if workflow_status:
            items = [item for item in items if _candidate_workflow_status(item) == workflow_status]
        items = _filter_candidate_ti(items, ti_filter)
        _sort_candidate_list(items, sort)
        response = _page(items, page, page_size)
        response["workflow_counts"] = workflow_counts
        return response

    @app.get("/api/v1/integration-settings")
    def get_integration_settings() -> dict[str, Any]:
        return integration_settings()

    @app.post("/api/v1/candidate-bulk-operations")
    def create_candidate_bulk_operation(
        payload: CandidateBulkOperationCreate, request: Request
    ) -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        for candidate_id in payload.candidate_ids:
            found = _find_candidate(repo, candidate_id)
            if found is None:
                results.append(
                    {"candidate_id": candidate_id, "status": "FAILED", "code": "NOT_FOUND"}
                )
                continue
            job, candidate = found
            created_at = datetime.now(UTC).isoformat()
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
                    "created_by": _request_actor(request),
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
                        "created_by": _request_actor(request),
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

    @app.put("/api/v1/integration-settings")
    def update_integration_settings(
        payload: IntegrationSettingsUpdate, request: Request
    ) -> dict[str, Any]:
        nonlocal enrichment_capacity, enrichment_executor
        nonlocal enrichment_runtime_queue_capacity, enrichment_runtime_workers
        previous = integration_settings()
        public_settings = payload.model_dump(exclude={"expected_version"})
        if public_settings["threat_intel_request_delay_seconds"] is None:
            public_settings["threat_intel_request_delay_seconds"] = previous[
                "threat_intel_request_delay_seconds"
            ]
        updated = {
            **public_settings,
            "version": payload.expected_version + 1,
            "updated_by": _request_actor(request),
            "updated_at": datetime.now(UTC).isoformat(),
        }
        stored, status = repo.save_integration_settings(updated, payload.expected_version)
        if status == "CONFLICT":
            raise ApiError(
                409,
                "INTEGRATION_SETTINGS_VERSION_CONFLICT",
                "외부 연동 설정이 다른 관리자에 의해 변경되었습니다",
                {"current_version": int((stored or {}).get("version", 0))},
            )
        if stored is None:
            raise ApiError(500, "INTEGRATION_SETTINGS_SAVE_FAILED", "외부 연동 설정 저장 실패")
        workers_changed = stored["candidate_auto_enrichment_workers"] != previous.get(
            "candidate_auto_enrichment_workers"
        )
        capacity_changed = stored["candidate_auto_enrichment_queue_capacity"] != previous.get(
            "candidate_auto_enrichment_queue_capacity"
        )
        if workers_changed or capacity_changed:
            with enrichment_lifecycle_lock:
                old_executor = enrichment_executor
                enrichment_executor = ThreadPoolExecutor(
                    max_workers=int(stored["candidate_auto_enrichment_workers"]),
                    thread_name_prefix="candidate-ti",
                )
                enrichment_capacity = threading.BoundedSemaphore(
                    int(stored["candidate_auto_enrichment_queue_capacity"])
                )
                enrichment_runtime_workers = int(stored["candidate_auto_enrichment_workers"])
                enrichment_runtime_queue_capacity = int(
                    stored["candidate_auto_enrichment_queue_capacity"]
                )
                retired_enrichment_executors.append(old_executor)
            old_executor.shutdown(wait=False, cancel_futures=False)
        return stored

    @app.get("/api/v1/candidates/{candidate_id}")
    def get_global_candidate(candidate_id: str) -> dict[str, Any]:
        found = _find_candidate(repo, candidate_id)
        if found is None:
            raise ApiError(404, "CANDIDATE_NOT_FOUND", "후보를 찾을 수 없습니다")
        job, candidate = found
        if "traffic_buckets" not in candidate:
            job = repo.get_job(str(job["id"])) or job
        return _public_candidate(candidate, job, include_traffic=True)

    @app.patch("/api/v1/candidates/{candidate_id}")
    def update_candidate(candidate_id: str, payload: CandidateUpdate) -> dict[str, Any]:
        """Update a candidate's metadata (score adjustment or exclusion)."""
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

    @app.post("/api/v1/candidates/{candidate_id}/verdicts")
    def create_candidate_verdict(
        candidate_id: str, payload: CandidateVerdictCreate, request: Request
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
            "created_by": _request_actor(request),
            "created_at": datetime.now(UTC).isoformat(),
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
                        "created_by": _request_actor(request),
                        "created_at": decision["created_at"],
                    }
                )
        refreshed = _find_candidate(repo, candidate_id)
        if refreshed is None:
            raise ApiError(409, "CANDIDATE_UPDATE_CONFLICT", "후보 판정을 저장하지 못했습니다")
        return _public_candidate(refreshed[1], job, include_traffic=True)

    @app.post("/api/v1/candidates/{candidate_id}/actions")
    def create_candidate_action(
        candidate_id: str, payload: CandidateActionCreate, request: Request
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
            created_at = datetime.now(UTC).isoformat()
            action = {
                "id": str(uuid.uuid4()),
                "candidate_id": candidate_id,
                "verdict_id": str(current_verdict["id"]),
                "job_id": str(job["id"]),
                "candidate_ip": str(candidate["candidate_ip"]),
                **payload.model_dump(),
                "created_by": _request_actor(request),
                "created_at": created_at,
                "completed_at": created_at if payload.status == "COMPLETED" else None,
            }
            repo.save_candidate_action(action)
            refreshed = _find_candidate(repo, candidate_id)
            if refreshed is None:
                raise ApiError(409, "CANDIDATE_UPDATE_CONFLICT", "조치 상태를 저장하지 못했습니다")
            return _public_candidate(refreshed[1], job, include_traffic=True)

    @app.post("/api/v1/candidates/{candidate_id}/threat-intelligence/lookups")
    def lookup_candidate_threat_intelligence(candidate_id: str) -> dict[str, Any]:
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
        return enrich_candidate(
            str(job["id"]), candidate, origin="MANUAL", settings_snapshot=policy
        )

    @app.post("/api/v1/candidates/{candidate_id}/misp-exports")
    def export_candidate_to_misp(
        candidate_id: str, payload: MispExportCreate, request: Request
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
            exported_at = datetime.now(UTC).isoformat()
            base_record = {
                "id": str(uuid.uuid4()),
                "candidate_id": candidate_id,
                "job_id": str(job["id"]),
                "event_id": event_id,
                "candidate_ip": str(candidate["candidate_ip"]),
                "attribute_type": "ip-src",
                "idempotency_key": f"{candidate_id}:{event_id}",
                "comment": payload.comment,
                "created_by": _request_actor(request),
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

    @app.delete("/api/v1/candidates/{candidate_id}")
    def delete_candidate(candidate_id: str) -> dict[str, Any]:
        """Delete a candidate by ID."""
        deleted = repo.delete_candidate(candidate_id)
        if not deleted:
            raise ApiError(404, "CANDIDATE_NOT_FOUND", "후보를 찾을 수 없습니다")
        return {"deleted": True, "candidate_id": candidate_id}

    @app.post(
        "/api/v1/pcap-exports",
        status_code=201,
        response_model=PcapExportResponse | PcapExportJobResponse,
    )
    def create_pcap_export(
        payload: PcapExportCreate,
        request: Request,
        response: Response,
        idempotency_header: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    ) -> dict[str, Any]:
        request_started = perf_counter()
        if idempotency_header is not None and len(idempotency_header) > 128:
            raise ApiError(
                422, "VALIDATION_ERROR", "Idempotency-Key must not exceed 128 characters"
            )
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
        idempotency_key = idempotency_header or payload.idempotency_key
        canonical_request = payload.model_dump(
            mode="json", exclude_none=True, exclude={"idempotency_key"}
        )
        limits = {
            "source_scan_max_bytes": cast(int, config.pcap_export_scan_max_bytes),
            "source_scan_max_packets": cast(int, config.pcap_export_scan_max_packets),
            "output_max_bytes": cast(int, config.pcap_export_max_bytes),
        }
        principal_scope = _request_actor(request)
        intent_fingerprint = request_fingerprint(
            principal_scope=principal_scope,
            requested_job_id=payload.job_id,
            candidate_id=payload.candidate_id,
            canonical_request=canonical_request,
            effective_limits=limits,
        )

        def await_sync(existing: dict[str, Any]) -> dict[str, Any]:
            current = existing
            for _ in range(3000):
                if current.get("status") not in {"QUEUED", "RUNNING"}:
                    finish_export(str(current["id"]))
                    response.status_code = 201
                    return public_job(current)
                sleep(0.01)
                refreshed = pcap_export_queue.get(str(current["id"]))
                if refreshed is None:
                    break
                current = refreshed
            raise ApiError(503, "PCAP_EXPORT_STORAGE_ERROR", "PCAP export replay unavailable")

        if idempotency_key is not None:
            try:
                replay = pcap_export_queue.find_idempotent(
                    principal_scope, idempotency_key, intent_fingerprint
                )
            except ValueError as exc:
                raise ApiError(
                    422,
                    "PCAP_EXPORT_IDEMPOTENCY_CONFLICT",
                    "Idempotency-Key was already used for a different export request",
                ) from exc
            except ExportQueueStorageError as exc:
                raise ApiError(
                    503,
                    "PCAP_EXPORT_STORAGE_ERROR",
                    "PCAP export storage is temporarily unavailable",
                ) from exc
            if replay is not None:
                if replay.get("execution_mode") == "SYNC":
                    return await_sync(replay)
                replay_status = 202 if replay["status"] in {"QUEUED", "RUNNING"} else 200
                response.status_code = replay_status
                response.headers["Location"] = str(replay["status_url"])
                if replay_status == 202:
                    response.headers["Retry-After"] = "1"
                return public_job(replay)
        try:
            job = repo.get_job_summary(payload.job_id)
        except (ArtifactStorageError, ExportQueueStorageError) as exc:
            raise ApiError(
                503,
                "PCAP_EXPORT_STORAGE_ERROR",
                "PCAP export storage is temporarily unavailable",
            ) from exc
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
                raise ApiError(
                    503,
                    "PCAP_EXPORT_STORAGE_ERROR",
                    "PCAP export storage is temporarily unavailable",
                ) from exc
            if candidate is None or candidate[0] != payload.job_id:
                raise ApiError(404, "CANDIDATE_NOT_FOUND", "후보를 찾을 수 없습니다")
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
            raise ApiError(
                503,
                "PCAP_EXPORT_STORAGE_ERROR",
                "PCAP export storage is temporarily unavailable",
            ) from exc
        if snapshot is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        mode = choose_execution_mode(
            config,
            source_bytes=snapshot.get("source_total_bytes"),
            packet_count=snapshot.get("source_packet_count"),
        )
        if mode == "ASYNC":
            queued = build_async_job(
                settings=config,
                principal_scope=principal_scope,
                requested_job_id=payload.job_id,
                snapshot=snapshot,
                candidate_id=payload.candidate_id,
                idempotency_key=idempotency_key,
            )
            try:
                stored, created = pcap_export_queue.enqueue(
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
                raise ApiError(
                    503,
                    "PCAP_EXPORT_STORAGE_ERROR",
                    "PCAP export storage is temporarily unavailable",
                ) from exc
            status = 202 if stored["status"] in {"QUEUED", "RUNNING"} else 200
            response.status_code = status
            response.headers["Location"] = str(stored["status_url"])
            if status == 202:
                response.headers["Retry-After"] = "1"
            return public_job(stored)

        # The unkeyed Stage 3-7 contract rejects without allocating an export ID,
        # lifecycle row, artifact, or opening any source blob. Keyed requests may
        # block because they have replay semantics.
        if not pcap_export_slots.acquire(blocking=idempotency_key is not None):
            raise ApiError(
                429,
                "PCAP_EXPORT_BUSY",
                "PCAP export capacity is busy; retry after an active export completes",
            )
        slot_owned = True
        try:
            sync_job = build_async_job(
                settings=config,
                principal_scope=principal_scope,
                requested_job_id=payload.job_id,
                snapshot=snapshot,
                candidate_id=payload.candidate_id,
                idempotency_key=idempotency_key,
            )
            now = datetime.now(UTC)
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
                stored, created = pcap_export_queue.enqueue(
                    sync_job,
                    capacity=config.pcap_export_queue_capacity + config.pcap_export_max_concurrent,
                    per_principal_limit=(
                        config.pcap_export_per_principal_active_limit
                        + config.pcap_export_max_concurrent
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
            if not created:
                pcap_export_slots.release()
                slot_owned = False
                return await_sync(stored)

            stage_seconds: dict[str, float] = {}
            started = perf_counter()
            result: dict[str, Any] | None = None
            try:
                snapshot.update(
                    _principal_scope=principal_scope,
                    attempt=1,
                    lease_token=str(stored["lease_token"]),
                )
                result = pcap_export_executor.execute(
                    payload,
                    stage_seconds,
                    export_id=str(stored["id"]),
                    source_snapshot=snapshot,
                )
                try:
                    completed = pcap_export_queue.complete(
                        str(stored["id"]),
                        attempt=1,
                        lease_token=str(stored["lease_token"]),
                        artifact=result,
                    )
                except ExportQueueStorageError as exc:
                    raise ApiError(
                        503,
                        "PCAP_EXPORT_STORAGE_ERROR",
                        "PCAP export completion is temporarily unavailable",
                    ) from exc
                if not completed:
                    try:
                        completion_winner = pcap_export_queue.get(str(stored["id"]))
                    except ExportQueueStorageError as exc:
                        raise ApiError(
                            503,
                            "PCAP_EXPORT_STORAGE_ERROR",
                            "PCAP export completion is temporarily unavailable",
                        ) from exc
                    if (
                        completion_winner is not None
                        and completion_winner.get("status") == "CANCELLED"
                    ):
                        raise ApiError(409, "PCAP_EXPORT_CANCELLED", "PCAP export was cancelled")
                    raise ApiError(
                        503, "PCAP_EXPORT_STORAGE_ERROR", "PCAP export completion failed"
                    )
                packet_counts = {
                    "scanned": int(result["scanned_packet_count"]),
                    "matched": int(result["matched_packet_count"]),
                    "exported": int(result["exported_packet_count"]),
                    "omitted": int(result["omitted_packet_count"]),
                }
                byte_counts = {
                    "source": int(result["scanned_source_bytes"]),
                    "output": int(result["size_bytes"]),
                }
                for kind, count in packet_counts.items():
                    increment_pcap_export_packets(kind, count)
                for kind, count in byte_counts.items():
                    increment_pcap_export_bytes(kind, count)
                return result
            except ApiError as primary:
                try:
                    pcap_export_queue.retry_or_fail(
                        str(stored["id"]),
                        attempt=1,
                        lease_token=str(stored["lease_token"]),
                        transient=False,
                        error_code=primary.code,
                        error=primary.message,
                    )
                except Exception:
                    logger.error("Synchronous PCAP lifecycle terminalization failed", exc_info=True)
                if result is not None:
                    try:
                        pcap_export_queue.compensate_artifact(
                            str(stored["id"]),
                            attempt=1,
                            lease_token=str(stored["lease_token"]),
                            artifact=result,
                        )
                    except Exception:
                        logger.error("Synchronous PCAP artifact compensation failed", exc_info=True)
                raise
            except Exception:
                try:
                    pcap_export_queue.retry_or_fail(
                        str(stored["id"]),
                        attempt=1,
                        lease_token=str(stored["lease_token"]),
                        transient=False,
                        error_code="PCAP_EXPORT_FAILED",
                        error="PCAP export failed",
                    )
                except Exception:
                    logger.error("Synchronous PCAP lifecycle terminalization failed", exc_info=True)
                if result is not None:
                    try:
                        pcap_export_queue.compensate_artifact(
                            str(stored["id"]),
                            attempt=1,
                            lease_token=str(stored["lease_token"]),
                            artifact=result,
                        )
                    except Exception:
                        logger.error("Synchronous PCAP artifact compensation failed", exc_info=True)
                raise
            finally:
                stage_seconds["total"] = perf_counter() - started
                for stage in (*PCAP_EXPORT_STAGES, "total"):
                    if stage in stage_seconds:
                        observe_pcap_export_stage(stage, stage_seconds[stage])
                finish_export(str(stored["id"]))
        finally:
            if slot_owned:
                pcap_export_slots.release()

    @app.get(
        "/api/v1/pcap-exports/{export_id}",
        response_model=PcapExportResponse | PcapExportJobResponse,
    )
    def get_pcap_export(export_id: str, request: Request) -> dict[str, Any]:
        try:
            lifecycle = pcap_export_queue.get(export_id)
        except (ArtifactStorageError, ExportQueueStorageError) as exc:
            raise ApiError(
                503,
                "PCAP_EXPORT_STORAGE_ERROR",
                "PCAP export storage is temporarily unavailable",
            ) from exc
        if lifecycle is not None:
            if lifecycle.get("principal_scope") != _request_actor(request):
                raise ApiError(404, "PCAP_EXPORT_NOT_FOUND", "PCAP export를 찾을 수 없습니다")
            return public_job(lifecycle)
        try:
            metadata = repo.get_export_metadata(export_id)
        except ArtifactStorageError as exc:
            raise ApiError(
                503,
                "PCAP_EXPORT_STORAGE_ERROR",
                "PCAP export storage is temporarily unavailable",
            ) from exc
        if metadata is None:
            raise ApiError(404, "PCAP_EXPORT_NOT_FOUND", "PCAP export를 찾을 수 없습니다")
        if not export_owner_visible(metadata, request):
            raise ApiError(404, "PCAP_EXPORT_NOT_FOUND", "PCAP export를 찾을 수 없습니다")
        return public_job(adapt_sync_export(metadata))

    @app.post("/api/v1/pcap-exports/{export_id}/cancel")
    def cancel_pcap_export(export_id: str, payload: PcapExportCancel, request: Request) -> Response:
        try:
            visible = pcap_export_queue.get(export_id)
        except ExportQueueStorageError as exc:
            raise ApiError(
                503,
                "PCAP_EXPORT_STORAGE_ERROR",
                "PCAP export storage is temporarily unavailable",
            ) from exc
        if visible is None:
            try:
                legacy = repo.get_export_metadata(export_id)
            except ArtifactStorageError as exc:
                raise ApiError(
                    503,
                    "PCAP_EXPORT_STORAGE_ERROR",
                    "PCAP export storage is temporarily unavailable",
                ) from exc
            if legacy is None or not export_owner_visible(legacy, request):
                raise ApiError(404, "PCAP_EXPORT_NOT_FOUND", "PCAP export를 찾을 수 없습니다")
            return JSONResponse(
                status_code=409,
                content={
                    "cancelled": False,
                    "reason": "already_finished",
                    "status": legacy["status"],
                },
            )
        if visible.get("principal_scope") != _request_actor(request):
            raise ApiError(404, "PCAP_EXPORT_NOT_FOUND", "PCAP export를 찾을 수 없습니다")
        try:
            current = pcap_export_queue.cancel(export_id, reason=payload.reason)
        except KeyError as exc:
            raise ApiError(404, "PCAP_EXPORT_NOT_FOUND", "PCAP export를 찾을 수 없습니다") from exc
        except ExportQueueStorageError as exc:
            raise ApiError(
                503,
                "PCAP_EXPORT_STORAGE_ERROR",
                "PCAP export storage is temporarily unavailable",
            ) from exc
        finish_export(export_id)
        if current["status"] in {"COMPLETED", "FAILED"}:
            return JSONResponse(
                status_code=409,
                content={
                    "cancelled": False,
                    "reason": "already_finished",
                    "status": current["status"],
                },
            )
        cancelled = current["status"] == "CANCELLED"
        return JSONResponse(
            status_code=200 if cancelled else 202,
            content={
                "cancelled": cancelled,
                "cancellation_requested": True,
                "status": current["status"],
            },
        )

    @app.get("/api/v1/pcap-exports/{export_id}/download")
    def download_pcap_export(export_id: str, request: Request) -> Response:
        try:
            lifecycle = pcap_export_queue.get(export_id)
        except (ArtifactStorageError, ExportQueueStorageError) as exc:
            raise ApiError(
                503,
                "PCAP_EXPORT_STORAGE_ERROR",
                "PCAP export storage is temporarily unavailable",
            ) from exc
        if lifecycle is not None and lifecycle["status"] != "COMPLETED":
            if lifecycle.get("principal_scope") != _request_actor(request):
                raise ApiError(404, "PCAP_EXPORT_NOT_FOUND", "PCAP export를 찾을 수 없습니다")
            status = str(lifecycle["status"])
            if status in {"QUEUED", "RUNNING"}:
                raise ApiError(
                    409, "PCAP_EXPORT_NOT_READY", "PCAP export is not ready", {"status": status}
                )
            if status == "CANCELLED":
                raise ApiError(409, "PCAP_EXPORT_CANCELLED", "PCAP export was cancelled")
            raise ApiError(
                409,
                str(lifecycle.get("error_code") or "PCAP_EXPORT_FAILED"),
                str(lifecycle.get("error") or "PCAP export failed"),
            )
        if lifecycle is not None and lifecycle.get("principal_scope") != _request_actor(request):
            raise ApiError(404, "PCAP_EXPORT_NOT_FOUND", "PCAP export를 찾을 수 없습니다")
        try:
            authorized_metadata = repo.get_export_metadata(export_id)
        except ArtifactStorageError as exc:
            raise ApiError(
                503,
                "PCAP_EXPORT_STORAGE_ERROR",
                "PCAP export storage is temporarily unavailable",
            ) from exc
        if authorized_metadata is None or not export_owner_visible(authorized_metadata, request):
            raise ApiError(404, "PCAP_EXPORT_NOT_FOUND", "PCAP export를 찾을 수 없습니다")
        if config.pcap_artifact_io == "legacy":
            stored = repo.get_export(export_id)
            if stored is None:
                raise ApiError(404, "PCAP_EXPORT_NOT_FOUND", "PCAP export를 찾을 수 없습니다")
            metadata, content = stored
            if metadata["status"] != "COMPLETED":
                raise ApiError(409, "PCAP_NOT_AVAILABLE", "PCAP export가 사용 가능하지 않습니다")
            expected_size = metadata.get("size_bytes")
            expected_digest = metadata.get("sha256")
            if (expected_size is not None and len(content) != expected_size) or (
                expected_digest is not None
                and not hmac.compare_digest(hashlib.sha256(content).hexdigest(), expected_digest)
            ):
                raise ApiError(
                    409,
                    "PCAP_EXPORT_INTEGRITY_ERROR",
                    "PCAP export artifact integrity validation failed",
                )
            filename = metadata.get("filename", f"c2hunter-{export_id}.pcap")
            return Response(
                content,
                media_type=(
                    "application/x-pcapng"
                    if metadata.get("capture_format") == "PCAPNG"
                    else "application/vnd.tcpdump.pcap"
                ),
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )

        metadata = authorized_metadata
        if metadata["status"] != "COMPLETED":
            raise ApiError(409, "PCAP_NOT_AVAILABLE", "PCAP export가 사용 가능하지 않습니다")

        spool = None

        def close_spool_quietly(file: Any) -> None:
            try:
                file.close()
            except Exception:
                logger.debug("PCAP download spool close failed", exc_info=True)

        try:
            opened = repo.open_export_stream(export_id)
            if opened is None:
                raise ArtifactMissingError(f"artifact content is missing: {export_id}")
            _, stream = opened
            spool = tempfile.SpooledTemporaryFile(
                max_size=config.pcap_download_spool_max_memory_bytes,
                mode="w+b",
                dir=config.pcap_download_spool_directory,
            )
            digest = hashlib.sha256()
            size = 0
            with stream as chunks:
                for chunk in chunks:
                    if type(chunk) is not bytes:
                        raise ArtifactStorageError("artifact reader returned a non-bytes chunk")
                    if not chunk:
                        continue
                    written = spool.write(chunk)
                    if written != len(chunk):
                        raise ArtifactStorageError("artifact download spool short write")
                    digest.update(chunk)
                    size += len(chunk)
            expected_size = int(metadata.get("size_bytes", -1))
            expected_digest = str(metadata.get("sha256", ""))
            if size != expected_size or not hmac.compare_digest(
                digest.hexdigest(), expected_digest
            ):
                raise ApiError(
                    409,
                    "PCAP_EXPORT_INTEGRITY_ERROR",
                    "PCAP export artifact integrity validation failed",
                )
            spool.flush()
            spool.seek(0)
            staged_digest = hashlib.sha256()
            staged_size = 0
            while True:
                read_limit = min(1024 * 1024, expected_size - staged_size + 1)
                if read_limit <= 0:
                    read_limit = 1
                staged_chunk = spool.read(read_limit)
                if type(staged_chunk) is not bytes:
                    raise ArtifactStorageError("artifact download spool returned non-bytes data")
                if not staged_chunk:
                    break
                staged_size += len(staged_chunk)
                staged_digest.update(staged_chunk)
                if staged_size > expected_size:
                    break
            if staged_size != expected_size or not hmac.compare_digest(
                staged_digest.hexdigest(), expected_digest
            ):
                raise ApiError(
                    409,
                    "PCAP_EXPORT_INTEGRITY_ERROR",
                    "PCAP export artifact integrity validation failed",
                )
            spool.seek(0)
        except ApiError:
            if spool is not None:
                close_spool_quietly(spool)
            raise
        except ArtifactMissingError as exc:
            if spool is not None:
                close_spool_quietly(spool)
            raise ApiError(
                409,
                "PCAP_EXPORT_INTEGRITY_ERROR",
                "PCAP export artifact integrity validation failed",
            ) from exc
        except ArtifactStorageError as exc:
            if spool is not None:
                close_spool_quietly(spool)
            raise ApiError(
                503,
                "PCAP_EXPORT_STORAGE_ERROR",
                "PCAP export storage is temporarily unavailable",
            ) from exc
        except Exception as exc:
            if spool is not None:
                close_spool_quietly(spool)
            raise ApiError(
                503,
                "PCAP_EXPORT_STORAGE_ERROR",
                "PCAP export download staging is temporarily unavailable",
            ) from exc

        if spool is None:
            raise ApiError(
                503,
                "PCAP_EXPORT_STORAGE_ERROR",
                "PCAP export download staging is temporarily unavailable",
            )
        staged = spool

        def response_chunks() -> Iterator[bytes]:
            try:
                while chunk := staged.read(1024 * 1024):
                    yield bytes(chunk)
            finally:
                close_spool_quietly(staged)

        extension = "pcapng" if metadata.get("capture_format") == "PCAPNG" else "pcap"
        raw_filename = str(metadata.get("filename", f"c2hunter-{export_id}.{extension}"))
        filename = "".join(
            character for character in raw_filename if character.isalnum() or character in "-_."
        )[:180]
        if not filename:
            filename = f"c2hunter-{export_id}.{extension}"
        media_type = (
            "application/x-pcapng"
            if metadata.get("capture_format") == "PCAPNG"
            else "application/vnd.tcpdump.pcap"
        )
        return StreamingResponse(
            response_chunks(),
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Content-Length": str(metadata["size_bytes"]),
                "X-Content-Type-Options": "nosniff",
            },
        )

    app.state.auth_store = effective_auth_store
    app.include_router(account_router(config, effective_auth_store))
    app.add_exception_handler(AuthError, auth_error_handler)
    app.add_middleware(
        AccountBoundary, settings=config, store=effective_auth_store, authenticator=authenticator
    )
    wire_job_audit(
        effective_auth_store,
        ai_service=ai_service,
        investigation_service=investigation_service,
        job_investigation_service=job_investigation_service,
        pcap_export_queue=pcap_export_queue,
    )
    from .auth_retention import bind_audit_retention

    app.state.auth_retention = None
    if config.account_auth_enabled and effective_auth_store is not None:
        bind_audit_retention(app, effective_auth_store, config.auth_audit_retention_days)
    return app


app = create_app()
