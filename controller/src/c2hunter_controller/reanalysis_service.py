"""Reanalysis request identity, saved-source admission and child reservation."""

from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from datetime import datetime
from typing import Any, Protocol

from c2hunter_analysis.network_coverage import (
    attach_network_coverage_context,
    network_coverage_context,
)
from pydantic import ValidationError

from .analysis_job_requests import (
    AdmissionReader,
    JobAdmission,
    JobProjector,
    RequestIdentity,
    request_binding,
    selected_ddos_reference,
)
from .api_errors import ApiError
from .config import Settings
from .jobs import JobState, StateMachine
from .pcap_preparation_worker import attach_ddos_coverage_context
from .reanalysis_selection import prepare_reanalysis_traffic
from .repository_ports import JobMetadataWriter, JobReader
from .schemas import AnalysisJobCreate, CaptureParameters, ReanalysisRequest


class ReanalysisStore(AdmissionReader, JobReader, JobMetadataWriter, Protocol): ...


_DDOS_FIELDS = (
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


def _identity(job_id: str, payload: ReanalysisRequest) -> RequestIdentity:
    inherit_reference = "ddos_normal_reference" not in payload.model_fields_set
    inherit_traffic = "traffic_selection" not in payload.model_fields_set
    intent_payload = payload.model_dump(mode="json")
    if "target_ip" not in payload.model_fields_set:
        # Omission inherits and keeps old request hashes; explicit null clears.
        intent_payload.pop("target_ip")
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
    return RequestIdentity(
        binding,
        payload.ddos_normal_reference,
        inherit_reference=inherit_reference,
        reanalysis_binding=reanalysis_binding,
        explicit_traffic_selection=not inherit_traffic or "target_ip" in payload.model_fields_set,
    )


def _validated_capture(source: dict[str, Any]) -> dict[str, Any]:
    source_capture = source.get("capture", {})
    if not isinstance(source_capture, dict):
        raise ApiError(
            409,
            "REANALYSIS_SOURCE_INVALID",
            "저장된 분석 작업의 capture 설정이 올바르지 않습니다",
        )
    try:
        return CaptureParameters.model_validate(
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


def _analysis_parameters(source: dict[str, Any], payload: ReanalysisRequest) -> dict[str, Any]:
    parameters = dict(source["analysis"])
    module = parameters.get("module", "c2")
    if "target_ip" in payload.model_fields_set:
        if module != "c2":
            raise ApiError(
                422,
                "INVALID_DDOS_REANALYSIS_PARAMETER"
                if module == "ddos_attack"
                else "INVALID_C2_REANALYSIS_PARAMETER",
                "target_ip is available only for C2 reanalysis",
            )
        parameters["target_ip"] = payload.target_ip
    if module != "c2" and "traffic_selection" in payload.model_fields_set:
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
    _apply_thresholds(module, parameters, payload)
    return parameters


def _apply_thresholds(module: str, parameters: dict[str, Any], payload: ReanalysisRequest) -> None:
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
        for field in _DDOS_FIELDS:
            value = getattr(payload, field)
            if value is not None:
                parameters[field] = value
    else:
        if any(getattr(payload, field) is not None for field in _DDOS_FIELDS):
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


def _reference(
    repo: AdmissionReader,
    source: dict[str, Any],
    module: str,
    payload: ReanalysisRequest,
    actor: Callable[[], str],
    clock: Callable[[], datetime],
) -> dict[str, Any] | None:
    from c2hunter_analysis.ddos_signatures import load_reference

    reference_snapshot = load_reference(source)
    if "ddos_normal_reference" in payload.model_fields_set:
        if module != "ddos_attack":
            raise ApiError(422, "INVALID_C2_REANALYSIS_PARAMETER", "정상 참조는 DDoS 전용입니다")
        reference_snapshot = selected_ddos_reference(
            repo, payload.ddos_normal_reference, actor, clock, source
        )
    return reference_snapshot


def _propagate_coverage(
    source: dict[str, Any], reanalysis_job: dict[str, Any], module: str
) -> None:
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


def _build_child(
    repo: JobReader,
    job_id: str,
    source: dict[str, Any],
    payload: ReanalysisRequest,
    *,
    capture_parameters: dict[str, Any],
    parameters: dict[str, Any],
    identity: RequestIdentity,
    reference: dict[str, Any] | None,
    admission: JobAdmission,
) -> dict[str, Any]:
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
    reanalysis_job = admission.build_job(
        request, parent_job_id=job_id, dataset_id=source["dataset_id"]
    )
    if selection_metadata is not None:
        reanalysis_job["traffic_selection"] = selection_metadata
    module = parameters.get("module", "c2")
    if module == "c2":
        reanalysis_job["reanalysis_request_binding"] = identity.reanalysis_binding
    admission.attach_snapshots(
        reanalysis_job, reference, binding=identity.binding if module == "ddos_attack" else None
    )
    _propagate_coverage(source, reanalysis_job, module)
    return reanalysis_job


def reanalyze(
    repo: ReanalysisStore,
    job_id: str,
    payload: ReanalysisRequest,
    actor: Callable[[], str],
    *,
    admission: JobAdmission,
    config: Settings,
    machine: StateMachine,
    execute_analysis: Callable[[dict[str, Any]], dict[str, Any]],
    enqueue_worker_job: Callable[[dict[str, Any]], None],
    job_projector: Callable[[], JobProjector],
) -> dict[str, Any]:
    identity = _identity(job_id, payload)
    replay = identity.replay(repo, payload.idempotency_key)
    if replay is not None:
        return job_projector()(replay)
    source = repo.get_job(job_id)
    if source is None:
        raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
    capture = _validated_capture(source)
    parameters = _analysis_parameters(source, payload)
    reference = _reference(
        repo, source, parameters.get("module", "c2"), payload, actor, admission.clock
    )
    child = _build_child(
        repo,
        job_id,
        source,
        payload,
        capture_parameters=capture,
        parameters=parameters,
        identity=identity,
        reference=reference,
        admission=admission,
    )
    job, created = admission.reserve_analysis(child)
    if not created:
        identity.check_winner(job, reference)
        return job_projector()(job)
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
        return job_projector()(saved)
    return job_projector()(execute_analysis(job) if job["flow_records"] else job)
