"""Reanalysis request identity, saved-source admission and child reservation."""

from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from dataclasses import replace
from datetime import datetime
from typing import Any, Protocol

from c2hunter_analysis.network_coverage import (
    attach_network_coverage_context,
    network_coverage_context,
)
from pydantic import ValidationError

from ._capture_time import restore_capture_times
from .analysis_job_requests import (
    AdmissionReader,
    JobAdmission,
    JobProjector,
    RequestIdentity,
    request_binding,
    selected_ddos_reference,
)
from .api_errors import ApiError
from .capture_limits import attach_packet_limit_warning
from .capture_snapshot import refresh_source
from .config import Settings
from .jobs import JobState, StateMachine
from .live_capture_policy import attach_delivery_warning
from .observation_publication import freeze_observations
from .pcap_preparation_worker import attach_ddos_coverage_context
from .reanalysis_selection import prepare_reanalysis_traffic
from .repository_ports import JobMetadataWriter, JobReader, JobSummary
from .schemas import (
    AnalysisJobCreate,
    AnalysisParameters,
    CaptureParameters,
    ReanalysisRequest,
    validate_service_endpoints,
)
from .storage import FlowStore


class ReanalysisStore(AdmissionReader, JobReader, JobSummary, JobMetadataWriter, Protocol): ...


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


def _intent(payload: ReanalysisRequest, inherit_traffic: bool) -> dict[str, Any]:
    intent_payload = payload.model_dump(mode="json", exclude=_omitted_policy_fields(payload))
    if not payload.refresh_live_delivery:
        intent_payload.pop("refresh_live_delivery")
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
    return intent_payload


_POLICY_FIELDS = {"c2_policy_version", "command_correlation_window_seconds"}


def _omitted_policy_fields(payload: ReanalysisRequest) -> set[str]:
    return _POLICY_FIELDS.difference(payload.model_fields_set)


def _identity(job_id: str, payload: ReanalysisRequest) -> RequestIdentity:
    inherit_reference = "ddos_normal_reference" not in payload.model_fields_set
    inherit_traffic = "traffic_selection" not in payload.model_fields_set
    intent_payload = _intent(payload, inherit_traffic)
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
        explicit_traffic_selection=not inherit_traffic
        or not (_POLICY_FIELDS | {"target_ip"}).isdisjoint(payload.model_fields_set)
        or payload.refresh_live_delivery,
    )


def _replay(
    repo: ReanalysisStore, job_id: str, key: str, identity: RequestIdentity
) -> dict[str, Any] | None:
    saved = repo.get_job_by_idempotency(key)
    replay = identity.replay_saved(saved)
    # Bound retries already identify their parent, even after its deletion. Only
    # an unbound legacy winner needs the parent's policy before allowing reuse.
    if (
        saved is None
        or saved.get("reanalysis_request_binding") is not None
        or saved.get("ddos_request_binding") is not None
    ):
        return replay
    parent = repo.get_job_summary(job_id)
    if parent is None:
        return None
    if parent["analysis"].get("c2_policy_version") == "service-v1":
        raise ApiError(409, "C2_POLICY_IDEMPOTENCY_CONFLICT", "C2 request differs")
    return replay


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


def _apply_policy(module: str, parameters: dict[str, Any], payload: ReanalysisRequest) -> None:
    window = payload.command_correlation_window_seconds
    if payload.c2_policy_version is not None or window is not None:
        if module != "c2":
            raise ApiError(422, "INVALID_C2_REANALYSIS_PARAMETER", "C2 policy requires C2")
        if payload.c2_policy_version is not None:
            parameters["c2_policy_version"] = payload.c2_policy_version
        if window is not None:
            if parameters.get("c2_policy_version") != "service-v1":
                raise ApiError(422, "INVALID_C2_REANALYSIS_PARAMETER", "Window requires service-v1")
            parameters["command_correlation_window_seconds"] = window


def _analysis_parameters(source: dict[str, Any], payload: ReanalysisRequest) -> dict[str, Any]:
    parameters = dict(source["analysis"])
    module = parameters.get("module", "c2")
    _apply_policy(module, parameters, payload)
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
        "capture_delivery",
        "capture_sensor_coverage",
        "capture_quality",
        "capture_limit",
        "capture_incomplete",
        "ddos_coverage_context",
        "network_coverage_context",
    ):
        if quality_key in source:
            reanalysis_job[quality_key] = deepcopy(source[quality_key])
    attach_delivery_warning(reanalysis_job)
    attach_packet_limit_warning(reanalysis_job)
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


def _bind_reanalysis(job: dict[str, Any], identity: RequestIdentity, refresh: bool) -> None:
    if job["analysis"].get("module", "c2") == "c2" or refresh:
        job["reanalysis_request_binding"] = identity.reanalysis_binding


def _private_dataset(fields: dict[str, Any]) -> bool:
    analysis = fields["analysis"]
    if isinstance(analysis, AnalysisParameters) and analysis.c2_policy_version == "service-v1":
        return True
    return any(isinstance(row, dict) and "c2_observation" in row for row in fields["flow_records"])


def _validated_child_request(fields: dict[str, Any]) -> AnalysisJobCreate:
    try:
        return AnalysisJobCreate.model_validate(fields)
    except ValidationError:
        # Do not put a retained endpoint or observation into the error body.
        if _private_dataset(fields):
            raise ApiError(
                409, "REANALYSIS_SOURCE_INVALID", "Invalid retained C2 dataset"
            ) from None
        raise


def _inherit_observations(source: dict[str, Any], child: dict[str, Any]) -> None:
    if "c2_observation_version" in source:
        child["c2_observation_version"] = source["c2_observation_version"]
    try:
        freeze_observations(child)
    except (TypeError, ValueError) as exc:
        raise ApiError(
            409, "REANALYSIS_SOURCE_INVALID", "Invalid retained C2 observations"
        ) from exc


def _child_parameters(parameters: dict[str, Any]) -> AnalysisParameters | dict[str, Any]:
    # A legacy source can exceed the opt-in limits. Check the effective policy
    # before selecting traffic, and reuse the validated model in the child.
    if parameters.get("c2_policy_version") != "service-v1":
        return parameters
    try:
        return AnalysisParameters.model_validate(parameters)
    except ValidationError:
        raise ApiError(
            422, "INVALID_C2_REANALYSIS_PARAMETER", "Invalid service-v1 policy"
        ) from None


def _check_selection_endpoints(source: dict[str, Any]) -> None:
    # A filter can parse a malformed IP or hide a bad row before the ordinary
    # child model sees it. Admit the entire dataset the filter will inspect.
    try:
        validate_service_endpoints(source.get("flow_records"))
    except ValueError:
        raise ApiError(409, "REANALYSIS_SOURCE_INVALID", "Invalid retained C2 dataset") from None


def _child_traffic(
    repo: JobReader, source: dict[str, Any], payload: ReanalysisRequest, service: bool
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    from .retained_job_snapshot import retained_selection

    def original(source_id: str) -> dict[str, Any] | None:
        root = retained_selection(repo, source_id, source)
        if service and root is not None:
            _check_selection_endpoints(root)
        return root

    if service and payload.traffic_selection is not None:
        _check_selection_endpoints(source)
    return prepare_reanalysis_traffic(source, payload.traffic_selection, original)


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
    analysis = _child_parameters(parameters)
    flow_records, selection_metadata = _child_traffic(
        repo, source, payload, parameters.get("c2_policy_version") == "service-v1"
    )
    suffix = "-reanalyze"
    request = _validated_child_request(
        {
            "name": source["name"][: 200 - len(suffix)] + suffix,
            "idempotency_key": payload.idempotency_key,
            "sensor_ids": source["sensor_ids"],
            "mode": "REANALYSIS",
            "start_time": source["start_time"],
            "end_time": source["end_time"],
            "capture": capture_parameters,
            "analysis": analysis,
            "internal_networks": source["internal_networks"],
            "flow_records": flow_records,
        }
    )
    reanalysis_job = admission.build_job(
        request, parent_job_id=job_id, dataset_id=source["dataset_id"]
    )
    restore_capture_times(flow_records, request.flow_records, reanalysis_job["flow_records"])
    _inherit_observations(source, reanalysis_job)
    if selection_metadata is not None:
        reanalysis_job["traffic_selection"] = selection_metadata
    module = parameters.get("module", "c2")
    _bind_reanalysis(reanalysis_job, identity, payload.refresh_live_delivery)
    admission.attach_snapshots(
        reanalysis_job, reference, binding=identity.binding if module == "ddos_attack" else None
    )
    _propagate_coverage(source, reanalysis_job, module)
    return reanalysis_job


def _preflight_refresh(source: dict[str, Any], payload: ReanalysisRequest) -> None:
    # Refresh can read delivery batches and allocate a new dataset before the
    # child is built. Don't start it for an unsupported opt-in policy.
    if (payload.c2_policy_version or source["analysis"].get("c2_policy_version")) == "service-v1":
        _child_parameters(_analysis_parameters(source, payload))


def _retained_source(
    repo: ReanalysisStore, job_id: str, payload: ReanalysisRequest, flows: FlowStore | None
) -> dict[str, Any]:
    from .retained_job_snapshot import retained_job

    source = retained_job(repo, job_id, refresh=payload.refresh_live_delivery)
    if source is None:
        raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
    if not payload.refresh_live_delivery:
        return source
    if payload.traffic_selection is not None:
        raise ApiError(422, "INVALID_REFRESH_SELECTION", "Select traffic on the refreshed job")
    _preflight_refresh(source, payload)
    return refresh_source(repo, source, flows)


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
    flows: FlowStore | None = None,
) -> dict[str, Any]:
    from .snapshot_dispatch import dispatch_saved, stage

    identity = _identity(job_id, payload)
    replay = _replay(repo, job_id, payload.idempotency_key, identity)
    if replay is not None:
        saved = dispatch_saved(repo, replay, enqueue_worker_job, parent=job_id)
        return job_projector()(saved)
    source = _retained_source(repo, job_id, payload, flows)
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
    inline = config.inline_flow_records_enabled
    if not inline:
        machine.transition(child, JobState.WAITING_FOR_SENSOR, "source sensors reused")
        machine.transition(child, JobState.CAPTURING, "source immutable dataset reused")
        machine.transition(child, JobState.UPLOADING, "source flow snapshot selected")
        machine.transition(child, JobState.INGESTING, "reanalysis parameters validated")
        machine.transition(child, JobState.ANALYZING, "reanalysis snapshot ready for dispatch")
        stage(child)
    job, created = admission.reserve_analysis(child)
    if not created:
        service = parameters.get("c2_policy_version") == "service-v1"
        replace(identity, service_policy=service).check_winner(job, reference)
    elif inline:
        return job_projector()(execute_analysis(job) if job["flow_records"] else job)
    saved = dispatch_saved(repo, job, enqueue_worker_job, parent=job_id)
    return job_projector()(saved)
