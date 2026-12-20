"""Admission and read projections for analysis jobs."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol

from .analysis_job_requests import (
    AdmissionReader,
    JobAdmission,
    JobProjector,
    RequestIdentity,
    job_request_intent,
    request_binding,
    selected_ddos_reference,
    service_binding,
)
from .api_errors import ApiError
from .config import Settings
from .job_history import HistoryQuery
from .repository_ports import HistoryReader
from .schemas import AnalysisJobCreate


class JobListing(HistoryReader, Protocol):
    def get_candidates(self, job_id: str) -> list[dict[str, Any]]: ...


def list_jobs(
    repo: JobListing,
    job_projector: Callable[[], JobProjector],
    *,
    page: int,
    page_size: int,
    status: str | None,
    source_type: str | None,
    search: str | None,
    sort: str,
    history: bool = False,
) -> dict[str, Any]:
    result = repo.query_job_page(
        HistoryQuery(page, page_size, status, source_type, search, sort, history)
    )
    result["items"] = [_summary(repo, item, job_projector) for item in result["items"]]
    return result


def _summary(
    repo: JobListing,
    item: dict[str, Any],
    job_projector: Callable[[], JobProjector],
) -> dict[str, Any]:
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
            "c2_observations",
            "c2_policy_coverage",
            "c2_policy_trace",
        }
    }
    candidate_count = item.get("candidate_count")
    if candidate_count is None:
        candidate_count = len(repo.get_candidates(item["id"]))
    summary["candidate_count"] = int(candidate_count)
    return job_projector()(summary)


class SensorAdmission(AdmissionReader, Protocol):
    def get_sensor(self, sensor_id: str) -> dict[str, Any] | None: ...


def _reject_inline_observations(payload: AnalysisJobCreate) -> None:
    if any("c2_observation" in row.model_fields_set for row in payload.flow_records):
        raise ApiError(
            422,
            "INLINE_C2_OBSERVATION_FORBIDDEN",
            "C2 observations are not accepted from inline flow records",
        )


def _completion_scope_growth(payload: AnalysisJobCreate, config: Settings) -> int:
    # A limit heartbeat may shorten the deadline while increasing its wire length:
    # merge_completion_time uses the controller's UTC clock with microseconds.
    if payload.analysis.c2_policy_version != "service-v1" or payload.mode != "LIVE":
        return 0
    if config.inline_flow_records_enabled:
        return 0
    if not (payload.capture.max_packets or payload.capture.max_bytes):
        return 0
    return max(0, len("2000-01-01T00:00:00.000001+00:00") - len(payload.end_time.isoformat()))


def create_job(
    repo: SensorAdmission,
    payload: AnalysisJobCreate,
    actor: Callable[[], str],
    *,
    admission: JobAdmission,
    config: Settings,
    default_detector_weights: Callable[[], dict[str, float] | None],
    ensure_live_capture_bpf_compatible: Callable[[AnalysisJobCreate], None],
    execute_analysis: Callable[[dict[str, Any]], dict[str, Any]],
    begin_live_capture: Callable[[dict[str, Any]], dict[str, Any]],
    enqueue_analysis: Callable[[dict[str, Any]], dict[str, Any]],
) -> dict[str, Any]:
    _reject_inline_observations(payload)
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
        else service_binding("ordinary", payload)
    )
    identity = RequestIdentity(
        binding,
        payload.ddos_normal_reference,
        payload.analysis.target_ip,
        service_policy=payload.analysis.c2_policy_version == "service-v1",
    )
    replay = identity.replay(repo, payload.idempotency_key)
    if replay is not None:
        return replay
    missing = [sensor_id for sensor_id in payload.sensor_ids if repo.get_sensor(sensor_id) is None]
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
    reference = selected_ddos_reference(repo, payload.ddos_normal_reference, actor, admission.clock)
    requested_job = admission.build_job(payload)
    admission.attach_snapshots(
        requested_job,
        reference,
        binding=binding,
        scope_growth=_completion_scope_growth(payload, config),
    )
    job, created = admission.reserve_analysis(requested_job)
    if not created:
        identity.check_winner(job, reference)
        return job
    if payload.flow_records:
        job = execute_analysis(job)
    elif not config.inline_flow_records_enabled:
        job = begin_live_capture(job) if payload.mode == "LIVE" else enqueue_analysis(job)
    return job
