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
)
from .api_errors import ApiError
from .api_pagination import _page
from .config import Settings
from .repository_ports import JobInventory
from .schemas import AnalysisJobCreate


class JobListing(JobInventory, Protocol):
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
    result = _page(items, page, page_size)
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
        }
    }
    candidate_count = item.get("candidate_count")
    if candidate_count is None:
        candidate_count = len(repo.get_candidates(item["id"]))
    summary["candidate_count"] = int(candidate_count)
    return job_projector()(summary)


class SensorAdmission(AdmissionReader, Protocol):
    def get_sensor(self, sensor_id: str) -> dict[str, Any] | None: ...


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
    identity = RequestIdentity(binding, payload.ddos_normal_reference, payload.analysis.target_ip)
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
    admission.attach_snapshots(requested_job, reference, binding=binding)
    job, created = admission.reserve_analysis(requested_job)
    if not created:
        identity.check_winner(job, reference)
        return job
    if payload.flow_records:
        job = execute_analysis(job)
    elif not config.inline_flow_records_enabled:
        job = begin_live_capture(job) if payload.mode == "LIVE" else enqueue_analysis(job)
    return job
