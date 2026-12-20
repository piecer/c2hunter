"""Staged PCAP admission, bounded upload and immutable capture publication."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from typing import Any, Protocol, TypedDict

from fastapi import Request

from .analysis_job_requests import (
    AdmissionReader,
    JobAdmission,
    RequestIdentity,
    job_request_intent,
    request_binding,
    selected_ddos_reference,
    service_binding,
)
from .api_errors import ApiError
from .config import Settings
from .jobs import JobState, StateMachine
from .repository_ports import JobReader
from .schemas import AnalysisJobCreate, PcapAnalysisJobCreate

_OBSERVATION_VERSION = "c2-observation-v1"


class _ObservationOptions(TypedDict, total=False):
    retain_c2_observations: bool


def observation_pin(config: Settings, module: str) -> dict[str, str]:
    """Select the producer version only for a newly admitted offline C2 dataset."""
    if module == "c2" and getattr(config, "c2_observations_enabled", False) is True:
        return {"c2_observation_version": _OBSERVATION_VERSION}
    return {}


def observation_options(module: str | None, pin: Mapping[str, object]) -> _ObservationOptions:
    # A staged upload may be prepared after settings change. Never infer a grant
    # on replay or add an optional keyword to the legacy parser call.
    if module == "c2" and pin.get("c2_observation_version") == _OBSERVATION_VERSION:
        return {"retain_c2_observations": True}
    return {}


def freeze_pcap_observations(job: dict[str, Any]) -> None:
    if observation_options(job.get("analysis", {}).get("module"), job):
        from .observation_publication import freeze_observations

        freeze_observations(job)


class CapturePublisher(JobReader, Protocol):
    def publish_job_capture(self, job: dict[str, Any], content: bytes) -> dict[str, Any] | None: ...


def _prepared_scope_growth(job: dict[str, Any]) -> int:
    if job["analysis"].get("c2_policy_version") != "service-v1":
        return 0
    # _apply_parsed_capture replaces these four strings together. One sensor stays
    # one sensor. Parsed UTC timestamps use model_dump(mode="json"), not isoformat().
    pending = sum(len(job[key]) for key in ("dataset_id", "start_time", "end_time"))
    pending += len(job["sensor_ids"][0])
    prepared = len("pcap:") + 2 * hashlib.sha256().digest_size
    prepared += len("pcap-upload:") + 12
    prepared += 2 * len("2000-01-01T00:00:00.000001Z")
    return max(0, prepared - pending)


def initiate_upload(
    repo: AdmissionReader,
    payload: PcapAnalysisJobCreate,
    actor: Callable[[], str],
    *,
    admission: JobAdmission,
    config: Settings,
    default_detector_weights: Callable[[], dict[str, float] | None],
) -> dict[str, Any]:
    binding = (
        request_binding("initiate", job_request_intent(payload, inherit_detector_weights=False))
        if payload.analysis_module == "ddos_attack"
        else service_binding("initiate", payload)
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
    reference = selected_ddos_reference(repo, payload.ddos_normal_reference, actor, admission.clock)
    now = admission.clock()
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
    job = admission.build_job(requested)
    job.update(observation_pin(config, payload.analysis_module))
    admission.attach_snapshots(
        job, reference, binding=binding, scope_growth=_prepared_scope_growth(job)
    )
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
    saved, created = admission.reserve_analysis(job)
    if not created:
        identity.check_winner(saved, reference)
    return saved


async def read_capture(request: Request, config: Settings, *, staged: bool) -> bytes:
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
    # The original one-shot API treats an empty Content-Length as absent.
    if announced is not None and (staged or announced):
        try:
            announced_size = int(announced)
        except ValueError as exc:
            raise ApiError(
                400, "INVALID_CONTENT_LENGTH", "Content-Length가 유효하지 않습니다"
            ) from exc
        if announced_size > config.pcap_upload_max_bytes:
            raise _too_large(config, staged)

    uploaded = bytearray()
    async for chunk in request.stream():
        if len(uploaded) + len(chunk) > config.pcap_upload_max_bytes:
            raise _too_large(config, staged)
        uploaded.extend(chunk)
    if not uploaded:
        raise ApiError(422, "EMPTY_PCAP", "업로드된 PCAP 파일이 비어 있습니다")
    return bytes(uploaded)


def _too_large(config: Settings, staged: bool) -> ApiError:
    message = (
        "PCAP 파일이 허용 크기를 초과합니다"
        if staged
        else f"PCAP 파일은 {config.pcap_upload_max_bytes} bytes 이하여야 합니다"
    )
    return ApiError(413, "PCAP_TOO_LARGE", message)


def check_capture_reference(reference: dict[str, Any] | None, digest: str) -> None:
    if reference is not None and reference["reference"]["dataset_id"] == f"pcap:{digest}":
        raise ApiError(422, "DDOS_REFERENCE_SAME_DATASET", "별도 정상 참조 데이터셋이 필요합니다")


def _stored_capture_matches(source: dict[str, Any], digest: str, size: int) -> bool:
    if source.get("packet_bytes_retained") is not True:
        return False
    if source.get("sha256") != digest or int(source.get("size_bytes", -1)) != size:
        raise ApiError(
            409,
            "PCAP_UPLOAD_CONFLICT",
            "이 작업에는 다른 PCAP 원본이 이미 저장되어 있습니다",
        )
    return True


def _mark_stored(
    current: dict[str, Any],
    source: dict[str, Any],
    digest: str,
    size: int,
    machine: StateMachine,
    clock: Callable[[], datetime],
) -> None:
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
            "size_bytes": size,
            "sha256": digest,
            "packet_bytes_retained": True,
        }
    )
    current["source"] = source
    machine.transition(current, JobState.INGESTING, "immutable upload stored")
    occurred_at = clock().isoformat()
    current["processing"] = {
        "phase": "UPLOAD_STORED",
        "phase_started_at": occurred_at,
        "updated_at": occurred_at,
    }


def _published_capture(repo: JobReader, job_id: str, digest: str, size: int) -> dict[str, Any]:
    latest = repo.get_job(job_id)
    if latest is None:
        raise ApiError(404, "JOB_NOT_FOUND", "PCAP 분석 작업을 찾을 수 없습니다")
    latest_source = latest.get("source")
    if isinstance(latest_source, dict) and _stored_capture_matches(latest_source, digest, size):
        return latest
    raise ApiError(409, "INVALID_JOB_STATE", "PCAP 업로드 상태가 변경되었습니다")


async def upload_capture(
    repo: CapturePublisher,
    job_id: str,
    request: Request,
    *,
    config: Settings,
    machine: StateMachine,
    clock: Callable[[], datetime],
) -> dict[str, Any]:
    job = repo.get_job(job_id)
    if job is None or job.get("mode") != "PCAP_UPLOAD":
        raise ApiError(404, "JOB_NOT_FOUND", "PCAP 분석 작업을 찾을 수 없습니다")
    content = await read_capture(request, config, staged=True)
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
    check_capture_reference(reference, digest)
    source = dict(current.get("source", {}))
    if _stored_capture_matches(source, digest, len(content)):
        return current
    _mark_stored(current, source, digest, len(content), machine, clock)
    try:
        published = repo.publish_job_capture(current, content)
    except Exception as exc:
        raise ApiError(
            503,
            "PCAP_STORAGE_UNAVAILABLE",
            "업로드한 PCAP 원본을 저장하지 못했습니다",
        ) from exc
    if published is not None:
        return published
    return _published_capture(repo, job_id, digest, len(content))
