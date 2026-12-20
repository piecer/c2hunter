"""Legacy single-request PCAP analysis: validate, parse, reserve, store and dispatch."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Literal, Protocol, cast

from c2hunter_analysis.network_coverage import attach_network_coverage_context
from c2hunter_analysis.pcap import PcapParseError, PcapParseResult
from c2hunter_analysis.pcap_postings import (
    PCAP_FILTER_CONTRACT_VERSION,
    PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION,
    PCAP_POSTING_INDEX_SCHEMA_VERSION,
)
from fastapi import Request
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from .analysis_job_requests import (
    AdmissionReader,
    JobAdmission,
    JobProjector,
    RequestIdentity,
    job_request_intent,
    request_binding,
    selected_ddos_reference,
)
from .analysis_job_upload import (
    check_capture_reference,
    freeze_pcap_observations,
    observation_options,
    observation_pin,
    read_capture,
)
from .api_errors import ApiError
from .config import Settings
from .jobs import JobState, StateMachine
from .pcap_offset_index import StructuralIndexRepository, build_offline_upload_index
from .pcap_preparation_worker import attach_ddos_coverage_context
from .queueing import ControllerQueue, MemoryControllerQueue
from .repository_ports import JobMetadataWriter
from .schemas import (
    AnalysisJobCreate,
    AnalysisParameters,
    DDoSNormalReference,
    PcapAnalysisJobCreate,
)


class BinaryJobStore(AdmissionReader, JobMetadataWriter, StructuralIndexRepository, Protocol):
    def save_job_capture(self, job_id: str, content: bytes) -> None: ...
    def delete_job(self, job_id: str) -> bool: ...


class ParsePcap(Protocol):
    def __call__(
        self,
        content: bytes,
        /,
        *,
        sensor_id: str,
        internal_networks: list[str],
        max_packets: int,
        retain_packet_bytes: bool,
        retain_network_evidence: bool,
        retain_c2_observations: bool = False,
    ) -> PcapParseResult: ...


@dataclass(frozen=True)
class BinaryUpload:
    name: str
    filename: str
    analysis_module: Literal["c2", "network_anomaly", "ddos_attack"]
    internal_networks: str
    description: str
    idempotency_key: str | None
    target_ip: str | None
    detector_weights: str | None
    reference_job_id: str | None
    reference_dataset_id: str | None
    parameters: dict[str, Any]

    def target(self) -> str | None:
        try:
            return AnalysisParameters(
                module=self.analysis_module, target_ip=self.target_ip
            ).target_ip
        except ValidationError as exc:
            raise ApiError(
                422, "INVALID_PCAP_ANALYSIS_PARAMETER", "target_ip must be an exact C2 endpoint IP"
            ) from exc

    def reference(self) -> DDoSNormalReference | None:
        if self.reference_job_id is None and self.reference_dataset_id is None:
            return None
        if (
            self.analysis_module != "ddos_attack"
            or self.reference_job_id is None
            or self.reference_dataset_id is None
        ):
            raise ApiError(
                422,
                "INVALID_DDOS_REFERENCE_SELECTION",
                "DDoS 참조 작업과 데이터셋 ID가 필요합니다",
            )
        return DDoSNormalReference(
            job_id=self.reference_job_id, dataset_id=self.reference_dataset_id
        )

    def weights(self) -> dict[str, float]:
        try:
            if self.detector_weights is None:
                return AnalysisParameters().detector_weights
            return AnalysisParameters(
                detector_weights=json.loads(self.detector_weights)
            ).detector_weights
        except (json.JSONDecodeError, ValidationError) as exc:
            raise ApiError(
                422,
                "INVALID_DETECTOR_WEIGHTS",
                "탐지 가중치는 알려진 detector 이름과 0~2 사이 숫자를 가진 JSON object여야 합니다",
            ) from exc

    def file_names(self) -> tuple[str, str]:
        normalized_name = self.name.strip()
        if not normalized_name:
            raise ApiError(422, "INVALID_ANALYSIS_NAME", "분석 이름은 공백일 수 없습니다")
        safe_filename = self.filename.replace("\\", "/").rsplit("/", 1)[-1].strip()
        if not safe_filename:
            raise ApiError(422, "INVALID_FILENAME", "PCAP 파일명이 유효하지 않습니다")
        return normalized_name, safe_filename

    def intent(
        self,
        normalized_name: str,
        safe_filename: str,
        analysis_parameters: dict[str, Any],
        selection: DDoSNormalReference | None,
        digest: str,
    ) -> tuple[list[str], str | None]:
        cidrs = [value.strip() for value in self.internal_networks.split(",") if value.strip()]
        service = analysis_parameters.get("c2_policy_version") == "service-v1"
        if self.analysis_module != "ddos_attack" and not service:
            return cidrs, None
        return self._validated_intent(
            normalized_name, safe_filename, analysis_parameters, selection, digest, cidrs
        )

    def _validated_intent(
        self,
        normalized_name: str,
        safe_filename: str,
        analysis_parameters: dict[str, Any],
        selection: DDoSNormalReference | None,
        digest: str,
        cidrs: list[str],
    ) -> tuple[list[str], str]:
        try:
            intent_payload = PcapAnalysisJobCreate.model_validate(
                {
                    "name": normalized_name,
                    "filename": safe_filename,
                    "description": self.description,
                    "idempotency_key": self.idempotency_key or "pcap-upload",
                    "analysis_module": self.analysis_module,
                    "analysis": analysis_parameters,
                    "internal_networks": cidrs,
                    **({"ddos_normal_reference": selection} if selection is not None else {}),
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
                    intent_payload, inherit_detector_weights=self.detector_weights is None
                ),
                "capture_sha256": digest,
            },
        )
        return cidrs, binding


@dataclass(frozen=True)
class _Preflight:
    pin: dict[str, str]
    immediate: dict[str, Any] | None = None
    replay_only: tuple[str, str] | None = None  # Original key and winner ID, even without a pin.

    async def resolve(
        self,
        repo: AdmissionReader,
        admission: JobAdmission,
        job: dict[str, Any],
        identity: RequestIdentity,
        reference: dict[str, Any] | None,
    ) -> tuple[dict[str, Any], bool]:
        if self.replay_only is None:
            saved, created = await run_in_threadpool(admission.reserve_analysis, job)
            if not created:
                identity.check_winner(saved, reference)
            return saved, created

        # The key may have been released and reused while the parser ran. This
        # validation pass can only read the original winner, never reserve it.
        key, winner_id = self.replay_only
        current = await run_in_threadpool(repo.get_job_by_idempotency, key)
        if current is not None:
            identity.check_winner(current, reference)
            if current["id"] == winner_id:
                return current, False
        raise ApiError(409, "PCAP_REPLAY_CONFLICT", "The original PCAP job is no longer current")


def _preflight(
    repo: AdmissionReader,
    upload: BinaryUpload,
    identity: RequestIdentity,
    digest: str,
    config: Settings,
) -> _Preflight:
    key = upload.idempotency_key
    if key is None or (saved := repo.get_job_by_idempotency(key)) is None:
        return _Preflight(observation_pin(config, upload.analysis_module))
    replay = identity.replay_saved(saved)
    if replay is not None:
        return _Preflight({}, immediate=replay)

    # Targetless C2 requests still pass the parser, packet limits and winner checks.
    # Only the same one-shot dataset can supply a pin for that validation pass.
    pin = {}
    if (
        saved.get("mode") == "PCAP_UPLOAD"
        and saved.get("source_type") == "PCAP_UPLOAD"
        and "processing" not in saved
        and saved.get("dataset_id") == f"pcap:{digest}"
        and saved.get("analysis", {}).get("module", "c2") == "c2"
        and observation_options(upload.analysis_module, saved)
    ):
        pin = {"c2_observation_version": saved["c2_observation_version"]}
    return _Preflight(pin, replay_only=(key, saved["id"]))


async def _parse(
    parse_pcap: ParsePcap,
    uploaded_bytes: bytes,
    sensor_id: str,
    cidrs: list[str],
    config: Settings,
    analysis_module: str,
    pin: dict[str, str],
) -> PcapParseResult:
    try:
        return await run_in_threadpool(
            parse_pcap,
            uploaded_bytes,
            sensor_id=sensor_id,
            internal_networks=cidrs,
            max_packets=config.pcap_upload_max_packets,
            retain_packet_bytes=False,
            retain_network_evidence=analysis_module in {"network_anomaly", "ddos_attack"},
            **observation_options(analysis_module, pin),
        )
    except PcapParseError as exc:
        status = 413 if exc.code == "PCAP_PACKET_LIMIT_EXCEEDED" else 422
        raise ApiError(status, exc.code, str(exc)) from exc


def _parsed_request(
    parsed: PcapParseResult,
    *,
    normalized_name: str,
    idempotency_key: str | None,
    sensor_id: str,
    digest: str,
    cidrs: list[str],
    analysis_parameters: dict[str, Any],
) -> AnalysisJobCreate:
    end_time = parsed.end_time
    if end_time <= parsed.start_time:
        end_time = parsed.start_time + timedelta(microseconds=1)
    return AnalysisJobCreate.model_validate(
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


def _attach_source(
    job: dict[str, Any],
    parsed: PcapParseResult,
    *,
    description: str,
    safe_filename: str,
    digest: str,
    size: int,
) -> None:
    job["description"] = description
    job["source"] = {
        "filename": safe_filename,
        "capture_format": parsed.capture_format,
        "size_bytes": size,
        "sha256": digest,
        "packet_bytes_retained": True,
        "captured_packet_count": parsed.captured_packet_count,
        "parsed_packet_count": parsed.parsed_packet_count,
        "skipped_packet_count": parsed.skipped_packet_count,
        "link_types": list(parsed.link_types),
    }
    attach_ddos_coverage_context(job)
    attach_network_coverage_context(job)


def _store_capture(
    repo: BinaryJobStore, job: dict[str, Any], uploaded_bytes: bytes, config: Settings
) -> None:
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


async def create_job(
    repo: BinaryJobStore,
    upload: BinaryUpload,
    request: Request,
    actor: Callable[[], str],
    *,
    admission: JobAdmission,
    config: Settings,
    machine: StateMachine,
    work_queue: ControllerQueue,
    parse_pcap: ParsePcap,
    default_detector_weights: Callable[[], dict[str, float] | None],
    execute_analysis: Callable[[dict[str, Any]], dict[str, Any]],
    enqueue_worker_job: Callable[[dict[str, Any]], None],
    job_projector: Callable[[], JobProjector],
) -> dict[str, Any]:
    target_ip = upload.target()
    selection = upload.reference()
    weights = upload.weights()
    content = await read_capture(request, config, staged=False)
    name, filename = upload.file_names()
    digest = hashlib.sha256(content).hexdigest()
    parameters = {**upload.parameters, "target_ip": target_ip, "detector_weights": weights}
    cidrs, binding = upload.intent(name, filename, parameters, selection, digest)
    identity = RequestIdentity(
        binding,
        selection,
        target_ip,
        service_policy=parameters.get("c2_policy_version") == "service-v1",
    )
    preflight = _preflight(repo, upload, identity, digest, config)
    if preflight.immediate is not None:
        return job_projector()(preflight.immediate)
    if upload.detector_weights is None:
        parameters["detector_weights"] = default_detector_weights() or weights
    reference = selected_ddos_reference(repo, selection, actor, admission.clock)
    sensor_id = f"pcap-upload:{digest[:12]}"
    parsed = await _parse(
        parse_pcap, content, sensor_id, cidrs, config, upload.analysis_module, preflight.pin
    )
    payload = _parsed_request(
        parsed,
        normalized_name=name,
        idempotency_key=upload.idempotency_key,
        sensor_id=sensor_id,
        digest=digest,
        cidrs=cidrs,
        analysis_parameters=parameters,
    )
    check_capture_reference(reference, digest)
    job = admission.build_job(payload, dataset_id=f"pcap:{digest}")
    job.update(preflight.pin)
    admission.attach_snapshots(job, reference, binding=binding)
    _attach_source(
        job,
        parsed,
        description=upload.description,
        safe_filename=filename,
        digest=digest,
        size=len(content),
    )
    freeze_pcap_observations(job)
    job, created = await preflight.resolve(repo, admission, job, identity, reference)
    if not created:
        return job_projector()(job)
    _store_capture(repo, job, content, config)
    del content
    if isinstance(work_queue, MemoryControllerQueue):
        return job_projector()(await run_in_threadpool(execute_analysis, job))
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
    return job_projector()(saved)
