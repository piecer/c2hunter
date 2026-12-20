"""Analysis job endpoints, grouped to preserve the application route order."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any, Literal, Protocol

from fastapi import APIRouter, Query, Request

from . import analysis_job_binary as binary
from . import analysis_job_service as service
from . import analysis_job_upload as upload
from . import reanalysis_service, snapshot_dispatch
from .analysis_job_requests import BuildJob, JobAdmission, JobProjector
from .api_errors import ApiError
from .capture_snapshot import with_late_delivery
from .config import Settings
from .jobs import StateMachine
from .queueing import ControllerQueue
from .schemas import AnalysisJobCreate, PcapAnalysisJobCreate, ReanalysisRequest


def _validate_policy(module: str, version: str) -> None:
    if module != "c2" and version != "legacy":
        raise ApiError(422, "INVALID_PCAP_ANALYSIS_PARAMETER", "service-v1 requires C2")


class AnalysisJobOperations(
    service.JobListing,
    service.SensorAdmission,
    upload.CapturePublisher,
    binary.BinaryJobStore,
    Protocol,
): ...


def analysis_jobs_routers(
    *,
    allowlist_snapshot: Callable[[], list[dict[str, Any]]],
    begin_live_capture: Callable[[dict[str, Any]], dict[str, Any]],
    config: Settings,
    default_detector_weights: Callable[[], dict[str, float] | None],
    enqueue_analysis: Callable[[dict[str, Any]], dict[str, Any]],
    enqueue_worker_job: Callable[[dict[str, Any]], None],
    ensure_live_capture_bpf_compatible: Callable[[AnalysisJobCreate], None],
    execute_analysis: Callable[[dict[str, Any]], dict[str, Any]],
    machine: StateMachine,
    payload_signature_snapshot: Callable[[], list[dict[str, Any]]],
    repo: AnalysisJobOperations,
    reserve_analysis: Callable[[dict[str, Any]], tuple[dict[str, Any], bool]],
    work_queue: ControllerQueue,
    job_projector: Callable[[], JobProjector],
    clock: Callable[[], datetime],
    request_actor: Callable[[Request], str],
    build_job: BuildJob,
    parse_pcap: binary.ParsePcap,
) -> tuple[APIRouter, APIRouter]:
    creation_router = APIRouter()
    reanalysis_router = APIRouter()
    admission = JobAdmission(
        build_job, reserve_analysis, payload_signature_snapshot, allowlist_snapshot, clock
    )

    @creation_router.post("/api/v1/analysis-jobs", status_code=201)
    def create_analysis_job(payload: AnalysisJobCreate, request: Request) -> dict[str, Any]:
        job = service.create_job(
            repo,
            payload,
            lambda: request_actor(request),
            admission=admission,
            config=config,
            default_detector_weights=default_detector_weights,
            ensure_live_capture_bpf_compatible=ensure_live_capture_bpf_compatible,
            execute_analysis=execute_analysis,
            begin_live_capture=begin_live_capture,
            enqueue_analysis=enqueue_analysis,
        )
        saved = snapshot_dispatch.dispatch_live(repo, job, enqueue_worker_job, payload.mode)
        return job_projector()(saved)

    @creation_router.post("/api/v1/pcap-analysis-jobs/initiate", status_code=201)
    def initiate_pcap_analysis_job(
        payload: PcapAnalysisJobCreate, request: Request
    ) -> dict[str, Any]:
        job = upload.initiate_upload(
            repo,
            payload,
            lambda: request_actor(request),
            admission=admission,
            config=config,
            default_detector_weights=default_detector_weights,
        )
        return job_projector()(job)

    @creation_router.put("/api/v1/pcap-analysis-jobs/{job_id}/capture", status_code=202)
    async def upload_pcap_analysis_capture(job_id: str, request: Request) -> dict[str, Any]:
        job = await upload.upload_capture(
            repo, job_id, request, config=config, machine=machine, clock=clock
        )
        return job_projector()(job)

    @creation_router.post("/api/v1/pcap-analysis-jobs", status_code=201)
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
        c2_policy_version: Literal["legacy", "service-v1"] = Query(default="legacy"),
        command_correlation_window_seconds: int = Query(default=10, ge=1, le=30),
        target_ip: str | None = Query(default=None, min_length=1, max_length=45),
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
        _validate_policy(analysis_module, c2_policy_version)
        upload_request = binary.BinaryUpload(
            name=name,
            filename=filename,
            analysis_module=analysis_module,
            internal_networks=internal_networks,
            description=description,
            idempotency_key=idempotency_key,
            target_ip=target_ip,
            detector_weights=detector_weights,
            reference_job_id=ddos_normal_reference_job_id,
            reference_dataset_id=ddos_normal_reference_dataset_id,
            parameters={
                "profile": "ddos_botnet",
                "module": analysis_module,
                "minimum_candidate_score": minimum_candidate_score,
                "max_candidates": max_candidates,
                "minimum_distinct_clients": minimum_distinct_clients,
                "single_host_detection_enabled": single_host_detection_enabled,
                "c2_policy_version": c2_policy_version,
                "command_correlation_window_seconds": command_correlation_window_seconds,
                "periodicity_min_samples": periodicity_min_samples,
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
                "ddos_reflection_min_average_packet_bytes": (
                    ddos_reflection_min_average_packet_bytes
                ),
                "ddos_overlap_window_seconds": ddos_overlap_window_seconds,
            },
        )
        return await binary.create_job(
            repo,
            upload_request,
            request,
            lambda: request_actor(request),
            admission=admission,
            config=config,
            machine=machine,
            work_queue=work_queue,
            parse_pcap=parse_pcap,
            default_detector_weights=default_detector_weights,
            execute_analysis=execute_analysis,
            enqueue_worker_job=enqueue_worker_job,
            job_projector=job_projector,
        )

    @creation_router.get("/api/v1/analysis-jobs")
    def list_analysis_jobs(
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
        status: str | None = None,
        source_type: str | None = None,
        search: str | None = Query(default=None, max_length=200),
        sort: str = "-created_at",
        view: Literal["default", "history"] = "default",
    ) -> dict[str, Any]:
        return service.list_jobs(
            repo,
            job_projector,
            page=page,
            page_size=page_size,
            status=status,
            source_type=source_type,
            search=search,
            sort=sort,
            history=view == "history",
        )

    @creation_router.get("/api/v1/analysis-jobs/{job_id}")
    def get_analysis_job(job_id: str) -> dict[str, Any]:
        job = repo.get_job_summary(job_id)
        if job is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        return job_projector()(with_late_delivery(repo, job))

    @reanalysis_router.post("/api/v1/analysis-jobs/{job_id}/reanalyze", status_code=201)
    def reanalyze(job_id: str, payload: ReanalysisRequest, http_request: Request) -> dict[str, Any]:
        return reanalysis_service.reanalyze(
            repo,
            job_id,
            payload,
            lambda: request_actor(http_request),
            flows=getattr(http_request.app.state, "flow_store", None),
            admission=admission,
            config=config,
            machine=machine,
            execute_analysis=execute_analysis,
            enqueue_worker_job=enqueue_worker_job,
            job_projector=job_projector,
        )

    return creation_router, reanalysis_router
