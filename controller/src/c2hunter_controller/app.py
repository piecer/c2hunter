from __future__ import annotations

import logging
import tempfile as tempfile
import threading
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from c2hunter_analysis.pcap import (
    bounded_pcap_prefix,
    parse_pcap,
)
from c2hunter_analysis.pcap_export import open_export_capture
from fastapi import FastAPI, Request
from prometheus_client import (
    CollectorRegistry,
)
from prometheus_client import (
    Counter as Counter,
)
from prometheus_client import (
    Histogram as Histogram,
)

from .ai_analysis import (
    AIAnalysisService,
    ModelGateway,
)
from .ai_gateway import create_model_gateway
from .ai_queueing import (
    AIAnalysisTaskQueue,
    InlineAIAnalysisTaskQueue,
    RedisAIAnalysisTaskQueue,
)
from .ai_run_service import _public_ai_run as _public_ai_run
from .ai_runs_api import ai_runs_router
from .allowlist_api import allowlist_router
from .analysis_dispatch import AnalysisDispatch, bind_dispatch
from .analysis_execution import bind_inline_analysis
from .analysis_job_requests import JobProjector
from .analysis_report import _ddos_summary as _ddos_summary
from .analysis_report import _validated_ddos_report as _validated_ddos_report
from .api_errors import ApiError as ApiError
from .api_pagination import _page as _page
from .app_lifespan import (
    ControllerLifecycle,
    InvestigationLifecycle,
    ResultConsumerRuntime,
    controller_lifespan,
)
from .auth_http import AccountBoundary
from .auth_http_audit import HttpAuditWorker
from .auth_http_routes import account_router, auth_error_handler
from .auth_job_runtime import wire_job_audit
from .auth_models import AuthError
from .auth_retention import AuditRetention, AuditRetentionLifecycle
from .auth_runtime import build_auth_store
from .auth_store import AuthStore
from .candidate_automation import bind_candidate_automation
from .candidate_enrichment_runtime import CandidateEnrichmentRuntime
from .candidate_read import (
    _VALID_CANDIDATE_CONFIDENCES as _VALID_CANDIDATE_CONFIDENCES,
)
from .candidate_read import (
    _VALID_CANDIDATE_VERDICTS as _VALID_CANDIDATE_VERDICTS,
)
from .candidate_read import (
    _candidate_action_status as _candidate_action_status,
)
from .candidate_read import (
    _candidate_list_projection as _candidate_list_projection,
)
from .candidate_read import (
    _candidate_ti_assessment as _candidate_ti_assessment,
)
from .candidate_read import (
    _candidate_ti_priority as _candidate_ti_priority,
)
from .candidate_read import (
    _candidate_verdict as _candidate_verdict,
)
from .candidate_read import (
    _candidate_workflow_counts as _candidate_workflow_counts,
)
from .candidate_read import (
    _candidate_workflow_index as _candidate_workflow_index,
)
from .candidate_read import (
    _candidate_workflow_index_from_records as _candidate_workflow_index_from_records,
)
from .candidate_read import (
    _candidate_workflow_status as _candidate_workflow_status,
)
from .candidate_read import (
    _collapse_candidate_occurrences as _collapse_candidate_occurrences,
)
from .candidate_read import (
    _filter_candidate_ti as _filter_candidate_ti,
)
from .candidate_read import (
    _find_candidate as _find_candidate,
)
from .candidate_read import (
    _integer as _integer,
)
from .candidate_read import (
    _public_candidate as _public_candidate,
)
from .candidate_read import (
    _sort_candidate_list as _sort_candidate_list,
)
from .candidate_read import (
    _string_list as _string_list,
)
from .candidate_read import (
    _valid_candidate_decision as _valid_candidate_decision,
)
from .candidate_read import (
    _with_candidate_workflow as _with_candidate_workflow,
)
from .candidate_workflow_service import ManualEnrichment
from .candidates_api import candidate_bulk_router, candidate_list_router, candidate_router
from .controller_http import _error as _error
from .controller_http import _metrics_path as _metrics_path
from .controller_http import _request_id as _request_id
from .controller_http import install_http_boundary
from .controller_metrics import bind_metrics
from .dev_login_api import dev_login_router
from .discovery_api import discovery_router
from .enrollments_api import enrollments_router
from .integration_policy import IntegrationPolicy, bind_integrations
from .integration_settings_api import settings_read_router, settings_write_router
from .job_actions_api import job_actions_router
from .job_candidate_window import OpenWindow
from .job_candidates_api import job_candidates_router
from .job_flows_api import job_flows_router
from .job_publication import JobPublication, bind_publication
from .live_capture_policy import ensure_live_capture_bpf_compatible
from .result_publication import ResultProcessing, bind_results
from .sensors_api import sensor_inventory_router, sensors_router

if TYPE_CHECKING:
    from .ai_investigation import InvestigationService
    from .ai_job_investigation import JobInvestigationService
    from .local_ai_runtime import LocalAIRuntime
    from .local_analysis_runtime import LocalAnalysisRuntime
from .analysis_jobs_api import analysis_jobs_routers
from .config import Settings
from .dashboard_api import dashboard_router
from .dashboard_lane import DashboardLane
from .dashboard_read import _dashboard_snapshot as _dashboard_snapshot
from .dashboard_read import _utc_datetime as _utc_datetime
from .detector_weight_presets_api import detector_weight_preset_router
from .integrations import (
    JsonHttpClient,
    MispClient,
    MispPublisher,
    ThreatIntelLookup,
    ThreatIntelService,
)
from .jobs import (
    JobState,
    StateMachine,
    build_job,
    calculate,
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
    PcapExportQueue,
)
from .pcap_export_service import (
    PcapExportDependencies,
    PcapExportExecutor,
)
from .pcap_exports_api import pcap_exports_router
from .pcap_indexed_export import create_indexed_match_factory_from_settings
from .pcap_stream import (
    open_bounded_verified_capture,
)
from .production import MinioBlobStore, PostgresRepository
from .queueing import ControllerQueue, MemoryControllerQueue, RedisControllerQueue
from .repositories import (
    MemoryRepository,
    Repository,
)
from .security import (
    FixedWindowRateLimiter,
    SessionStore,
    TokenAuthenticator,
)
from .sensor_groups_api import sensor_group_router
from .storage import ClickHouseFlowStore, FlowStore, MemoryFlowStore

logger = logging.getLogger(__name__)
install_access_log_redaction()

# Readiness checks the concrete adapter, not the replaceable enrichment worker type.
_ReadinessPostgresRepository = PostgresRepository


def _public_job(job: dict[str, Any]) -> dict[str, Any]:
    """Never return retained packets or detector snapshots in control-plane responses."""
    from .observation_publication import private_observation_keys, public_job_fields
    from .pcap_attack_guidance_schema import project_job_guidance
    from .policy_publication import private_policy_keys

    if "pcap_attack_guidance" in job or "pcap_attack_guidance_summary" not in job:
        job = project_job_guidance(job)
    private = private_observation_keys(job) | {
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
    private.update(private_policy_keys(job))
    public = public_job_fields({key: value for key, value in job.items() if key not in private})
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


def _request_actor(request: Request) -> str:
    principal = getattr(request.state, "principal", None)
    return str(getattr(principal, "subject", "system"))


def _job_projector() -> JobProjector:
    # Resolve the callable before its argument can run a save or inline analysis.
    return _public_job


def _now() -> datetime:
    return datetime.now(UTC)


def _timestamp() -> str:
    return _now().isoformat()


def _iso_parser() -> Callable[[str], datetime]:
    # Lookup precedes evaluating the argument (including any str conversion).
    return datetime.fromisoformat


def _readiness(
    repository: Repository, flow_store: FlowStore, work_queue: ControllerQueue
) -> dict[str, bool]:
    if isinstance(repository, _ReadinessPostgresRepository):
        return {
            "postgres": repository.database_ready(),
            "object_storage": repository.blob_store.ready(),
            "clickhouse": flow_store.ready(),
            "redis": work_queue.ready(),
        }
    return {
        "repository": repository.ready(),
        "flow_store": flow_store.ready(),
        "queue": work_queue.ready(),
    }


def _storage(config: Settings, repository: Repository | None) -> Repository:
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
    return repo


def _dashboard_routes(app: FastAPI, config: Settings, repo: Repository) -> DashboardLane | None:
    lane = None
    if config.dashboard_read_isolation and isinstance(repo, _ReadinessPostgresRepository):
        lane = DashboardLane(repo, repo.for_background_worker())
    app.include_router(
        dashboard_router(
            repo, heartbeat_timeout_seconds=lambda: config.heartbeat_timeout_seconds, lane=lane
        )
    )
    return lane


def _export_resources(
    config: Settings,
    repo: Repository,
    registry: CollectorRegistry,
    pcap_export_dependencies: PcapExportDependencies | None,
) -> tuple[PcapExportMetrics, PcapExportQueue, PcapExportExecutor]:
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
        clock=_now,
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
    return pcap_export_metrics, pcap_export_queue, pcap_export_executor


def _data_plane(
    config: Settings, flow_store: FlowStore | None, queue: ControllerQueue | None
) -> tuple[FlowStore, ControllerQueue]:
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
    return flows, work_queue


def _ai_resources(
    config: Settings,
    repo: Repository,
    ai_gateway: ModelGateway | None,
    ai_task_queue: AIAnalysisTaskQueue | None,
    local_ai_worker_enabled: bool,
) -> tuple[ModelGateway | None, AIAnalysisService | None, AIAnalysisTaskQueue | None]:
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
    from .local_ai_runtime import LocalAITaskQueue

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
    return gateway, ai_service, ai_tasks


def _investigations(
    app: FastAPI,
    repo: Repository,
    config: Settings,
    gateway: ModelGateway | None,
    local_ai_worker_enabled: bool,
) -> tuple[
    InvestigationService | None, JobInvestigationService | None, InvestigationLifecycle | None
]:
    from .ai_investigation_http import investigation_router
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

    investigation_lifecycle = None
    if investigation_runtime is not None:

        def publish_investigation_drained(drained: bool) -> None:
            app.state.investigation_drained = drained

        investigation_lifecycle = InvestigationLifecycle(
            investigation_runtime, publish_drained=publish_investigation_drained
        )
    app.include_router(
        investigation_router(
            investigation_service,
            investigation_dispatch_available,
            lambda: investigation_reason,
        )
    )
    return investigation_service, job_investigation_service, investigation_lifecycle


def _local_worker(
    app: FastAPI,
    repo: Repository,
    flows: FlowStore,
    work_queue: ControllerQueue,
    machine: StateMachine,
    dispatch: AnalysisDispatch,
    processing: ResultProcessing,
    publication: JobPublication,
    local_analysis_worker_health_path: Path | None,
) -> LocalAnalysisRuntime | None:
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
                publication.finish(str(job["id"]))

        def process_local_due_work() -> bool:
            live_processed = processing.process_due()
            pcap_processed = dispatch.prepare_once()
            return live_processed or pcap_processed

        local_runtime = LocalAnalysisRuntime(
            work_queue,
            repo,
            process_local_due_work,
            processing.persist,
            local_analysis_worker_health_path,
            dispatch.enqueue_worker,
            prepare=recover_volatile_captures,
            ownership_path=ownership_path,
        )
        app.state.local_analysis_runtime = local_runtime

    return local_runtime


def _enrichment(repo: Repository, policy: IntegrationPolicy) -> CandidateEnrichmentRuntime:
    startup_integration_settings = policy.settings()
    enrichment_runtime = CandidateEnrichmentRuntime(
        workers=int(startup_integration_settings["candidate_auto_enrichment_workers"]),
        queue_capacity=int(
            startup_integration_settings["candidate_auto_enrichment_queue_capacity"]
        ),
        repository=repo,
        is_background_repository=lambda repository: isinstance(repository, PostgresRepository),
        executor_factory=lambda **kwargs: ThreadPoolExecutor(**kwargs),
        wait_for_futures=lambda pending: wait(pending),
    )
    return enrichment_runtime


def _accounts(
    app: FastAPI,
    config: Settings,
    effective_auth_store: AuthStore | None,
    owns_store: bool,
    authenticator: TokenAuthenticator,
    ai_service: AIAnalysisService | None,
    investigation_service: InvestigationService | None,
    job_investigation_service: JobInvestigationService | None,
    pcap_export_queue: PcapExportQueue,
) -> AuditRetentionLifecycle | None:
    app.state.auth_store = effective_auth_store
    app.state.http_audit = HttpAuditWorker(effective_auth_store, owns_store=owns_store)
    app.include_router(account_router(config, effective_auth_store))
    app.add_exception_handler(AuthError, auth_error_handler)
    app.add_middleware(
        AccountBoundary,
        settings=config,
        store=effective_auth_store,
        authenticator=authenticator,
        audit_worker=app.state.http_audit,
    )
    wire_job_audit(
        effective_auth_store,
        ai_service=ai_service,
        investigation_service=investigation_service,
        job_investigation_service=job_investigation_service,
        pcap_export_queue=pcap_export_queue,
    )
    app.state.auth_retention = None
    retention_lifecycle = None
    if config.account_auth_enabled and effective_auth_store is not None:

        def publish_retention(owner: AuditRetention) -> None:
            app.state.auth_retention = owner

        retention_lifecycle = AuditRetentionLifecycle(
            effective_auth_store, config.auth_audit_retention_days, publish_owner=publish_retention
        )
    return retention_lifecycle


def _baseline_routes(app: FastAPI, repo: Repository) -> None:
    from .baseline_admission import BaselineAdmission
    from .historical_ai_http import saved_pages_router
    from .historical_baseline_api import BaselineTransport, baseline_router

    app.state.baseline_transport = BaselineTransport()
    app.state.baseline_admission = BaselineAdmission()
    app.include_router(
        baseline_router(repo, app.state.baseline_transport, app.state.baseline_admission)
    )
    app.include_router(saved_pages_router(repo, app.state.baseline_transport))


def _api_resources(
    app: FastAPI,
    repo: Repository,
    config: Settings,
    flows: FlowStore,
    work_queue: ControllerQueue,
    threat_intel: ThreatIntelLookup | None,
    misp: MispPublisher | None,
    ai_service: AIAnalysisService | None,
    ai_tasks: AIAnalysisTaskQueue | None,
    local_ai_worker_enabled: bool,
) -> LocalAIRuntime | None:
    from .ai_queueing import MemoryAIAnalysisTaskQueue
    from .local_ai_runtime import LocalAIRuntime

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
    local_ai_runtime = None
    if local_ai_worker_enabled:
        if ai_service is None or not isinstance(ai_tasks, MemoryAIAnalysisTaskQueue):
            raise ValueError("local AI worker requires enabled AI and a memory task queue")
        local_ai_runtime = LocalAIRuntime(ai_tasks, ai_service)
        app.state.local_ai_runtime = local_ai_runtime

    return local_ai_runtime


def _initial_integrations(
    config: Settings,
    threat_intel_service: ThreatIntelLookup | None,
    misp_client: MispPublisher | None,
) -> tuple[ThreatIntelLookup | None, MispPublisher | None, str, str, str]:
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
    return threat_intel, misp, virustotal_key, abuseipdb_key, misp_key


def _job_window(repo: Repository) -> OpenWindow | None:
    if isinstance(repo, _ReadinessPostgresRepository):
        return repo.job_candidate_window
    return None


def _job_result_routes(app: FastAPI, repo: Repository, config: Settings) -> None:
    app.include_router(job_candidates_router(repo, window=_job_window(repo)))
    app.include_router(discovery_router(repo, config))


def _candidate_routes(
    app: FastAPI,
    repo: Repository,
    policy: IntegrationPolicy,
    enrichment_runtime: CandidateEnrichmentRuntime,
    enrich_candidate: ManualEnrichment,
    candidate_action_lock: threading.Lock,
    misp_export_lock: threading.Lock,
    request_actor: Callable[[Request], str],
) -> None:
    app.include_router(candidate_list_router(repo))
    app.include_router(settings_read_router(policy.settings))
    app.include_router(
        candidate_bulk_router(repo, request_actor=request_actor, timestamp=_timestamp)
    )
    app.include_router(
        settings_write_router(
            repo,
            policy.settings,
            enrichment_runtime,
            request_actor=request_actor,
            timestamp=_timestamp,
        )
    )
    app.include_router(
        candidate_router(
            repo,
            request_actor=request_actor,
            timestamp=_timestamp,
            candidate_action_lock=candidate_action_lock,
            misp_export_lock=misp_export_lock,
            integration_settings=policy.settings,
            threat_intel_for=policy.threat_intel_for,
            misp_for=policy.misp_for,
            run_misp_export=policy.misp_export,
            enrich_candidate=enrich_candidate,
        )
    )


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
    repo = _storage(config, repository)
    registry = CollectorRegistry()
    pcap_export_metrics, pcap_export_queue, pcap_export_executor = _export_resources(
        config, repo, registry, pcap_export_dependencies
    )
    flows, work_queue = _data_plane(config, flow_store, queue)
    threat_intel, misp, virustotal_key, abuseipdb_key, misp_key = _initial_integrations(
        config, threat_intel_service, misp_client
    )
    gateway, ai_service, ai_tasks = _ai_resources(
        config, repo, ai_gateway, ai_task_queue, local_ai_worker_enabled
    )
    app = FastAPI(title="C2Hunter Controller", version="0.1.0", lifespan=controller_lifespan)
    local_ai_runtime = _api_resources(
        app,
        repo,
        config,
        flows,
        work_queue,
        threat_intel,
        misp,
        ai_service,
        ai_tasks,
        local_ai_worker_enabled,
    )
    investigation_service, job_investigation_service, investigation_lifecycle = _investigations(
        app, repo, config, gateway, local_ai_worker_enabled
    )
    policy = bind_integrations(
        repo,
        config,
        threat_intel_service,
        misp_client,
        virustotal_key,
        abuseipdb_key,
        misp_key,
        timestamp=_timestamp,
    )
    app.state.integration_settings = policy.settings
    candidate_action_lock = threading.Lock()
    misp_export_lock = threading.Lock()
    enrichment_runtime = _enrichment(repo, policy)
    sessions = SessionStore()
    authenticator = TokenAuthenticator(
        sessions,
        viewer_token_sha256=config.viewer_token_sha256,
        analyst_token_sha256=config.analyst_token_sha256,
        admin_token_sha256=config.admin_token_sha256,
    )
    rate_limiter = FixedWindowRateLimiter(config.rate_limit_window_seconds)
    metrics = bind_metrics(app, registry, pcap_export_metrics, pcap_export_executor)
    app.include_router(operations_router(lambda: _readiness(repo, flows, work_queue), registry))
    _baseline_routes(app, repo)
    install_http_boundary(
        app, config, authenticator, rate_limiter, metrics.requests, metrics.latency
    )
    app.include_router(dev_login_router(config, sessions))
    app.include_router(enrollments_router(repo, clock=_now, iso_parser=_iso_parser))
    app.include_router(
        sensors_router(
            repo,
            config,
            flows,
            metrics.offset_index,
            lambda sensor_id, payload, now: dispatch.record_completions(sensor_id, payload, now),
            clock=_now,
        )
    )
    dashboard = _dashboard_routes(app, config, repo)
    app.include_router(sensor_inventory_router(repo))
    machine = StateMachine()
    publication = bind_publication(repo, effective_auth_store)

    # Resolve the application hooks when a route uses them, not at registration.
    def request_actor(request: Request) -> str:
        return _request_actor(request)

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

    dispatch = bind_dispatch(
        repo,
        repo,
        config,
        flows,
        work_queue,
        machine,
        effective_auth_store,
        local_analysis_worker_health_path,
        iso_parser=_iso_parser,
    )
    app.state.process_pcap_preparations_once = dispatch.prepare_once
    enrich_candidate, schedule_candidate_enrichment = bind_candidate_automation(
        repo,
        enrichment_runtime,
        policy.settings,
        policy.threat_intel_for,
        policy.misp_for,
        policy.lookup,
        policy.misp_lookup,
        _timestamp,
        lambda: str(uuid.uuid4()),
        policy.misp_export,
    )

    def wait_for_candidate_enrichment() -> None:
        enrichment_runtime.wait()

    app.state.schedule_candidate_enrichment = schedule_candidate_enrichment
    app.state.wait_for_candidate_enrichment = wait_for_candidate_enrichment

    def candidate_enrichment_runtime() -> dict[str, int]:
        return enrichment_runtime.snapshot()

    app.state.candidate_enrichment_runtime = candidate_enrichment_runtime

    processing = bind_results(
        repo,
        work_queue,
        config,
        machine,
        publication.finish,
        publication.complete,
        schedule_candidate_enrichment,
        publication.terminal,
        dispatch.enqueue,
        dispatch.prepare_once,
        clock=_now,
        iso_parser=_iso_parser,
    )
    app.state.process_results_once = processing.process_once
    app.state.process_due_live_jobs_once = processing.process_due
    local_runtime = _local_worker(
        app,
        repo,
        flows,
        work_queue,
        machine,
        dispatch,
        processing,
        publication,
        local_analysis_worker_health_path,
    )
    result_runtime = ResultConsumerRuntime(
        consume_once=processing.consume,
        enrichment=enrichment_runtime,
        request_gate=policy.gate,
        enabled=local_runtime is None and config.environment != "test",
    )
    execute_analysis = bind_inline_analysis(
        repo,
        machine,
        publication.finish,
        publication.complete,
        schedule_candidate_enrichment,
        dispatch.apply_packet_limit,
        lambda job, allowlist: calculate(job, allowlist),
    )
    job_creation, job_reanalysis = analysis_jobs_routers(
        allowlist_snapshot=dispatch.allowlist,
        begin_live_capture=dispatch.admitted_capture,
        config=config,
        default_detector_weights=dispatch.default_weights,
        enqueue_analysis=dispatch.enqueue,
        enqueue_worker_job=dispatch.enqueue_worker,
        ensure_live_capture_bpf_compatible=lambda payload: ensure_live_capture_bpf_compatible(
            repo, payload
        ),
        execute_analysis=execute_analysis,
        machine=machine,
        payload_signature_snapshot=dispatch.signatures,
        repo=repo,
        reserve_analysis=lambda job: publication.reserve(dispatch.prepare_admission(job)),
        work_queue=work_queue,
        job_projector=_job_projector,
        clock=_now,
        request_actor=request_actor,
        build_job=lambda *args, **kwargs: build_job(*args, **kwargs),
        parse_pcap=lambda *args, **kwargs: parse_pcap(*args, **kwargs),
    )
    app.include_router(job_creation)
    app.include_router(
        ai_runs_router(
            repo,
            config,
            ai_service,
            ai_tasks,
            local_ai_worker_enabled,
            metrics.ai_latency,
            metrics.ai_failures,
            metrics.ai_depth,
            metrics.safe_ai,
            lambda: app.state.baseline_admission,
            gateway,
            metrics.ai_feedback,
            lambda: app.state.baseline_transport,
        )
    )
    app.include_router(job_flows_router(repo, config, timestamp=_timestamp))
    app.include_router(
        job_actions_router(
            repo, machine, publication.terminal, publication.finish, _job_projector, _timestamp
        )
    )
    app.include_router(job_reanalysis)
    _job_result_routes(app, repo, config)
    _candidate_routes(
        app,
        repo,
        policy,
        enrichment_runtime,
        enrich_candidate,
        candidate_action_lock,
        misp_export_lock,
        request_actor,
    )
    app.include_router(
        pcap_exports_router(
            config=config,
            clock=_now,
            export_owner_visible=export_owner_visible,
            finish_export=finish_export,
            increment_pcap_export_bytes=metrics.count_bytes,
            increment_pcap_export_packets=metrics.count_packets,
            observe_pcap_export_stage=metrics.observe_stage,
            pcap_export_executor=pcap_export_executor,
            pcap_export_queue=pcap_export_queue,
            pcap_export_slots=pcap_export_slots,
            repo=repo,
            request_actor=request_actor,
        )
    )
    retention_lifecycle = _accounts(
        app,
        config,
        effective_auth_store,
        auth_store is None,
        authenticator,
        ai_service,
        investigation_service,
        job_investigation_service,
        pcap_export_queue,
    )
    app.state.lifecycle = ControllerLifecycle(
        results=result_runtime,
        dashboard=dashboard,
        http_audit=app.state.http_audit,
        baseline=app.state.baseline_transport,
        retention=retention_lifecycle,
        local_ai=local_ai_runtime,
        investigation=investigation_lifecycle,
        local_analysis=local_runtime,
    )
    return app


app = create_app()
