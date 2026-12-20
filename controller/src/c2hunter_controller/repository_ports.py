"""Storage capabilities, each declared once and composed at the consuming boundary."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from contextlib import AbstractContextManager
from datetime import datetime
from typing import Any, Protocol, Self

from .job_history import HistoryQuery


class WorkerLifecycle(Protocol):
    def for_background_worker(self) -> Self: ...
    def close(self) -> None: ...


class RepositoryLifecycle(WorkerLifecycle, Protocol):
    def ready(self) -> bool: ...


class ExportQueueOperations(Protocol):
    def count_pcap_export_jobs_by_status(self) -> dict[str, int]: ...
    def enqueue_pcap_export_job(
        self, job: dict[str, Any], *, capacity: int, per_principal_limit: int
    ) -> tuple[dict[str, Any], bool]: ...
    def get_pcap_export_job(self, export_id: str) -> dict[str, Any] | None: ...
    def find_pcap_export_job(
        self, principal_scope: str, idempotency_key: str, request_fingerprint: str
    ) -> dict[str, Any] | None: ...
    def claim_pcap_export_job(
        self, *, now: datetime | None = None, lease_seconds: int = 120
    ) -> dict[str, Any] | None: ...
    def heartbeat_pcap_export_job(
        self, export_id: str, *, attempt: int, lease_token: str, lease_seconds: int
    ) -> bool: ...
    def progress_pcap_export_job(
        self,
        export_id: str,
        *,
        attempt: int,
        lease_token: str,
        progress: dict[str, Any],
    ) -> bool: ...
    def complete_pcap_export_job(
        self,
        export_id: str,
        *,
        attempt: int,
        lease_token: str,
        artifact: dict[str, Any],
    ) -> bool: ...
    def retry_pcap_export_job(
        self,
        export_id: str,
        *,
        attempt: int,
        lease_token: str,
        transient: bool,
        error_code: str,
        error: str,
        retry_base_seconds: int = 5,
    ) -> bool: ...
    def cancel_pcap_export_job(
        self, export_id: str, *, reason: str | None = None
    ) -> dict[str, Any]: ...
    def recover_pcap_export_jobs(self, *, now: datetime | None = None) -> int: ...
    def validate_pcap_export_source(self, job: dict[str, Any]) -> bool: ...
    def compensate_pcap_export_artifact(
        self,
        export_id: str,
        *,
        attempt: int,
        lease_token: str,
        artifact: dict[str, Any],
    ) -> None: ...
    def cleanup_pcap_export_orphans(
        self, *, now: datetime, max_age_seconds: int, limit: int
    ) -> list[str]: ...
    def retain_pcap_export_jobs(
        self,
        *,
        now: datetime,
        max_age_seconds: int,
        max_count: int,
        max_artifact_bytes: int,
    ) -> list[str]: ...


class ExportActivity(Protocol):
    def has_active_pcap_exports(self, job_id: str) -> bool: ...


class ExportQueueStore(ExportActivity, ExportQueueOperations, Protocol):
    def snapshot_pcap_export_source(
        self,
        job_id: str,
        canonical_request: dict[str, Any],
        effective_limits: dict[str, int],
    ) -> dict[str, Any] | None: ...
    def validate_pcap_export_admission(self, job: dict[str, Any]) -> bool: ...


class SensorInventory(Protocol):
    def list_sensors(self) -> list[dict[str, Any]]: ...


class SensorGroups(Protocol):
    def get_sensor(self, sensor_id: str) -> dict[str, Any] | None: ...
    def create_group(self, group: dict[str, Any]) -> dict[str, Any]: ...
    def list_groups(self) -> list[dict[str, Any]]: ...


class SensorStore(SensorInventory, SensorGroups, Protocol):
    def upsert_sensor(self, sensor: dict[str, Any]) -> dict[str, Any]: ...
    def update_sensor_heartbeat(
        self,
        sensor_id: str,
        fields: dict[str, Any],
        *,
        clock_skew_threshold_seconds: float | None = None,
        heartbeat_timeout_seconds: float | None = None,
    ) -> dict[str, Any] | None: ...
    def create_enrollment(self, enrollment: dict[str, Any]) -> dict[str, Any]: ...
    def get_enrollment(self, enrollment_id: str) -> dict[str, Any] | None: ...
    def list_enrollments(self) -> list[dict[str, Any]]: ...
    def save_enrollment(self, enrollment: dict[str, Any]) -> dict[str, Any]: ...
    def claim_enrollment(
        self, token_hash: str, now: datetime
    ) -> tuple[dict[str, Any] | None, str]: ...
    def save_sensor_credential(self, credential: dict[str, Any]) -> dict[str, Any]: ...
    def get_sensor_credential(self, sensor_id: str) -> dict[str, Any] | None: ...
    def update_sensor_configuration(
        self, sensor_id: str, expected_version: int, configuration: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, str]: ...


class HistoryReader(Protocol):
    def query_job_page(self, query: HistoryQuery) -> dict[str, Any]: ...


class JobInventory(Protocol):
    def list_jobs(self) -> list[dict[str, Any]]: ...


class JobSummary(Protocol):
    def get_job_summary(self, job_id: str) -> dict[str, Any] | None: ...


class JobReader(Protocol):
    def get_job(self, job_id: str) -> dict[str, Any] | None: ...


class JobMetadataWriter(Protocol):
    def save_job_metadata(self, job: dict[str, Any]) -> dict[str, Any]: ...


class JobSummaries(Protocol):
    def get_job_summaries(self, job_ids: list[str]) -> dict[str, dict[str, Any]]: ...


class ActiveCaptures(Protocol):
    def list_active_live_jobs(self) -> list[dict[str, Any]]: ...


class JobDeletion(Protocol):
    def delete_job(self, job_id: str) -> bool: ...


class JobStore(
    ActiveCaptures,
    JobDeletion,
    HistoryReader,
    JobInventory,
    JobSummary,
    JobReader,
    JobMetadataWriter,
    JobSummaries,
    Protocol,
):
    def create_job(
        self, job: dict[str, Any], *, before_create: Callable[[], object] | None = None
    ) -> tuple[dict[str, Any], bool]: ...
    def save_job(self, job: dict[str, Any]) -> dict[str, Any]: ...
    def transition_job_terminal(self, job: dict[str, Any]) -> bool: ...
    def complete_job_with_candidates(
        self, job: dict[str, Any], candidates: list[dict[str, Any]]
    ) -> bool: ...
    def mark_analysis_started(
        self,
        job_id: str,
        occurred_at: str,
        *,
        attempt: int | None = None,
        lease_token: str | None = None,
    ) -> bool: ...
    def get_job_by_idempotency(self, key: str) -> dict[str, Any] | None: ...
    def delete_retained_source(self, job_id: str) -> bool: ...


class CandidateInventory(Protocol):
    def list_candidate_sets(self) -> dict[str, list[dict[str, Any]]]: ...


class CandidateLookup(Protocol):
    def get_candidate(self, candidate_id: str) -> tuple[str, dict[str, Any]] | None: ...


class CandidateReplacement(Protocol):
    def save_candidates(self, job_id: str, candidates: list[dict[str, Any]]) -> None: ...


class CandidateQueries(Protocol):
    def query_candidates(
        self,
        *,
        minimum_score: int = 0,
        severity: str | None = None,
        include_suppressed: bool = False,
    ) -> list[tuple[str, dict[str, Any]]]: ...
    def query_candidate_page(
        self,
        *,
        minimum_score: int,
        severity: str | None,
        include_suppressed: bool,
        sort: str,
        page: int,
        page_size: int,
    ) -> tuple[list[tuple[str, dict[str, Any]]], int]: ...


class JobCandidateReader(Protocol):
    def get_candidates(self, job_id: str) -> list[dict[str, Any]]: ...


class CandidateResultStore(
    JobCandidateReader,
    CandidateInventory,
    CandidateLookup,
    CandidateReplacement,
    CandidateQueries,
    Protocol,
):
    def query_candidate_refs(
        self,
        *,
        minimum_score: int,
        severity: str | None,
        include_suppressed: bool,
    ) -> list[tuple[str, bool]]: ...


class WorkflowReader(Protocol):
    def list_candidate_decisions(self, candidate_id: str | None = None) -> list[dict[str, Any]]: ...
    def list_candidate_actions(self, candidate_id: str | None = None) -> list[dict[str, Any]]: ...
    def list_candidate_ti_lookups(
        self, candidate_id: str | None = None
    ) -> list[dict[str, Any]]: ...
    def list_candidate_misp_actions(
        self, candidate_id: str | None = None
    ) -> list[dict[str, Any]]: ...


class CandidateHistories(Protocol):
    def list_candidate_workflow_records(
        self, candidate_ids: list[str]
    ) -> dict[str, list[dict[str, Any]]]: ...
    def candidate_workflow_counts(
        self,
        *,
        minimum_score: int,
        severity: str | None,
        include_suppressed: bool,
    ) -> dict[str, int]: ...


class CandidateDecisions(Protocol):
    def save_candidate_action(self, action: dict[str, Any]) -> dict[str, Any]: ...
    def save_candidate_decision(self, decision: dict[str, Any]) -> dict[str, Any]: ...


class CandidateChanges(Protocol):
    def update_candidate(
        self, candidate_id: str, updates: dict[str, Any]
    ) -> dict[str, Any] | None: ...
    def delete_candidate(self, candidate_id: str) -> bool: ...
    def save_candidate_misp_action(self, action: dict[str, Any]) -> dict[str, Any]: ...


class CandidateWorkflowStore(
    WorkflowReader, CandidateHistories, CandidateDecisions, CandidateChanges, Protocol
):
    def save_candidate_ti_lookup(self, lookup: dict[str, Any]) -> dict[str, Any]: ...
    def claim_candidate_misp_action(self, action: dict[str, Any]) -> bool: ...


class IntegrationSettingsStore(Protocol):
    def get_integration_settings(self) -> dict[str, Any] | None: ...
    def save_integration_settings(
        self, settings: dict[str, Any], expected_version: int
    ) -> tuple[dict[str, Any] | None, str]: ...


class AIRunReader(Protocol):
    def get_ai_run(self, run_id: str) -> dict[str, Any] | None: ...


class AuditWriter(Protocol):
    def append_audit_event(self, kind: str, object_id: str, data: dict[str, Any]) -> None: ...


class FlowLabelStore(Protocol):
    def save_flow_label(self, label: dict[str, Any]) -> dict[str, Any]: ...
    def list_flow_labels(self, job_id: str | None = None) -> list[dict[str, Any]]: ...


class SignatureStore(Protocol):
    def save_payload_signature(self, signature: dict[str, Any]) -> dict[str, Any]: ...
    def get_payload_signature(self, signature_id: str) -> dict[str, Any] | None: ...
    def list_payload_signatures(self) -> list[dict[str, Any]]: ...
    def delete_payload_signature(self, signature_id: str) -> bool: ...


class AllowlistStore(Protocol):
    def save_allowlist(self, entry: dict[str, Any]) -> dict[str, Any]: ...
    def list_allowlist(self) -> list[dict[str, Any]]: ...
    def delete_allowlist(self, entry_id: str) -> bool: ...


class DetectorPresetStore(Protocol):
    def save_detector_weight_preset(self, preset: dict[str, Any]) -> dict[str, Any]: ...
    def update_detector_weight_preset(
        self, preset_id: str, updates: dict[str, Any], *, set_as_default: bool = False
    ) -> dict[str, Any] | None: ...
    def get_detector_weight_preset(self, preset_id: str) -> dict[str, Any] | None: ...
    def list_detector_weight_presets(self) -> list[dict[str, Any]]: ...
    def delete_detector_weight_preset(self, preset_id: str) -> bool: ...
    def set_default_detector_weight_preset(self, preset_id: str) -> dict[str, Any] | None: ...


class ArtifactWriter(Protocol):
    def save_export(self, export: dict[str, Any], content: bytes) -> dict[str, Any] | None: ...
    def save_export_stream(
        self, export: dict[str, Any], chunks: Iterable[bytes], *, size_hint: int
    ) -> dict[str, Any] | None: ...


class ExportArtifactStore(ArtifactWriter, Protocol):
    def get_export(self, export_id: str) -> tuple[dict[str, Any], bytes] | None: ...
    def get_export_metadata(self, export_id: str) -> dict[str, Any] | None: ...
    def open_export_stream(
        self, export_id: str
    ) -> tuple[dict[str, Any], AbstractContextManager[Iterator[bytes]]] | None: ...


class DashboardQueries(Protocol):
    def query_dashboard(self, generated_at: datetime) -> dict[str, Any]: ...


class DashboardReader(SensorInventory, DashboardQueries, Protocol): ...


class AllowlistOperations(
    AllowlistStore,
    JobReader,
    JobSummary,
    JobMetadataWriter,
    CandidateInventory,
    CandidateReplacement,
    Protocol,
): ...


class CandidateDetailReader(CandidateLookup, JobSummary, WorkflowReader, Protocol): ...


class LocalAnalysisReader(JobInventory, JobReader, JobSummary, Protocol): ...


class CandidateListReader(CandidateQueries, JobSummaries, CandidateHistories, Protocol): ...


class CandidateBulkOperations(CandidateDetailReader, CandidateDecisions, Protocol): ...


class CandidateOperations(CandidateBulkOperations, CandidateChanges, JobReader, Protocol): ...


class EnrichmentStore(CandidateWorkflowStore, WorkerLifecycle, Protocol): ...
