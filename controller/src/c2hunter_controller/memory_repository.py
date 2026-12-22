"""In-memory job, queue and capture state under a single repository lock."""

from __future__ import annotations

import hashlib
import threading
from collections import OrderedDict
from collections.abc import Callable
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

from c2hunter_analysis.pcap_index import (
    PCAP_OFFSET_INDEX_PARSER_CONTRACT_VERSION,
    PCAP_OFFSET_INDEX_SCHEMA_VERSION,
    StructuralInterfaceEntry,
    StructuralPacketEntry,
)
from c2hunter_analysis.pcap_postings import (
    PCAP_FILTER_CONTRACT_VERSION,
    PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION,
    PCAP_POSTING_INDEX_SCHEMA_VERSION,
    PostingChunk,
)

from . import historical_generation as baseline_values
from . import job_history
from ._capture_policy import (
    _AI_TERMINAL_STATUSES,
    _JOB_TERMINAL_STATUSES,
    _bytes_source,
    _claim_pcap_preparation_metadata,
    _exhaust_pcap_preparation_metadata,
    _job_matches_structural_binding,
    _live_segment_matches_structural_binding,
    _owns_pcap_preparation,
    _pcap_export_admission_matches,
    _pcap_export_snapshot,
)
from ._job_lifecycle import terminal_metadata
from .capture_source import CaptureSource
from .pcap_attack_guidance_schema import project_job_guidance, validate_job_guidance
from .pcap_export_store import RepositoryQueueStore
from .pcap_indexed_export import (
    CaptureByteRange,
    CaptureRangeMissing,
    CaptureRangeShortRead,
    CaptureRangeVersionDrift,
)
from .pcap_offset_index import (
    CaptureSourceVersion,
    IndexAvailability,
    SourceIndexBinding,
    StructuralIndexIdentityLookup,
    StructuralIndexLookup,
    StructuralIndexSnapshot,
    structural_index_digest,
    structural_index_identity,
    structural_index_identity_availability,
    validate_structural_index,
)
from .pcap_offset_index_queue import (
    LiveIndexTask,
    eligible_live_segment,
)
from .pcap_posting_index import (
    PostingIndexSnapshot,
)
from .pcap_posting_index_queue import (
    PostingIndexIntent,
    PostingIndexIntentStatus,
    PostingIndexTask,
    PostingIndexTaskSpec,
    PostingIndexTaskStatus,
    PostingSourceKind,
    is_posting_source_kind,
)
from .snapshot_dispatch import index_memory


class MemoryJobStorage:
    _baseline_scopes: dict[str, baseline_values.ScopeView]
    _baseline_generations: dict[tuple[str, str], tuple[Any, ...]]
    _baseline_operations: dict[tuple[str, str], tuple[Any, ...]]

    def __init__(self, *, _lease_clock: Callable[[], datetime] | None = None) -> None:
        self._lease_clock = _lease_clock or (lambda: datetime.now(UTC))
        self.sensors: dict[str, dict[str, Any]] = {}
        self.groups: dict[str, dict[str, Any]] = {}
        self._baseline_generations = {}
        self._baseline_scopes = {}
        self._baseline_operations = {}
        self.jobs: dict[str, dict[str, Any]] = {}
        self._pending_dispatch: OrderedDict[str, None] = OrderedDict()
        self._capture_delivery: dict[str, dict[str, dict[str, Any]]] = {}
        self._manual_reviews: dict[str, str] = {}
        self.idempotency_keys: dict[str, str] = {}
        self.candidates: dict[str, list[dict[str, Any]]] = {}
        self.ai_runs: dict[str, dict[str, Any]] = {}
        self._historical_admissions: dict[str, dict[str, Any]] = {}
        self.ai_run_idempotency_keys: dict[tuple[str, str], str] = {}
        self.ai_assessments: dict[str, dict[str, Any]] = {}
        self.ai_artifacts: dict[str, dict[str, Any]] = {}
        self.ai_feedback: dict[str, dict[str, Any]] = {}
        self.audit_events: list[dict[str, Any]] = []
        self.candidate_decisions: dict[str, dict[str, Any]] = {}
        self.candidate_actions: dict[str, dict[str, Any]] = {}
        self.candidate_ti_lookups: dict[str, dict[str, Any]] = {}
        self.candidate_misp_actions: dict[str, dict[str, Any]] = {}
        self.integration_settings: dict[str, Any] | None = None
        self.job_captures: dict[str, bytes] = {}
        self.capture_source_versions: dict[str, CaptureSourceVersion] = {}
        self.flow_labels: dict[str, dict[str, Any]] = {}
        self.payload_signatures: dict[str, dict[str, Any]] = {}
        self.allowlist: dict[str, dict[str, Any]] = {}
        self.detector_weight_presets: dict[str, dict[str, Any]] = {}
        self.exports: dict[str, dict[str, Any]] = {}
        self.export_content: dict[str, bytes] = {}
        self.pcap_export_jobs: dict[str, dict[str, Any]] = {}
        self.live_segment_index_tasks: dict[str, LiveIndexTask] = {}
        self.sensor_pcaps: dict[str, dict[str, Any]] = {}
        self.sensor_pcap_content: dict[str, bytes] = {}
        self.enrollments: dict[str, dict[str, Any]] = {}
        self.sensor_credentials: dict[str, dict[str, Any]] = {}
        self.structural_index_staging: dict[
            str, tuple[SourceIndexBinding, datetime, list[StructuralPacketEntry]]
        ] = {}
        self.structural_index_generations: dict[str, StructuralIndexSnapshot] = {}
        self.structural_index_owners: dict[object, str] = {}
        self.posting_index_intents: dict[tuple[str, str], PostingIndexIntent] = {}
        self.posting_index_tasks: dict[tuple[str, str], PostingIndexTask] = {}
        self.posting_index_staging: dict[
            str, tuple[PostingIndexSnapshot, int, str, str | None, list[PostingChunk]]
        ] = {}
        self.posting_index_generations: dict[str, PostingIndexSnapshot] = {}
        self.posting_index_owners: dict[tuple[str, str, str], str] = {}
        self._lock = threading.RLock()

    def _posting_now(self) -> datetime:
        return self._lease_clock()

    def ready(self) -> bool:
        return True

    def close(self) -> None:
        return None

    def snapshot_pcap_export_source(
        self,
        job_id: str,
        canonical_request: dict[str, Any],
        effective_limits: dict[str, int],
    ) -> dict[str, Any] | None:
        with self._lock:
            return _pcap_export_snapshot(self, job_id, canonical_request, effective_limits)

    def validate_pcap_export_admission(self, job: dict[str, Any]) -> bool:
        with self._lock:
            return _pcap_export_admission_matches(self, job)

    def _pcap_store(self) -> RepositoryQueueStore:
        return RepositoryQueueStore(self)

    def enqueue_pcap_export_job(
        self, job: dict[str, Any], *, capacity: int, per_principal_limit: int
    ) -> tuple[dict[str, Any], bool]:
        return self._pcap_store().enqueue(
            job, capacity=capacity, per_principal_limit=per_principal_limit
        )

    def get_pcap_export_job(self, export_id: str) -> dict[str, Any] | None:
        return self._pcap_store().get(export_id)

    def find_pcap_export_job(
        self, principal_scope: str, idempotency_key: str, request_fingerprint: str
    ) -> dict[str, Any] | None:
        with self._lock:
            found = next(
                (
                    deepcopy(job)
                    for job in self.pcap_export_jobs.values()
                    if job.get("principal_scope") == principal_scope
                    and job.get("idempotency_key") == idempotency_key
                ),
                None,
            )
        if found is not None and found.get("request_fingerprint") != request_fingerprint:
            raise ValueError("idempotency_conflict")
        return found

    def count_pcap_export_jobs_by_status(self) -> dict[str, int]:
        with self._lock:
            return {
                status: sum(job.get("status") == status for job in self.pcap_export_jobs.values())
                for status in ("QUEUED", "RUNNING")
            }

    def claim_pcap_export_job(
        self, *, now: datetime | None = None, lease_seconds: int = 120
    ) -> dict[str, Any] | None:
        return self._pcap_store().claim(now=now, lease_seconds=lease_seconds)

    def heartbeat_pcap_export_job(
        self, export_id: str, *, attempt: int, lease_token: str, lease_seconds: int
    ) -> bool:
        return self._pcap_store().heartbeat(
            export_id, attempt=attempt, lease_token=lease_token, lease_seconds=lease_seconds
        )

    def progress_pcap_export_job(
        self,
        export_id: str,
        *,
        attempt: int,
        lease_token: str,
        progress: dict[str, Any],
    ) -> bool:
        return self._pcap_store().progress(
            export_id, attempt=attempt, lease_token=lease_token, progress=progress
        )

    def complete_pcap_export_job(
        self,
        export_id: str,
        *,
        attempt: int,
        lease_token: str,
        artifact: dict[str, Any],
    ) -> bool:
        return self._pcap_store().complete(
            export_id, attempt=attempt, lease_token=lease_token, artifact=artifact
        )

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
    ) -> bool:
        return self._pcap_store().retry_or_fail(
            export_id,
            attempt=attempt,
            lease_token=lease_token,
            transient=transient,
            error_code=error_code,
            error=error,
            retry_base_seconds=retry_base_seconds,
        )

    def cancel_pcap_export_job(
        self, export_id: str, *, reason: str | None = None
    ) -> dict[str, Any]:
        return self._pcap_store().cancel(export_id, reason=reason)

    def recover_pcap_export_jobs(self, *, now: datetime | None = None) -> int:
        return self._pcap_store().recover_expired(now=now)

    def has_active_pcap_exports(self, job_id: str) -> bool:
        with self._lock:
            return any(
                job_id
                in set(
                    item.get("provenance_job_ids")
                    or [item.get("job_id"), item.get("source_job_id")]
                )
                and item.get("status") in {"QUEUED", "RUNNING"}
                for item in self.pcap_export_jobs.values()
            )

    def validate_pcap_export_source(self, job: dict[str, Any]) -> bool:
        if "canonical_request" not in job:
            return True
        snapshot = self.snapshot_pcap_export_source(
            str(job["job_id"]),
            dict(job.get("canonical_request", {})),
            dict(job.get("effective_limits", {})),
        )
        return bool(
            snapshot is not None
            and snapshot["source_generation"] == job.get("source_generation")
            and snapshot["source_manifest"] == job.get("source_manifest", [])
        )

    def compensate_pcap_export_artifact(
        self,
        export_id: str,
        *,
        attempt: int,
        lease_token: str,
        artifact: dict[str, Any],
    ) -> None:
        with self._lock:
            object_key = artifact.get("object_key")
            lifecycle = self.pcap_export_jobs.get(export_id)
            published_winner = bool(
                lifecycle is not None
                and lifecycle.get("status") == "COMPLETED"
                and int(lifecycle.get("attempt", 0)) == attempt
                and isinstance(artifact.get("sha256"), str)
                and isinstance(artifact.get("size_bytes"), int)
                and lifecycle.get("sha256") == artifact.get("sha256")
                and lifecycle.get("size_bytes") == artifact.get("size_bytes")
            )
            if published_winner or (
                object_key and lifecycle is not None and lifecycle.get("object_key") == object_key
            ):
                return
            metadata = self.exports.get(export_id)
            if metadata is None:
                return
            if (
                metadata.get("attempt") == attempt
                and metadata.get("lease_token") == lease_token
                and metadata.get("object_key") == artifact.get("object_key")
            ):
                self.exports.pop(export_id, None)
                self.export_content.pop(export_id, None)

    def cleanup_pcap_export_orphans(
        self, *, now: datetime, max_age_seconds: int, limit: int
    ) -> list[str]:
        cutoff = now - timedelta(seconds=max_age_seconds)
        with self._lock:
            referenced = {
                str(job.get("object_key"))
                for job in self.pcap_export_jobs.values()
                if job.get("object_key")
            }
            candidates = sorted(
                (
                    (str(metadata.get("created_at", "")), export_id, str(metadata["object_key"]))
                    for export_id, metadata in self.exports.items()
                    if metadata.get("published") is False
                    and metadata.get("object_key")
                    and str(metadata["object_key"]) not in referenced
                    and metadata.get("created_at")
                    and datetime.fromisoformat(str(metadata["created_at"])) <= cutoff
                )
            )[:limit]
            for _created_at, export_id, _object_key in candidates:
                self.exports.pop(export_id, None)
                self.export_content.pop(export_id, None)
            return [object_key for _created_at, _export_id, object_key in candidates]

    def retain_pcap_export_jobs(
        self,
        *,
        now: datetime,
        max_age_seconds: int,
        max_count: int,
        max_artifact_bytes: int,
    ) -> list[str]:
        return self._pcap_store().retain_terminal(
            now=now,
            max_age_seconds=max_age_seconds,
            max_count=max_count,
            max_artifact_bytes=max_artifact_bytes,
        )

    def create_job(
        self, job: dict[str, Any], *, before_create: Callable[[], object] | None = None
    ) -> tuple[dict[str, Any], bool]:
        validate_job_guidance(job)
        with self._lock:
            existing_id = self.idempotency_keys.get(job["idempotency_key"])
            if existing_id:
                return deepcopy(self.jobs[existing_id]), False
            if before_create is not None:
                before_create()
            stored, result = deepcopy(job), deepcopy(job)
            index_memory(self._pending_dispatch, stored)
            self.jobs[job["id"]] = stored
            self.idempotency_keys[job["idempotency_key"]] = job["id"]
            return result, True

    def save_job(self, job: dict[str, Any]) -> dict[str, Any]:
        validate_job_guidance(job)
        with self._lock:
            stored = deepcopy(job)
            existing = self.jobs.get(job["id"])
            if "flow_records" not in stored and existing is not None:
                stored["flow_records"] = deepcopy(existing.get("flow_records", []))
            if "payload_signatures" not in stored and existing is not None:
                stored["payload_signatures"] = deepcopy(existing.get("payload_signatures", []))
            # Finish both copies before making the replacement visible to the caller's ledger.
            result = deepcopy(job)
            index_memory(self._pending_dispatch, stored)
            self.jobs[job["id"]] = stored
            return result

    def save_job_metadata(self, job: dict[str, Any]) -> dict[str, Any]:
        validate_job_guidance(job)
        summary = {
            key: value
            for key, value in job.items()
            if key not in {"flow_records", "payload_signatures"}
        }
        return self.save_job(summary)

    def transition_job_terminal(self, job: dict[str, Any]) -> bool:
        validate_job_guidance(job)
        if job.get("status") not in _JOB_TERMINAL_STATUSES:
            raise ValueError("terminal transition requires a terminal target status")
        with self._lock:
            current = self.jobs.get(str(job["id"]))
            if current is None or current.get("status") in _JOB_TERMINAL_STATUSES:
                return False
            stored = deepcopy(terminal_metadata(job, current))
            stored["flow_records"] = deepcopy(current.get("flow_records", []))
            stored["payload_signatures"] = deepcopy(current.get("payload_signatures", []))
            self.jobs[str(job["id"])] = stored
            return True

    def mark_analysis_started(
        self,
        job_id: str,
        occurred_at: str,
        *,
        attempt: int | None = None,
        lease_token: str | None = None,
    ) -> bool:
        with self._lock:
            current = self.jobs.get(job_id)
            processing = current.get("processing") if current is not None else None
            if (
                current is None
                or current.get("status") != "ANALYZING"
                or not isinstance(processing, dict)
            ):
                return False
            phase = processing.get("phase")
            if phase == "ANALYSIS_CLAIMED" and (
                int(processing.get("attempt", -1)) != attempt
                or processing.get("lease_token") != lease_token
            ):
                return False
            if phase not in {"ANALYSIS_QUEUED", "ANALYSIS_CLAIMED"}:
                return False
            started_processing = {
                **processing,
                "phase": "ANALYSIS_RUNNING",
                "phase_started_at": occurred_at,
                "updated_at": occurred_at,
            }
            started_processing.pop("lease_token", None)
            started_processing.pop("lease_expires_at", None)
            current["processing"] = started_processing
            current["analysis_started_at"] = occurred_at
            current["updated_at"] = occurred_at
            return True

    def read_ddos_reference(self, job_id: str, dataset_id: str) -> dict[str, Any]:
        from .ddos_reference import ReferenceError, eligible, projected

        with self._lock:
            value = self.jobs.get(job_id)
            if value is None:
                raise ReferenceError("DDOS_REFERENCE_NOT_FOUND")
            eligible(value, job_id, dataset_id)
            result = projected(value.get("flow_records"))
            result["coverage_limited"] = True
            return result

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            value = self.jobs.get(job_id)
            return deepcopy(project_job_guidance(value)) if value else None

    def get_job_by_idempotency(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            job_id = self.idempotency_keys.get(key)
            return self.get_job_summary(job_id) if job_id is not None else None

    def get_job_summary(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            value = self.jobs.get(job_id)
            if value is None:
                return None
            return deepcopy(
                {
                    key: item
                    for key, item in project_job_guidance(value).items()
                    if key not in {"flow_records", "payload_signatures"}
                }
            )

    def get_job_summaries(self, job_ids: list[str]) -> dict[str, dict[str, Any]]:
        summaries: dict[str, dict[str, Any]] = {}
        for job_id in dict.fromkeys(job_ids):
            job_summary = self.get_job_summary(job_id)
            if job_summary is not None:
                summaries[job_id] = project_job_guidance(job_summary, compact=True)
        return summaries

    def query_job_page(self, query: job_history.HistoryQuery) -> dict[str, Any]:
        with self._lock:
            return job_history.memory_page(self.jobs, query)

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                deepcopy(
                    {
                        key: item
                        for key, item in project_job_guidance(job, compact=True).items()
                        if key not in {"flow_records", "payload_signatures"}
                    }
                )
                for job in self.jobs.values()
            ]

    def claim_pcap_preparation(
        self, *, now: datetime, lease_seconds: int, max_attempts: int = 3
    ) -> dict[str, Any] | None:
        del now
        with self._lock:
            authoritative_now = self._lease_clock()
            ordered = sorted(self.jobs.values(), key=lambda job: str(job["created_at"]))
            for job in ordered:
                exhausted = _exhaust_pcap_preparation_metadata(
                    job, now=authoritative_now, max_attempts=max_attempts
                )
                if exhausted is not None:
                    self.jobs[str(exhausted["id"])] = exhausted
                    continue
                claimed = _claim_pcap_preparation_metadata(
                    job,
                    now=authoritative_now,
                    lease_seconds=lease_seconds,
                    max_attempts=max_attempts,
                )
                if claimed is None:
                    continue
                self.jobs[str(claimed["id"])] = claimed
                return deepcopy(claimed)
        return None

    def renew_pcap_preparation(
        self, job_id: str, *, attempt: int, lease_token: str, lease_seconds: int
    ) -> bool:
        with self._lock:
            current = self.jobs.get(job_id)
            now = self._lease_clock()
            if current is None or not _owns_pcap_preparation(
                current,
                attempt=attempt,
                lease_token=lease_token,
                now=now,
                phases=frozenset({"PARSING", "ANALYSIS_ENQUEUE_PENDING"}),
            ):
                return False
            current["processing"]["lease_expires_at"] = (
                now + timedelta(seconds=lease_seconds)
            ).isoformat()
            current["processing"]["updated_at"] = now.isoformat()
            return True

    def publish_pcap_preparation(
        self,
        job: dict[str, Any],
        *,
        attempt: int,
        lease_token: str,
    ) -> bool:
        with self._lock:
            current = self.jobs.get(str(job["id"]))
            if current is None or not _owns_pcap_preparation(
                current, attempt=attempt, lease_token=lease_token, now=self._lease_clock()
            ):
                return False
            stored = deepcopy(job)
            stored_processing = dict(stored["processing"])
            current_processing = dict(current["processing"])
            stored_processing["lease_expires_at"] = current_processing["lease_expires_at"]
            stored_processing["lease_token"] = current_processing["lease_token"]
            stored["processing"] = stored_processing
            if "payload_signatures" not in stored:
                stored["payload_signatures"] = deepcopy(current.get("payload_signatures", []))
            self.jobs[str(job["id"])] = stored
            return True

    def complete_pcap_preparation(
        self, job: dict[str, Any], *, attempt: int, lease_token: str
    ) -> bool:
        with self._lock:
            current = self.jobs.get(str(job["id"]))
            if current is None or not _owns_pcap_preparation(
                current,
                attempt=attempt,
                lease_token=lease_token,
                now=self._lease_clock(),
                phases=frozenset({"ANALYSIS_ENQUEUE_PENDING"}),
            ):
                return False
            stored = deepcopy(job)
            stored["flow_records"] = deepcopy(current.get("flow_records", []))
            stored["payload_signatures"] = deepcopy(current.get("payload_signatures", []))
            self.jobs[str(job["id"])] = stored
            return True

    def fail_pcap_preparation(self, job: dict[str, Any], *, attempt: int, lease_token: str) -> bool:
        with self._lock:
            current = self.jobs.get(str(job["id"]))
            if current is None or not _owns_pcap_preparation(
                current, attempt=attempt, lease_token=lease_token, now=self._lease_clock()
            ):
                return False
            stored = deepcopy(job)
            stored["flow_records"] = deepcopy(current.get("flow_records", []))
            stored["payload_signatures"] = deepcopy(current.get("payload_signatures", []))
            self.jobs[str(job["id"])] = stored
            return True

    def list_active_live_jobs(self) -> list[dict[str, Any]]:
        return [
            deepcopy(
                {
                    key: item
                    for key, item in job.items()
                    if key not in {"flow_records", "payload_signatures"}
                }
            )
            for job in self.jobs.values()
            if job.get("mode") == "LIVE" and job.get("status") in {"CAPTURING", "UPLOADING"}
        ]

    def _active_analysis_for_job(self, job_id: str) -> bool:
        return any(
            run.get("analysis_job_id") == job_id and run.get("status") not in _AI_TERMINAL_STATUSES
            for run in self.ai_runs.values()
        )

    def delete_job(self, job_id: str) -> bool:
        with self._lock:
            lifecycle_jobs = getattr(self, "pcap_export_jobs", {})
            if any(
                job_id
                in set(
                    export.get("provenance_job_ids")
                    or [export.get("job_id"), export.get("source_job_id")]
                )
                and export.get("status") in {"QUEUED", "RUNNING"}
                for export in lifecycle_jobs.values()
            ):
                return False
            if self._active_analysis_for_job(job_id):
                return False
            job = self.jobs.pop(job_id, None)
            if job is None:
                return False
            self._manual_reviews.pop(job_id, None)
            run_ids = {
                run_id
                for run_id, run in self.ai_runs.items()
                if run.get("analysis_job_id") == job_id
            }
            assessment_ids = {
                assessment_id
                for assessment_id, assessment in self.ai_assessments.items()
                if assessment.get("ai_run_id") in run_ids
            }
            for feedback_id in [
                feedback_id
                for feedback_id, feedback in self.ai_feedback.items()
                if feedback.get("assessment_id") in assessment_ids
            ]:
                self.ai_feedback.pop(feedback_id, None)
            for artifact_id in [
                artifact_id
                for artifact_id, artifact in self.ai_artifacts.items()
                if artifact.get("assessment_id") in assessment_ids
            ]:
                self.ai_artifacts.pop(artifact_id, None)
            for assessment_id in assessment_ids:
                self.ai_assessments.pop(assessment_id, None)
            for run_id in run_ids:
                self.ai_runs.pop(run_id, None)
                self._historical_admissions.pop(run_id, None)
            for key, run_id in list(self.ai_run_idempotency_keys.items()):
                if run_id in run_ids:
                    self.ai_run_idempotency_keys.pop(key, None)
            if job.get("idempotency_key") is not None:
                self.idempotency_keys.pop(str(job["idempotency_key"]), None)
            self.candidates.pop(job_id, None)
            self.job_captures.pop(job_id, None)
            self.capture_source_versions.pop(job_id, None)
            self._delete_posting_indexes_for_source("PCAP_UPLOAD", job_id)
            self.delete_structural_indexes_for_source(job_id)
            export_ids = [
                export_id
                for export_id, metadata in self.exports.items()
                if metadata.get("job_id") == job_id
            ]
            for export_id in export_ids:
                self.exports.pop(export_id, None)
                self.export_content.pop(export_id, None)
            for export_id in [
                export_id
                for export_id, export in lifecycle_jobs.items()
                if export.get("job_id") == job_id
            ]:
                lifecycle_jobs.pop(export_id, None)
            self._delete_live_sources_locked(job_id)
            return True

    def _delete_live_sources_locked(self, job_id: str) -> None:
        self._capture_delivery.pop(job_id, None)
        live_segment_ids = [
            segment_id
            for segment_id, segment in self.sensor_pcaps.items()
            if segment.get("analysis_job_id") == job_id
        ]
        for segment_id in live_segment_ids:
            self.sensor_pcaps.pop(segment_id, None)
            self.sensor_pcap_content.pop(segment_id, None)
            self.live_segment_index_tasks.pop(segment_id, None)
            self.capture_source_versions.pop(f"LIVE_SEGMENT:{segment_id}", None)
            self._delete_posting_indexes_for_source("LIVE_SEGMENT", segment_id)
            self.delete_structural_indexes_for_source(segment_id, source_kind="LIVE_SEGMENT")

    def delete_retained_source(self, job_id: str) -> bool:
        """Retention seam: metadata/index deletion shares the canonical job transaction."""
        return self.delete_job(job_id)

    def save_job_capture(self, job_id: str, content: bytes) -> None:
        with self._lock:
            snapshot = bytes(content)
            digest = hashlib.sha256(snapshot).hexdigest()
            self.job_captures[job_id] = snapshot
            self.capture_source_versions[job_id] = CaptureSourceVersion(
                "PCAP_UPLOAD",
                job_id,
                f"captures/{job_id}.pcap",
                f"sha256:{digest}",
                len(snapshot),
                digest,
            )

    def publish_job_capture(self, job: dict[str, Any], content: bytes) -> dict[str, Any] | None:
        with self._lock:
            job_id = str(job["id"])
            current = self.jobs.get(job_id)
            processing = current.get("processing") if current is not None else None
            source = current.get("source") if current is not None else None
            if (
                current is None
                or not isinstance(processing, dict)
                or (
                    (current.get("status"), processing.get("phase"))
                    not in {("CREATED", "UPLOAD_PENDING"), ("UPLOADING", "UPLOADING")}
                )
                or not isinstance(source, dict)
                or source.get("packet_bytes_retained") is True
            ):
                return None
            snapshot = bytes(content)
            digest = hashlib.sha256(snapshot).hexdigest()
            published_source = job.get("source")
            if (
                not isinstance(published_source, dict)
                or published_source.get("packet_bytes_retained") is not True
                or published_source.get("size_bytes") != len(snapshot)
                or published_source.get("sha256") != digest
            ):
                raise ValueError("published capture metadata does not match content")
            self.job_captures[job_id] = snapshot
            self.capture_source_versions[job_id] = CaptureSourceVersion(
                "PCAP_UPLOAD",
                job_id,
                f"captures/{job_id}.pcap",
                f"sha256:{digest}",
                len(snapshot),
                digest,
            )
            stored = deepcopy(job)
            stored["flow_records"] = deepcopy(current.get("flow_records", []))
            stored["payload_signatures"] = deepcopy(current.get("payload_signatures", []))
            self.jobs[job_id] = stored
            return deepcopy(stored)

    def get_capture_source_version(self, job_id: str) -> CaptureSourceVersion | None:
        with self._lock:
            return self.capture_source_versions.get(job_id)

    def read_capture_range(
        self, source: CaptureSourceVersion, byte_range: CaptureByteRange
    ) -> bytes:
        byte_range.validate_for_source(source)
        key = (
            source.source_id
            if source.source_kind == "PCAP_UPLOAD"
            else f"LIVE_SEGMENT:{source.source_id}"
        )
        with self._lock:
            current = self.capture_source_versions.get(key)
            if current is None:
                raise CaptureRangeMissing("capture source row is missing")
            if current != source:
                raise CaptureRangeVersionDrift("capture source version changed")
            content = (
                self.job_captures.get(source.source_id)
                if source.source_kind == "PCAP_UPLOAD"
                else self.sensor_pcap_content.get(source.source_id)
            )
            if content is None:
                raise CaptureRangeMissing("capture object is missing")
            start = byte_range.offset
            result = bytes(content[start : start + byte_range.length])
        with self._lock:
            current = self.capture_source_versions.get(key)
            if current is None:
                raise CaptureRangeMissing("capture source disappeared during range read")
            if current != source:
                raise CaptureRangeVersionDrift("capture source changed during range read")
        if len(result) != byte_range.length:
            raise CaptureRangeShortRead("capture range returned fewer bytes than requested")
        return result

    def open_job_capture(self, job_id: str) -> CaptureSource | None:
        with self._lock:
            content = self.job_captures.get(job_id)
            return _bytes_source(content) if content is not None else None

    def get_job_capture(self, job_id: str) -> bytes | None:
        source = self.open_job_capture(job_id)
        if source is None:
            return None
        with source:
            return b"".join(source.iter_chunks())

    def begin_structural_index(
        self, build_id: str, binding: SourceIndexBinding, created_at: datetime
    ) -> None:
        with self._lock:
            if build_id in self.structural_index_staging:
                raise ValueError("structural index build already exists")
            self.structural_index_staging[build_id] = (binding, created_at, [])

    def stage_structural_index_packets(
        self, build_id: str, packets: tuple[StructuralPacketEntry, ...]
    ) -> None:
        with self._lock:
            binding, created_at, stored = self.structural_index_staging[build_id]
            if packets and packets[0].packet_index != len(stored):
                raise ValueError("structural packet rows are not contiguous")
            stored.extend(packets)
            self.structural_index_staging[build_id] = (binding, created_at, stored)

    def publish_structural_index(
        self,
        build_id: str,
        binding: SourceIndexBinding,
        interfaces: tuple[StructuralInterfaceEntry, ...],
        packet_count: int,
        *,
        request_postings: bool = False,
        posting_schema_version: int = PCAP_POSTING_INDEX_SCHEMA_VERSION,
        posting_parser_contract_version: int = PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION,
        filter_contract_version: int = PCAP_FILTER_CONTRACT_VERSION,
    ) -> bool:
        with self._lock:
            staged = self.structural_index_staging.get(build_id)
            source_version = self.capture_source_versions.get(binding.source_id)
            expected_version = CaptureSourceVersion(
                binding.source_kind,
                binding.source_id,
                source_version.object_key if source_version is not None else "",
                binding.source_version_id,
                binding.source_size_bytes,
                binding.source_sha256,
            )
            if (
                staged is None
                or staged[0] != binding
                or len(staged[2]) != packet_count
                or not _job_matches_structural_binding(self.jobs.get(binding.source_id), binding)
                or source_version != expected_version
            ):
                return False
            snapshot = StructuralIndexSnapshot(
                build_id,
                binding,
                staged[1],
                structural_index_digest(binding, interfaces, staged[2]),
                interfaces,
                tuple(staged[2]),
            )
            if not validate_structural_index(snapshot):
                return False
            owner_key = (binding.source_kind, binding.source_id)
            previous = self.structural_index_owners.get(owner_key)
            if (
                previous is not None
                and previous != build_id
                and any(
                    task.spec.source_kind == binding.source_kind
                    and task.spec.source_id == binding.source_id
                    and task.spec.parent_structural_build_id == previous
                    and task.status
                    in {
                        PostingIndexTaskStatus.QUEUED,
                        PostingIndexTaskStatus.RUNNING,
                    }
                    for task in self.posting_index_tasks.values()
                )
            ):
                return False
            posting_intent = None
            if request_postings:
                spec = replace(
                    PostingIndexTaskSpec.from_binding(expected_version, snapshot),
                    posting_schema_version=posting_schema_version,
                    posting_parser_contract_version=posting_parser_contract_version,
                    filter_contract_version=filter_contract_version,
                )
                current = self.posting_index_intents.get(owner_key)
                if current is None or current.spec.identity != spec.identity:
                    requested_at = self._posting_now()
                    posting_intent = PostingIndexIntent(
                        spec,
                        PostingIndexIntentStatus.PENDING,
                        requested_at,
                        requested_at,
                    )
            if previous is not None and previous != build_id:
                lifecycle = (
                    self.posting_index_tasks.copy(),
                    self.posting_index_intents.copy(),
                    self.posting_index_staging.copy(),
                    self.posting_index_generations.copy(),
                    self.posting_index_owners.copy(),
                )
                try:
                    self._delete_posting_indexes_for_source(
                        binding.source_kind,
                        binding.source_id,
                        parent_structural_build_id=previous,
                    )
                    if posting_intent is not None:
                        self.posting_index_intents[owner_key] = posting_intent
                except Exception:
                    (
                        self.posting_index_tasks,
                        self.posting_index_intents,
                        self.posting_index_staging,
                        self.posting_index_generations,
                        self.posting_index_owners,
                    ) = lifecycle
                    raise
            elif posting_intent is not None:
                # Install the marker before publishing READY ownership. A failing
                # mapping backend must leave the still-STAGING build untouched.
                self.posting_index_intents[owner_key] = posting_intent
            self.structural_index_generations[build_id] = snapshot
            self.structural_index_owners[owner_key] = build_id
            self.structural_index_staging.pop(build_id, None)
            if previous is not None and previous != build_id:
                self.structural_index_generations.pop(previous, None)
            return True

    def _delete_posting_indexes_for_source(
        self,
        source_kind: PostingSourceKind,
        source_id: str,
        *,
        parent_structural_build_id: str | None = None,
    ) -> None:
        """Delete one source's posting lifecycle while the repository lock is held."""
        with self._lock:

            def matches_parent(candidate: str) -> bool:
                return parent_structural_build_id is None or candidate == parent_structural_build_id

            key = (source_kind, source_id)
            task = self.posting_index_tasks.get(key)
            if task is not None and matches_parent(task.spec.parent_structural_build_id):
                self.posting_index_tasks.pop(key, None)
            intent = self.posting_index_intents.get(key)
            if intent is not None and matches_parent(intent.spec.parent_structural_build_id):
                self.posting_index_intents.pop(key, None)
            for build_id, staged in list(self.posting_index_staging.items()):
                binding = staged[0].binding
                if (
                    binding.source_kind == source_kind
                    and binding.source_id == source_id
                    and matches_parent(binding.parent_structural_build_id)
                ):
                    self.posting_index_staging.pop(build_id, None)
            for owner_key, owner_id in list(self.posting_index_owners.items()):
                if owner_key[:2] == key and matches_parent(owner_key[2]):
                    self.posting_index_owners.pop(owner_key, None)
                    self.posting_index_generations.pop(owner_id, None)
            for build_id, generation in list(self.posting_index_generations.items()):
                binding = generation.binding
                if (
                    binding.source_kind == source_kind
                    and binding.source_id == source_id
                    and matches_parent(binding.parent_structural_build_id)
                ):
                    self.posting_index_generations.pop(build_id, None)

    def abort_structural_index(self, build_id: str) -> None:
        with self._lock:
            self.structural_index_staging.pop(build_id, None)

    def get_structural_index(self, binding: SourceIndexBinding) -> StructuralIndexLookup:
        with self._lock:
            owner_key: object = (binding.source_kind, binding.source_id)
            build_id = self.structural_index_owners.get(owner_key)
            if build_id is None:
                return StructuralIndexLookup(IndexAvailability.MISSING)
            snapshot = self.structural_index_generations.get(build_id)
            if snapshot is None:
                return StructuralIndexLookup(IndexAvailability.CORRUPT)
            if (
                snapshot.binding.schema_version != binding.schema_version
                or snapshot.binding.parser_contract_version != binding.parser_contract_version
            ):
                return StructuralIndexLookup(IndexAvailability.UNSUPPORTED_SCHEMA)
            if snapshot.binding != binding:
                return StructuralIndexLookup(IndexAvailability.STALE)
            if binding.source_kind == "LIVE_SEGMENT":
                segment = self.sensor_pcaps.get(binding.source_id)
                object_key = (
                    str(segment.get("object_key"))
                    if segment and segment.get("object_key")
                    else f"sensor-pcaps/{segment.get('sensor_id')}/{binding.source_id}.pcap"
                    if segment
                    else ""
                )
                source_key = f"LIVE_SEGMENT:{binding.source_id}"
                canonical_matches = _live_segment_matches_structural_binding(self, binding)
            else:
                source_key = binding.source_id
                stored_source = self.capture_source_versions.get(source_key)
                object_key = stored_source.object_key if stored_source is not None else ""
                canonical_matches = _job_matches_structural_binding(
                    self.jobs.get(binding.source_id), binding
                )
            expected_version = CaptureSourceVersion(
                binding.source_kind,
                binding.source_id,
                object_key,
                binding.source_version_id,
                binding.source_size_bytes,
                binding.source_sha256,
            )
            if (
                not canonical_matches
                or self.capture_source_versions.get(source_key) != expected_version
            ):
                return StructuralIndexLookup(IndexAvailability.STALE)
            if not validate_structural_index(snapshot):
                return StructuralIndexLookup(IndexAvailability.CORRUPT)
            return StructuralIndexLookup(IndexAvailability.READY, deepcopy(snapshot))

    def get_structural_index_identity(
        self, source: CaptureSourceVersion
    ) -> StructuralIndexIdentityLookup:
        with self._lock:
            build_id = self.structural_index_owners.get((source.source_kind, source.source_id))
            if build_id is None:
                return StructuralIndexIdentityLookup(IndexAvailability.MISSING)
            snapshot = self.structural_index_generations.get(build_id)
            if snapshot is None or snapshot.build_id != build_id:
                return StructuralIndexIdentityLookup(IndexAvailability.CORRUPT)
            identity = structural_index_identity(snapshot)
            availability = structural_index_identity_availability(identity, source)
            if availability is IndexAvailability.READY:
                binding = identity.binding
                if binding.source_kind == "LIVE_SEGMENT":
                    segment = self.sensor_pcaps.get(binding.source_id)
                    object_key = (
                        str(segment.get("object_key"))
                        if segment and segment.get("object_key")
                        else f"sensor-pcaps/{segment.get('sensor_id')}/{binding.source_id}.pcap"
                        if segment
                        else ""
                    )
                    source_key = f"LIVE_SEGMENT:{binding.source_id}"
                    canonical_matches = _live_segment_matches_structural_binding(self, binding)
                else:
                    source_key = binding.source_id
                    stored_source = self.capture_source_versions.get(source_key)
                    object_key = stored_source.object_key if stored_source is not None else ""
                    canonical_matches = _job_matches_structural_binding(
                        self.jobs.get(binding.source_id), binding
                    )
                expected_version = CaptureSourceVersion(
                    binding.source_kind,
                    binding.source_id,
                    object_key,
                    binding.source_version_id,
                    binding.source_size_bytes,
                    binding.source_sha256,
                )
                if (
                    not canonical_matches
                    or self.capture_source_versions.get(source_key) != expected_version
                ):
                    availability = IndexAvailability.STALE
            return StructuralIndexIdentityLookup(
                availability,
                identity if availability is IndexAvailability.READY else None,
            )

    def delete_structural_indexes_for_source(
        self, source_id: str, *, source_kind: str = "PCAP_UPLOAD"
    ) -> None:
        with self._lock:
            if is_posting_source_kind(source_kind):
                self._delete_posting_indexes_for_source(source_kind, source_id)
            self.structural_index_owners.pop((source_kind, source_id), None)
            for build_id, snapshot in list(self.structural_index_generations.items()):
                if (
                    snapshot.binding.source_kind == source_kind
                    and snapshot.binding.source_id == source_id
                ):
                    self.structural_index_generations.pop(build_id, None)
            for build_id, (structural_binding, _created_at, _packets) in list(
                self.structural_index_staging.items()
            ):
                if (
                    structural_binding.source_kind == source_kind
                    and structural_binding.source_id == source_id
                ):
                    self.structural_index_staging.pop(build_id, None)

    def cleanup_stale_structural_indexes(self, *, before: datetime, limit: int) -> int:
        with self._lock:
            selected = sorted(
                (
                    (created_at, build_id)
                    for build_id, (
                        _binding,
                        created_at,
                        _packets,
                    ) in self.structural_index_staging.items()
                    if created_at <= before
                )
            )[:limit]
            for _created_at, build_id in selected:
                self.structural_index_staging.pop(build_id, None)
            return len(selected)

    def save_sensor_pcap(self, segment: dict[str, Any], content: bytes) -> dict[str, Any]:
        stored, status = self.save_sensor_pcap_limited(segment, content, None)
        if stored is None or status not in {"OK", "EXISTS"}:
            raise RuntimeError(f"sensor PCAP save failed: {status}")
        return stored

    def save_sensor_pcap_limited(
        self,
        segment: dict[str, Any],
        content: bytes,
        max_total_bytes: int | None,
        *,
        require_open_job: bool = False,
    ) -> tuple[dict[str, Any] | None, str]:
        with self._lock:
            analysis_job_id = segment.get("analysis_job_id")
            job = self.jobs.get(str(analysis_job_id)) if analysis_job_id is not None else None
            if require_open_job and analysis_job_id is not None:
                if job is None or job.get("status") in _JOB_TERMINAL_STATUSES:
                    return None, "JOB_CLOSED"
            existing = self.sensor_pcaps.get(segment["id"])
            if existing is not None:
                matches = all(
                    existing.get(field) == segment.get(field)
                    for field in ("sensor_id", "analysis_job_id", "sha256")
                )
                return (deepcopy(existing), "EXISTS") if matches else (None, "CONFLICT")
            if max_total_bytes is not None and analysis_job_id is not None:
                used = sum(
                    int(item.get("size_bytes", 0) or 0)
                    for item in self.sensor_pcaps.values()
                    if item.get("analysis_job_id") == analysis_job_id
                )
                if used + len(content) > max_total_bytes:
                    return None, "LIMIT"
            stored = deepcopy(segment)
            if eligible_live_segment(job, stored):
                stored["index_requested_at"] = datetime.now().astimezone().isoformat()
                stored["index_intent_state"] = "PENDING"
                stored["index_intent_schema_version"] = PCAP_OFFSET_INDEX_SCHEMA_VERSION
                stored["index_intent_parser_contract_version"] = (
                    PCAP_OFFSET_INDEX_PARSER_CONTRACT_VERSION
                )
            self.sensor_pcaps[segment["id"]] = stored
            self.sensor_pcap_content[segment["id"]] = bytes(content)
            return deepcopy(stored), "OK"

    def get_sensor_pcap(self, segment_id: str) -> tuple[dict[str, Any], bytes] | None:
        opened = self.open_sensor_pcap(segment_id)
        if opened is None:
            return None
        metadata, source = opened
        with source:
            return metadata, b"".join(source.iter_chunks())

    def open_sensor_pcap(self, segment_id: str) -> tuple[dict[str, Any], CaptureSource] | None:
        with self._lock:
            metadata = self.sensor_pcaps.get(segment_id)
            content = self.sensor_pcap_content.get(segment_id)
            if metadata is None or content is None:
                return None
            return deepcopy(metadata), _bytes_source(content)

    def list_sensor_pcaps(self) -> list[dict[str, Any]]:
        return deepcopy(list(self.sensor_pcaps.values()))

    def list_sensor_pcaps_for_job(self, job_id: str) -> list[dict[str, Any]]:
        return deepcopy(
            sorted(
                (
                    segment
                    for segment in self.sensor_pcaps.values()
                    if segment.get("analysis_job_id") == job_id
                ),
                key=lambda segment: (
                    str(segment.get("uploaded_at", "")),
                    str(segment.get("id", "")),
                ),
            )
        )
