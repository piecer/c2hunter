from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import AbstractContextManager, contextmanager
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol, cast

from c2hunter_analysis.pcap_index import (
    StructuralInterfaceEntry,
)
from c2hunter_analysis.pcap_postings import (
    PCAP_FILTER_CONTRACT_VERSION,
    PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION,
    PCAP_POSTING_INDEX_SCHEMA_VERSION,
)

from . import _baseline_storage as baseline_storage
from . import _candidate_result_storage as candidate_result_storage
from . import _candidate_workflow_storage as candidate_workflow_storage
from . import _dashboard_storage as dashboard_storage
from . import _detector_preset_storage as detector_preset_storage
from . import historical_ai as historical_dto
from . import historical_ai_sql as historical_sql
from . import historical_ai_storage as historical_runs
from . import historical_generation as baseline_values
from . import historical_read as historical_reader
from . import repository_domain_ports as domain_ports
from . import repository_ports as ports
from ._candidate_workflow_storage import (
    _candidate_workflow_counts_from_records as _candidate_workflow_counts_from_records,
)
from ._candidate_workflow_storage import (
    _valid_candidate_decision_record as _valid_candidate_decision_record,
)
from ._capture_policy import _AI_TERMINAL_STATUSES as _AI_TERMINAL_STATUSES
from ._capture_policy import _JOB_TERMINAL_STATUSES as _JOB_TERMINAL_STATUSES
from ._capture_policy import _bytes_source as _bytes_source
from ._capture_policy import _claim_pcap_preparation_metadata as _claim_pcap_preparation_metadata
from ._capture_policy import (
    _exhaust_pcap_preparation_metadata as _exhaust_pcap_preparation_metadata,
)
from ._capture_policy import _job_matches_structural_binding as _job_matches_structural_binding
from ._capture_policy import (
    _live_segment_matches_structural_binding as _live_segment_matches_structural_binding,
)
from ._capture_policy import _owns_pcap_preparation as _owns_pcap_preparation
from ._capture_policy import _pcap_export_admission_matches as _pcap_export_admission_matches
from ._capture_policy import _pcap_export_snapshot as _pcap_export_snapshot
from ._job_lifecycle import terminal_metadata
from ._live_index_storage import (
    LiveIndexOperations,
    LivePublication,
    _LiveIndexRepositoryBackend,
    publish_locked,
)
from ._posting_index_storage import PostingIndexQueueRepositoryMixin, PostingIndexRepositoryMixin
from ._sqlite_structural_index import SQLiteStructuralStorage
from .ai_investigation_contract import SourceSnapshot
from .ai_job_investigation_schema import JobPreparation
from .baseline_admission import BaselineAdmission, BaselineLease
from .capture_source import CaptureSource as CaptureSource
from .historical_baseline import QualityReview, ScopeConfig
from .memory_repository import MemoryJobStorage
from .pcap_attack_guidance_schema import validate_job_guidance
from .pcap_offset_index import (
    CaptureSourceVersion,
    SourceIndexBinding,
)
from .pcap_offset_index_queue import (
    LiveIndexTask,
)
from .pcap_offset_index_queue import (
    get_task as get_live_index_task,
)
from .repository_backend import MemoryBackend, SQLiteBackend

_DEFAULT_ARTIFACT_CHUNK_SIZE = 1024 * 1024


class ArtifactError(Exception):
    """Base class for typed export-artifact failures."""


class ArtifactProducerError(ArtifactError):
    """The artifact producer violated its one-pass byte stream contract."""


class ArtifactStorageError(ArtifactError):
    """Artifact persistence or retrieval failed."""


class ArtifactMissingError(ArtifactError):
    """Published artifact metadata references absent content."""


class ArtifactAlreadyExistsError(ArtifactError):
    """An immutable export identifier is already published."""


@dataclass(frozen=True)
class ArtifactWriteResult:
    size_bytes: int
    sha256: str


def _consume_artifact_chunks(
    chunks: Iterable[bytes], *, size_hint: int
) -> tuple[tuple[bytes, ...], ArtifactWriteResult]:
    if size_hint < 0:
        raise ArtifactProducerError("artifact size hint must be non-negative")
    collected: list[bytes] = []
    digest = hashlib.sha256()
    size = 0
    try:
        for chunk in chunks:
            if type(chunk) is not bytes:
                raise ArtifactProducerError("artifact chunks must be exact bytes values")
            if not chunk:
                continue
            size += len(chunk)
            if size > size_hint:
                raise ArtifactProducerError("artifact producer yielded more than size hint")
            digest.update(chunk)
            collected.append(chunk)
    except ArtifactProducerError:
        raise
    except Exception as exc:
        raise ArtifactProducerError("artifact producer failed") from exc
    if size != size_hint:
        raise ArtifactProducerError("artifact producer ended before size hint")
    return tuple(collected), ArtifactWriteResult(size, digest.hexdigest())


class Repository(
    domain_ports.BaselineStore,
    ports.RepositoryLifecycle,
    ports.ExportQueueStore,
    ports.SensorStore,
    ports.JobStore,
    ports.DashboardQueries,
    domain_ports.HistoricalSourceReader,
    domain_ports.CaptureStore,
    domain_ports.StructuralIndexStore,
    domain_ports.PostingIndexStore,
    ports.CandidateResultStore,
    ports.CandidateWorkflowStore,
    ports.IntegrationSettingsStore,
    domain_ports.AIStore,
    ports.AuditWriter,
    ports.FlowLabelStore,
    ports.SignatureStore,
    ports.AllowlistStore,
    ports.DetectorPresetStore,
    ports.ExportArtifactStore,
    Protocol,
):
    """Compatibility surface for composition roots; consumers use smaller ports."""


class LiveIndexQueueRepositoryMixin(LiveIndexOperations):
    def get_live_segment_index_task(self, source_id: str) -> LiveIndexTask | None:
        return get_live_index_task(self, source_id)

    def publish_live_structural_index(
        self: _LiveIndexRepositoryBackend,
        build_id: str,
        binding: SourceIndexBinding,
        interfaces: tuple[StructuralInterfaceEntry, ...],
        packet_count: int,
        source_version: CaptureSourceVersion,
        *,
        attempt: int,
        lease_token: str,
        request_postings: bool = False,
        posting_schema_version: int = PCAP_POSTING_INDEX_SCHEMA_VERSION,
        posting_parser_contract_version: int = PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION,
        filter_contract_version: int = PCAP_FILTER_CONTRACT_VERSION,
    ) -> bool:
        if binding.source_kind != "LIVE_SEGMENT" or packet_count < 1:
            return False
        with self._lock:
            return publish_locked(
                self,
                LivePublication(
                    build_id=build_id,
                    binding=binding,
                    interfaces=interfaces,
                    packet_count=packet_count,
                    source_version=source_version,
                    attempt=attempt,
                    lease_token=lease_token,
                    request_postings=request_postings,
                    posting_schema_version=posting_schema_version,
                    posting_parser_contract_version=posting_parser_contract_version,
                    filter_contract_version=filter_contract_version,
                ),
                lambda source_id: get_live_index_task(self, source_id),
            )


class MemoryRepository(
    MemoryBackend,
    MemoryJobStorage,
    PostingIndexQueueRepositoryMixin,
    PostingIndexRepositoryMixin,
    LiveIndexQueueRepositoryMixin,
):
    def control_baseline_scope(
        self, scope_id: str, request: baseline_values.ControlRequest, actor: str, now: datetime
    ) -> baseline_values.ControlResult:
        request, actor, now, digest = baseline_storage.control_arguments(
            scope_id, request, actor, now
        )
        with self._lock:
            scopes, generations, operations, result = baseline_storage.memory_control(
                self._baseline_scopes,
                self._baseline_generations,
                self._baseline_operations,
                scope_id,
                request,
                actor,
                now,
                digest,
            )
            self._baseline_scopes = scopes
            self._baseline_generations = generations
            self._baseline_operations = operations
            return result

    def page_baseline_control_events(
        self, scope_id: str, offset: int = 0, limit: int = 20
    ) -> baseline_values.ControlPage:
        baseline_storage.control_page_arguments(scope_id, offset, limit)
        with self._lock:
            return baseline_storage.memory_events(
                self._baseline_scopes,
                self._baseline_generations,
                self._baseline_operations,
                scope_id,
                offset,
                limit,
            )

    def publish_baseline_source(
        self,
        scope_id: str,
        request: baseline_values.ApprovalRequest,
        actor: str,
        now: datetime,
        *,
        admission: BaselineAdmission | None = None,
    ) -> baseline_values.PublicationResult:
        request, actor, now, digest = baseline_storage.approval_arguments(
            scope_id, request, actor, now
        )
        with BaselineLease(admission) as lease, self._lock, baseline_storage.approval_errors():
            scopes, generations, operations, result = baseline_storage.memory_publish(
                self._baseline_scopes,
                self._baseline_generations,
                self._baseline_operations,
                self.jobs,
                self.candidates,
                scope_id,
                request,
                actor,
                now,
                digest,
                admission=lease,
            )
            self._baseline_scopes = scopes
            self._baseline_generations = generations
            self._baseline_operations = operations
            return result

    def page_baseline_sources(
        self, scope_id: str, generation_id: str, offset: int = 0, limit: int = 20
    ) -> baseline_values.SourcePage:
        baseline_storage.source_page_arguments(scope_id, generation_id, offset, limit)
        with self._lock:
            return baseline_storage.memory_sources(
                self._baseline_scopes,
                self._baseline_generations,
                scope_id,
                generation_id,
                offset,
                limit,
            )

    def create_baseline_scope(
        self, config: ScopeConfig, actor: str, now: datetime
    ) -> tuple[baseline_values.ScopeView, bool]:
        proposed = baseline_storage.new_scope(config, actor, now)
        with self._lock:
            scopes, view, created = baseline_storage.memory_create(
                self._baseline_scopes, proposed, self._baseline_generations
            )
            self._baseline_scopes = scopes
            return view, created

    def get_baseline_scope(self, scope_id: str) -> baseline_values.ScopeView | None:
        with self._lock:
            return baseline_storage.memory_get(
                self._baseline_scopes, scope_id, self._baseline_generations
            )

    def page_baseline_scopes(self, offset: int = 0, limit: int = 20) -> baseline_values.ScopePage:
        with self._lock:
            return baseline_storage.memory_page(
                self._baseline_scopes, offset, limit, self._baseline_generations
            )

    def preview_baseline_source(
        self, scope_id: str, job_id: str, expected_revision: int, purpose: historical_reader.Purpose
    ) -> baseline_values.SourcePreview:
        baseline_storage.preview_arguments(scope_id, job_id, expected_revision, purpose)
        with self._lock:
            view = baseline_storage._revision(
                baseline_storage.memory_get(
                    self._baseline_scopes, scope_id, self._baseline_generations
                ),
                expected_revision,
            )
            acquired = historical_reader._memory_acquire(
                self.jobs, self.candidates, job_id, purpose, structural=True
            )
            view = baseline_storage._revision(
                baseline_storage.memory_get(
                    self._baseline_scopes, scope_id, self._baseline_generations
                ),
                expected_revision,
            )
            return baseline_storage.finish_preview(acquired, view, purpose)

    def read_investigation_source(
        self,
        job_id: str,
        *,
        expected_source_sha256: str | None = None,
    ) -> SourceSnapshot:
        from .ai_investigation_read import memory_snapshot, validate_arguments

        validate_arguments(job_id, expected_source_sha256)
        with self._lock:
            return memory_snapshot(self.jobs, job_id, expected_source_sha256)

    def read_job_investigation_source(
        self,
        job_id: str,
        *,
        expected_source_sha256: str | None = None,
    ) -> JobPreparation:
        from .ai_investigation_read import validate_arguments
        from .ai_job_investigation_read import memory_preparation

        validate_arguments(job_id, expected_source_sha256)
        with self._lock:
            return memory_preparation(self.jobs, job_id, expected_source_sha256)

    def read_historical_source(
        self,
        job_id: str,
        *,
        purpose: historical_reader.Purpose,
        scope: ScopeConfig,
        quality_review: QualityReview | None,
    ) -> historical_reader.HistoricalReadSnapshot:
        historical_reader.validate_arguments(job_id, purpose, scope, quality_review)
        with self._lock:
            return historical_reader.memory_snapshot(
                self.jobs, self.candidates, job_id, purpose, scope, quality_review
            )

    def for_background_worker(self) -> MemoryRepository:
        return self

    def upsert_sensor(self, sensor: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self.sensors[sensor["sensor_id"]] = deepcopy(sensor)
            return deepcopy(sensor)

    def get_sensor(self, sensor_id: str) -> dict[str, Any] | None:
        value = self.sensors.get(sensor_id)
        return deepcopy(value) if value else None

    def list_sensors(self) -> list[dict[str, Any]]:
        return deepcopy(list(self.sensors.values()))

    def create_group(self, group: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self.groups[group["id"]] = deepcopy(group)
            return deepcopy(group)

    def list_groups(self) -> list[dict[str, Any]]:
        return deepcopy(list(self.groups.values()))

    def complete_job_with_candidates(
        self, job: dict[str, Any], candidates: list[dict[str, Any]]
    ) -> bool:
        validate_job_guidance(job)
        if job.get("status") not in {"COMPLETED", "PARTIALLY_COMPLETED"}:
            raise ValueError("successful publication requires a successful terminal status")
        if type(job.get("candidate_count")) is not int or job["candidate_count"] != len(candidates):
            raise ValueError("candidate_count must match candidates")
        with self._lock:
            current = self.jobs.get(str(job["id"]))
            if current is None or current.get("status") in _JOB_TERMINAL_STATUSES:
                return False
            stored = deepcopy(terminal_metadata(job, current))
            stored["flow_records"] = deepcopy(current.get("flow_records", []))
            stored["payload_signatures"] = deepcopy(current.get("payload_signatures", []))
            saved_candidates = deepcopy(candidates)
            # Validate the same persisted scalar fields before either publication.
            for candidate in saved_candidates:
                str(candidate["id"])
                int(candidate.get("score", 0))
                json.dumps(candidate, default=str)
            metadata = {
                key: value
                for key, value in stored.items()
                if key not in {"flow_records", "payload_signatures"}
            }
            events = [
                {
                    "kind": kind,
                    "object_id": str(job["id"]),
                    "occurred_at": datetime.now(UTC).isoformat(),
                    "data": deepcopy(value),
                }
                for kind, value in (("job", metadata), ("candidates", saved_candidates))
            ]
            audits = [*self.audit_events, *events]
            self.candidates[str(job["id"])] = saved_candidates
            self.jobs[str(job["id"])] = stored
            self.audit_events = audits
            return True

    def save_candidates(self, job_id: str, candidates: list[dict[str, Any]]) -> None:
        with self._lock:
            candidate_result_storage.memory_save_candidates(
                self, job_id, candidates, copy_value=lambda value: deepcopy(value)
            )

    def get_candidates(self, job_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return candidate_result_storage.memory_get_candidates(
                self, job_id, copy_value=lambda value: deepcopy(value)
            )

    def get_candidate(self, candidate_id: str) -> tuple[str, dict[str, Any]] | None:
        with self._lock:
            return candidate_result_storage.memory_get_candidate(
                self, candidate_id, copy_value=lambda value: deepcopy(value)
            )

    def query_candidates(
        self,
        *,
        minimum_score: int = 0,
        severity: str | None = None,
        include_suppressed: bool = False,
    ) -> list[tuple[str, dict[str, Any]]]:
        with self._lock:
            return candidate_result_storage.memory_query_candidates(
                self,
                minimum_score=minimum_score,
                severity=severity,
                include_suppressed=include_suppressed,
                copy_value=lambda value: deepcopy(value),
            )

    def query_candidate_page(
        self,
        *,
        minimum_score: int,
        severity: str | None,
        include_suppressed: bool,
        sort: str,
        page: int,
        page_size: int,
    ) -> tuple[list[tuple[str, dict[str, Any]]], int]:
        return candidate_result_storage.memory_query_candidate_page(
            self,
            minimum_score=minimum_score,
            severity=severity,
            include_suppressed=include_suppressed,
            sort=sort,
            page=page,
            page_size=page_size,
            copy_value=lambda value: deepcopy(value),
        )

    def query_candidate_refs(
        self,
        *,
        minimum_score: int,
        severity: str | None,
        include_suppressed: bool,
    ) -> list[tuple[str, bool]]:
        return candidate_result_storage.memory_query_candidate_refs(
            self,
            minimum_score=minimum_score,
            severity=severity,
            include_suppressed=include_suppressed,
        )

    def candidate_workflow_counts(
        self,
        *,
        minimum_score: int,
        severity: str | None,
        include_suppressed: bool,
    ) -> dict[str, int]:
        return candidate_workflow_storage.memory_candidate_workflow_counts(
            self,
            minimum_score=minimum_score,
            severity=severity,
            include_suppressed=include_suppressed,
        )

    def create_ai_run(self, run: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        from .historical_ai_storage import reject_generic_historical

        reject_generic_historical(run)
        key = (run["analysis_job_id"], run["idempotency_key"])
        with self._lock:
            existing_id = self.ai_run_idempotency_keys.get(key)
            if existing_id is not None:
                existing = cast(
                    dict[str, Any],
                    historical_runs.memory_internal(
                        self.ai_runs,
                        self._historical_admissions,
                        self.ai_run_idempotency_keys,
                        existing_id,
                    ),
                )
                historical_runs.require(
                    historical_runs.OWNER_KEY not in existing, "BASELINE_IDEMPOTENCY_CONFLICT"
                )
                return existing, False
            historical_runs.require(run["id"] not in self._historical_admissions)
            self.ai_runs[run["id"]] = deepcopy(run)
            self.ai_run_idempotency_keys[key] = run["id"]
            return deepcopy(run), True

    def save_ai_run(self, run: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            existing = historical_runs.memory_internal(
                self.ai_runs, self._historical_admissions, self.ai_run_idempotency_keys, run["id"]
            )
            if existing is not None and historical_runs.OWNER_KEY in existing:
                saved = historical_runs.lifecycle_save(existing, run)
                self.ai_runs[run["id"]] = {
                    key: value for key, value in saved.items() if key != historical_runs.OWNER_KEY
                }
                return deepcopy(saved)
            historical_runs.require(not historical_runs.historical_marker(run))
            if existing is not None and existing.get("status") in {
                "COMPLETED",
                "FAILED",
                "CANCELLED",
            }:
                return deepcopy(existing)
            self.ai_runs[run["id"]] = deepcopy(run)
            return deepcopy(run)

    def admit_historical_ai_run(
        self,
        request: historical_dto.HistoricalAdmissionRequest,
        builder: historical_runs.Builder,
        *,
        admission: BaselineAdmission | None = None,
    ) -> tuple[dict[str, Any], bool]:
        request = historical_dto.checked_request(request)
        with BaselineLease(admission) as lease, self._lock:
            from .historical_ai_access import authorize

            authorize(True)
            existing = self.get_ai_run_by_request(
                request.analysis_job_id, request.payload.idempotency_key
            )
            if existing is not None:
                historical_runs.replay_matches(existing, request)
                return existing, False
            historical_runs.require(lease.acquire(), "BASELINE_BUSY")
            ref = request.payload.baseline_reference
            if ref is None:
                raise historical_runs.HistoricalStorageError()
            scope = baseline_storage._revision(
                baseline_storage.memory_get(
                    self._baseline_scopes, ref.scope_id, self._baseline_generations
                ),
                ref.expected_revision,
            )
            generation = (
                baseline_storage._stored_document(
                    scope,
                    scope.active.generation_id,
                    self._baseline_generations[(ref.scope_id, scope.active.generation_id)],
                )
                if scope.active
                else None
            )
            target = historical_reader.memory_ai_target(
                self.jobs,
                self.candidates,
                request.analysis_job_id,
                scope.config,
                ref.quality_review,
            )
            run = historical_runs.stage_admission(request, target, scope, generation, builder)
            historical_runs.require(request.run_id not in self.ai_runs)
            runs, owners, keys = (
                dict(self.ai_runs),
                dict(self._historical_admissions),
                dict(self.ai_run_idempotency_keys),
            )
            stored = deepcopy(run)
            owners[request.run_id] = stored.pop(historical_runs.OWNER_KEY)
            runs[request.run_id] = stored
            keys[(request.analysis_job_id, request.payload.idempotency_key)] = request.run_id
            self.ai_runs, self._historical_admissions, self.ai_run_idempotency_keys = (
                runs,
                owners,
                keys,
            )
            return deepcopy(run), True

    def get_ai_run_by_request(self, job_id: str, idempotency_key: str) -> dict[str, Any] | None:
        with self._lock:
            run_id = self.ai_run_idempotency_keys.get((job_id, idempotency_key))
            return (
                historical_runs.memory_internal(
                    self.ai_runs, self._historical_admissions, self.ai_run_idempotency_keys, run_id
                )
                if run_id is not None
                else None
            )

    def get_ai_run(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            return historical_runs.memory_internal(
                self.ai_runs,
                self._historical_admissions,
                self.ai_run_idempotency_keys,
                run_id,
                compact=True,
            )

    def list_ai_runs(self, job_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return [
                cast(dict[str, Any], self.get_ai_run(run_id))
                for run_id, run in sorted(
                    (
                        (run_id, run)
                        for run_id, run in self.ai_runs.items()
                        if run["analysis_job_id"] == job_id
                    ),
                    key=lambda item: item[1]["created_at"],
                    reverse=True,
                )
            ]

    def save_ai_assessment(self, assessment: dict[str, Any]) -> dict[str, Any]:
        from .historical_ai_descendants import MemoryAccess

        with self._lock:
            return MemoryAccess(self).save("A", assessment)

    def get_ai_assessment(self, assessment_id: str) -> dict[str, Any] | None:
        from .historical_ai_descendants import MemoryAccess

        with self._lock:
            return MemoryAccess(self).get("A", assessment_id)

    def list_ai_assessments(self, run_id: str) -> list[dict[str, Any]]:
        from .historical_ai_descendants import MemoryAccess

        with self._lock:
            return MemoryAccess(self).list("A", run_id)

    def save_ai_artifact(self, artifact: dict[str, Any]) -> dict[str, Any]:
        from .historical_ai_descendants import MemoryAccess

        with self._lock:
            return MemoryAccess(self).save("T", artifact)

    def get_ai_artifact(self, artifact_id: str) -> dict[str, Any] | None:
        from .historical_ai_descendants import MemoryAccess

        with self._lock:
            return MemoryAccess(self).get("T", artifact_id)

    def list_ai_artifacts(self, assessment_id: str) -> list[dict[str, Any]]:
        from .historical_ai_descendants import MemoryAccess

        with self._lock:
            return MemoryAccess(self).list("T", assessment_id)

    def save_ai_feedback(self, feedback: dict[str, Any]) -> dict[str, Any]:
        from .historical_ai_descendants import MemoryAccess

        with self._lock:
            return MemoryAccess(self).save("F", feedback)

    def list_ai_feedback(self, assessment_id: str) -> list[dict[str, Any]]:
        from .historical_ai_descendants import MemoryAccess

        with self._lock:
            return MemoryAccess(self).list("F", assessment_id)

    def append_audit_event(self, kind: str, object_id: str, data: dict[str, Any]) -> None:
        with self._lock:
            self.audit_events.append(
                {
                    "kind": kind,
                    "object_id": object_id,
                    "occurred_at": datetime.now().astimezone().isoformat(),
                    "data": deepcopy(data),
                }
            )

    def update_candidate(self, candidate_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
        "Update a candidate and return it, or None if not found."
        with self._lock:
            return candidate_workflow_storage.memory_update_candidate(self, candidate_id, updates)

    def delete_candidate(self, candidate_id: str) -> bool:
        "Delete a candidate by ID. Returns True if deleted."
        with self._lock:
            return candidate_workflow_storage.memory_delete_candidate(self, candidate_id)

    def query_dashboard(self, generated_at: datetime) -> dict[str, Any]:
        with self._lock:
            return dashboard_storage.memory_dashboard(self, generated_at)

    def list_candidate_sets(self) -> dict[str, list[dict[str, Any]]]:
        with self._lock:
            return candidate_result_storage.memory_list_candidate_sets(
                self, copy_value=lambda value: deepcopy(value)
            )

    def get_integration_settings(self) -> dict[str, Any] | None:
        with self._lock:
            return deepcopy(self.integration_settings)

    def save_integration_settings(
        self, settings: dict[str, Any], expected_version: int
    ) -> tuple[dict[str, Any] | None, str]:
        with self._lock:
            current_version = int((self.integration_settings or {}).get("version", 0))
            if current_version != expected_version:
                return deepcopy(self.integration_settings), "CONFLICT"
            self.integration_settings = deepcopy(settings)
            return deepcopy(settings), "OK"

    def save_candidate_decision(self, decision: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            return candidate_workflow_storage.memory_save_candidate_decision(self, decision)

    def list_candidate_decisions(self, candidate_id: str | None = None) -> list[dict[str, Any]]:
        return candidate_workflow_storage.memory_list_candidate_decisions(self, candidate_id)

    def save_candidate_action(self, action: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            return candidate_workflow_storage.memory_save_candidate_action(self, action)

    def list_candidate_actions(self, candidate_id: str | None = None) -> list[dict[str, Any]]:
        return candidate_workflow_storage.memory_list_candidate_actions(self, candidate_id)

    def save_candidate_ti_lookup(self, lookup: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            return candidate_workflow_storage.memory_save_candidate_ti_lookup(self, lookup)

    def list_candidate_ti_lookups(self, candidate_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            selected = candidate_workflow_storage.memory_list_candidate_ti_lookups(
                self, candidate_id
            )
        return sorted(deepcopy(selected), key=lambda item: str(item["fetched_at"]))

    def save_candidate_misp_action(self, action: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            return candidate_workflow_storage.memory_save_candidate_misp_action(self, action)

    def claim_candidate_misp_action(self, action: dict[str, Any]) -> bool:
        with self._lock:
            return candidate_workflow_storage.memory_claim_candidate_misp_action(self, action)

    def list_candidate_misp_actions(self, candidate_id: str | None = None) -> list[dict[str, Any]]:
        return candidate_workflow_storage.memory_list_candidate_misp_actions(self, candidate_id)

    def list_candidate_workflow_records(
        self, candidate_ids: list[str]
    ) -> dict[str, list[dict[str, Any]]]:
        return candidate_workflow_storage.memory_list_candidate_workflow_records(
            self, candidate_ids
        )

    def save_flow_label(self, label: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self.flow_labels[label["id"]] = deepcopy(label)
            return deepcopy(label)

    def list_flow_labels(self, job_id: str | None = None) -> list[dict[str, Any]]:
        labels = list(self.flow_labels.values())
        if job_id is not None:
            labels = [label for label in labels if label.get("job_id") == job_id]
        return sorted(deepcopy(labels), key=lambda item: str(item["created_at"]))

    def save_payload_signature(self, signature: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self.payload_signatures[signature["id"]] = deepcopy(signature)
            return deepcopy(signature)

    def get_payload_signature(self, signature_id: str) -> dict[str, Any] | None:
        value = self.payload_signatures.get(signature_id)
        return deepcopy(value) if value else None

    def list_payload_signatures(self) -> list[dict[str, Any]]:
        return sorted(
            deepcopy(list(self.payload_signatures.values())),
            key=lambda item: str(item["created_at"]),
        )

    def delete_payload_signature(self, signature_id: str) -> bool:
        with self._lock:
            return self.payload_signatures.pop(signature_id, None) is not None

    def save_allowlist(self, entry: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self.allowlist[entry["id"]] = deepcopy(entry)
            return deepcopy(entry)

    def list_allowlist(self) -> list[dict[str, Any]]:
        return deepcopy(list(self.allowlist.values()))

    def delete_allowlist(self, entry_id: str) -> bool:
        with self._lock:
            return self.allowlist.pop(entry_id, None) is not None

    def save_export(self, export: dict[str, Any], content: bytes) -> dict[str, Any] | None:
        return self.save_export_stream(export, iter((content,)), size_hint=len(content))

    def save_export_stream(
        self, export: dict[str, Any], chunks: Iterable[bytes], *, size_hint: int
    ) -> dict[str, Any] | None:
        private_chunks, result = _consume_artifact_chunks(chunks, size_hint=size_hint)
        stored = {
            **deepcopy(export),
            "size_bytes": result.size_bytes,
            "sha256": result.sha256,
        }
        with self._lock:
            if str(export["job_id"]) not in self.jobs:
                return None
            if str(export["id"]) in self.exports:
                raise ArtifactAlreadyExistsError(f"export already exists: {export['id']}")
            self.exports[str(export["id"])] = stored
            self.export_content[str(export["id"])] = b"".join(private_chunks)
            return deepcopy(stored)

    def get_export_metadata(self, export_id: str) -> dict[str, Any] | None:
        with self._lock:
            metadata = self.exports.get(export_id)
            if metadata is not None and metadata.get("published") is False:
                return None
            return deepcopy(metadata) if metadata is not None else None

    def open_export_stream(
        self, export_id: str
    ) -> tuple[dict[str, Any], AbstractContextManager[Iterator[bytes]]] | None:
        with self._lock:
            metadata = self.exports.get(export_id)
            content = self.export_content.get(export_id)
            if metadata is not None and metadata.get("published") is False:
                return None
            if metadata is None:
                return None
            if content is None:
                raise ArtifactMissingError(f"artifact content is missing: {export_id}")
            snapshot = bytes(content)

        @contextmanager
        def opened() -> Iterator[Iterator[bytes]]:
            def iterator() -> Iterator[bytes]:
                for offset in range(0, len(snapshot), _DEFAULT_ARTIFACT_CHUNK_SIZE):
                    yield snapshot[offset : offset + _DEFAULT_ARTIFACT_CHUNK_SIZE]

            yield iterator()

        return deepcopy(metadata), opened()

    def get_export(self, export_id: str) -> tuple[dict[str, Any], bytes] | None:
        opened = self.open_export_stream(export_id)
        if opened is None:
            return None
        metadata, stream = opened
        with stream as chunks:
            return metadata, b"".join(chunks)

    def create_enrollment(self, enrollment: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self.enrollments[enrollment["enrollment_id"]] = deepcopy(enrollment)
            return deepcopy(enrollment)

    def get_enrollment(self, enrollment_id: str) -> dict[str, Any] | None:
        value = self.enrollments.get(enrollment_id)
        return deepcopy(value) if value else None

    def list_enrollments(self) -> list[dict[str, Any]]:
        return deepcopy(list(self.enrollments.values()))

    def save_enrollment(self, enrollment: dict[str, Any]) -> dict[str, Any]:
        return self.create_enrollment(enrollment)

    def claim_enrollment(self, token_hash: str, now: datetime) -> tuple[dict[str, Any] | None, str]:
        with self._lock:
            enrollment = next(
                (item for item in self.enrollments.values() if item["token_hash"] == token_hash),
                None,
            )
            if enrollment is None:
                return None, "NOT_FOUND"
            if enrollment.get("revoked_at") is not None:
                return deepcopy(enrollment), "REVOKED"
            if enrollment.get("claimed_at") is not None:
                return deepcopy(enrollment), "CLAIMED"
            if datetime.fromisoformat(enrollment["expires_at"]) <= now:
                return deepcopy(enrollment), "EXPIRED"
            enrollment["claimed_at"] = now.isoformat()
            return deepcopy(enrollment), "OK"

    def save_sensor_credential(self, credential: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self.sensor_credentials[credential["sensor_id"]] = deepcopy(credential)
            return deepcopy(credential)

    def get_sensor_credential(self, sensor_id: str) -> dict[str, Any] | None:
        value = self.sensor_credentials.get(sensor_id)
        return deepcopy(value) if value else None

    def update_sensor_configuration(
        self, sensor_id: str, expected_version: int, configuration: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, str]:
        with self._lock:
            sensor = self.sensors.get(sensor_id)
            if sensor is None:
                return None, "NOT_FOUND"
            if sensor.get("config_version") != expected_version:
                return deepcopy(sensor), "CONFLICT"
            sensor.update(deepcopy(configuration))
            sensor["config_version"] = expected_version + 1
            return deepcopy(sensor), "OK"

    def update_sensor_heartbeat(
        self,
        sensor_id: str,
        fields: dict[str, Any],
        *,
        clock_skew_threshold_seconds: float | None = None,
        heartbeat_timeout_seconds: float | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            sensor = self.sensors.get(sensor_id)
            if sensor is None:
                return None
            sensor.update(deepcopy(fields))
            return deepcopy(sensor)

    def save_detector_weight_preset(self, preset: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            return detector_preset_storage.memory_save(self, preset)

    def get_detector_weight_preset(self, preset_id: str) -> dict[str, Any] | None:
        with self._lock:
            return detector_preset_storage.memory_get(self, preset_id)

    def update_detector_weight_preset(
        self, preset_id: str, updates: dict[str, Any], *, set_as_default: bool = False
    ) -> dict[str, Any] | None:
        with self._lock:
            return detector_preset_storage.memory_update(
                self, preset_id, updates, set_as_default=set_as_default
            )

    def list_detector_weight_presets(self) -> list[dict[str, Any]]:
        with self._lock:
            return detector_preset_storage.memory_list(self)

    def delete_detector_weight_preset(self, preset_id: str) -> bool:
        with self._lock:
            return detector_preset_storage.memory_delete(self, preset_id)

    def set_default_detector_weight_preset(self, preset_id: str) -> dict[str, Any] | None:
        with self._lock:
            return detector_preset_storage.memory_set_default(self, preset_id)


class SQLiteRepository(
    SQLiteBackend,
    SQLiteStructuralStorage,
    PostingIndexRepositoryMixin,
    LiveIndexQueueRepositoryMixin,
):
    def control_baseline_scope(
        self, scope_id: str, request: baseline_values.ControlRequest, actor: str, now: datetime
    ) -> baseline_values.ControlResult:
        request, actor, now, digest = baseline_storage.control_arguments(
            scope_id, request, actor, now
        )
        with self._lock:
            return baseline_storage.sql_control(
                baseline_storage.publication_connection(self, postgres=False),
                scope_id,
                request,
                actor,
                now,
                digest,
                postgres=False,
            )

    def page_baseline_control_events(
        self, scope_id: str, offset: int = 0, limit: int = 20
    ) -> baseline_values.ControlPage:
        baseline_storage.control_page_arguments(scope_id, offset, limit)
        with self._lock:
            return baseline_storage.sql_events(
                baseline_storage.publication_connection(self, postgres=False),
                scope_id,
                offset,
                limit,
                postgres=False,
            )

    def publish_baseline_source(
        self,
        scope_id: str,
        request: baseline_values.ApprovalRequest,
        actor: str,
        now: datetime,
        *,
        admission: BaselineAdmission | None = None,
    ) -> baseline_values.PublicationResult:
        request, actor, now, digest = baseline_storage.approval_arguments(
            scope_id, request, actor, now
        )
        with BaselineLease(admission) as lease, self._lock, baseline_storage.approval_errors():
            return baseline_storage.sql_publish(
                baseline_storage.publication_connection(self, postgres=False),
                scope_id,
                request,
                actor,
                now,
                digest,
                postgres=False,
                admission=lease,
            )

    def page_baseline_sources(
        self, scope_id: str, generation_id: str, offset: int = 0, limit: int = 20
    ) -> baseline_values.SourcePage:
        baseline_storage.source_page_arguments(scope_id, generation_id, offset, limit)
        with self._lock:
            return baseline_storage.sql_sources(
                baseline_storage.publication_connection(self, postgres=False),
                scope_id,
                generation_id,
                offset,
                limit,
                postgres=False,
            )

    def create_baseline_scope(
        self, config: ScopeConfig, actor: str, now: datetime
    ) -> tuple[baseline_values.ScopeView, bool]:
        proposed = baseline_storage.new_scope(config, actor, now)
        with self._lock:
            return baseline_storage.sql_create(self.connection, proposed, postgres=False)

    def get_baseline_scope(self, scope_id: str) -> baseline_values.ScopeView | None:
        baseline_storage.scope_id(scope_id)
        with self._lock:
            return baseline_storage.sql_get(self.connection, scope_id, postgres=False)

    def page_baseline_scopes(self, offset: int = 0, limit: int = 20) -> baseline_values.ScopePage:
        baseline_storage.page_arguments(offset, limit)
        with self._lock:
            return baseline_storage.sql_page(self.connection, offset, limit, postgres=False)

    def preview_baseline_source(
        self, scope_id: str, job_id: str, expected_revision: int, purpose: historical_reader.Purpose
    ) -> baseline_values.SourcePreview:
        baseline_storage.preview_arguments(scope_id, job_id, expected_revision, purpose)
        with self._lock:
            return baseline_storage.sql_preview(
                self.connection, scope_id, job_id, expected_revision, purpose, postgres=False
            )

    """외부 서비스 없이 계약 테스트 가능한 SQLite adapter. 같은 경계로 PostgreSQL 교체 가능."""

    def read_historical_source(
        self,
        job_id: str,
        *,
        purpose: historical_reader.Purpose,
        scope: ScopeConfig,
        quality_review: QualityReview | None,
    ) -> historical_reader.HistoricalReadSnapshot:
        historical_reader.validate_arguments(job_id, purpose, scope, quality_review)
        with self._lock:
            try:
                if self.connection.in_transaction or self.connection.autocommit is True:
                    raise historical_reader.HistoricalReadError("BASELINE_BUSY")
                self.connection.execute("BEGIN")
                try:
                    return historical_reader.sqlite_snapshot(
                        self.connection, job_id, purpose, scope, quality_review
                    )
                finally:
                    self.connection.rollback()
            except sqlite3.Error as exc:
                result_code = getattr(exc, "sqlite_errorcode", 0)
                busy = (result_code & 0xFF) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
                raise historical_reader.HistoricalReadError(
                    "BASELINE_BUSY" if busy else "BASELINE_STORAGE_UNAVAILABLE"
                ) from None

    def read_investigation_source(
        self,
        job_id: str,
        *,
        expected_source_sha256: str | None = None,
    ) -> SourceSnapshot:
        from .ai_investigation_contract import InvestigationError
        from .ai_investigation_read import sqlite_snapshot, validate_arguments

        validate_arguments(job_id, expected_source_sha256)
        with self._lock:
            try:
                if self.connection.in_transaction or self.connection.autocommit is True:
                    raise InvestigationError("SOURCE_BUSY")
                self.connection.execute("BEGIN")
                try:
                    return sqlite_snapshot(self.connection, job_id, expected_source_sha256)
                finally:
                    self.connection.rollback()
            except sqlite3.Error as exc:
                code = getattr(exc, "sqlite_errorcode", 0) & 0xFF
                busy = code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
                raise InvestigationError(
                    "SOURCE_BUSY" if busy else "SOURCE_STORAGE_UNAVAILABLE"
                ) from None

    def read_job_investigation_source(
        self,
        job_id: str,
        *,
        expected_source_sha256: str | None = None,
    ) -> JobPreparation:
        from .ai_investigation_contract import InvestigationError
        from .ai_investigation_read import validate_arguments
        from .ai_job_investigation_read import sqlite_preparation

        validate_arguments(job_id, expected_source_sha256)
        with self._lock:
            try:
                if self.connection.in_transaction or self.connection.autocommit is True:
                    raise InvestigationError("SOURCE_BUSY")
                self.connection.execute("BEGIN")
                try:
                    return sqlite_preparation(self.connection, job_id, expected_source_sha256)
                finally:
                    self.connection.rollback()
            except sqlite3.Error as exc:
                code = getattr(exc, "sqlite_errorcode", 0) & 0xFF
                busy = code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
                raise InvestigationError(
                    "SOURCE_BUSY" if busy else "SOURCE_STORAGE_UNAVAILABLE"
                ) from None

    def for_background_worker(self) -> SQLiteRepository:
        return SQLiteRepository(self._path, _lease_clock=self._lease_clock)

    def upsert_sensor(self, sensor: dict[str, Any]) -> dict[str, Any]:
        return self._put("sensor", sensor["sensor_id"], sensor)

    def get_sensor(self, sensor_id: str) -> dict[str, Any] | None:
        return self._get("sensor", sensor_id)

    def list_sensors(self) -> list[dict[str, Any]]:
        return self._list("sensor")

    def create_group(self, group: dict[str, Any]) -> dict[str, Any]:
        return self._put("group", group["id"], group)

    def list_groups(self) -> list[dict[str, Any]]:
        return self._list("group")

    def save_candidates(self, job_id: str, candidates: list[dict[str, Any]]) -> None:
        with self._lock:
            candidate_result_storage.sqlite_save_candidates(self, job_id, candidates)

    def get_candidates(self, job_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return candidate_result_storage.sqlite_get_candidates(self, job_id)

    def get_candidate(self, candidate_id: str) -> tuple[str, dict[str, Any]] | None:
        with self._lock:
            return candidate_result_storage.sqlite_get_candidate(self, candidate_id)

    def query_candidates(
        self,
        *,
        minimum_score: int = 0,
        severity: str | None = None,
        include_suppressed: bool = False,
    ) -> list[tuple[str, dict[str, Any]]]:
        with self._lock:
            return candidate_result_storage.sqlite_query_candidates(
                self,
                minimum_score=minimum_score,
                severity=severity,
                include_suppressed=include_suppressed,
            )

    @staticmethod
    def _candidate_query_parts(
        minimum_score: int, severity: str | None, include_suppressed: bool
    ) -> tuple[list[str], list[Any]]:
        return candidate_result_storage.sqlite_candidate_query_parts(
            minimum_score, severity, include_suppressed
        )

    def query_candidate_page(
        self,
        *,
        minimum_score: int,
        severity: str | None,
        include_suppressed: bool,
        sort: str,
        page: int,
        page_size: int,
    ) -> tuple[list[tuple[str, dict[str, Any]]], int]:
        with self._lock:
            return candidate_result_storage.sqlite_query_candidate_page(
                self,
                minimum_score=minimum_score,
                severity=severity,
                include_suppressed=include_suppressed,
                sort=sort,
                page=page,
                page_size=page_size,
            )

    def query_candidate_refs(
        self,
        *,
        minimum_score: int,
        severity: str | None,
        include_suppressed: bool,
    ) -> list[tuple[str, bool]]:
        with self._lock:
            return candidate_result_storage.sqlite_query_candidate_refs(
                self,
                minimum_score=minimum_score,
                severity=severity,
                include_suppressed=include_suppressed,
            )

    def candidate_workflow_counts(
        self,
        *,
        minimum_score: int,
        severity: str | None,
        include_suppressed: bool,
    ) -> dict[str, int]:
        with self._lock:
            return candidate_workflow_storage.sqlite_candidate_workflow_counts(
                self,
                minimum_score=minimum_score,
                severity=severity,
                include_suppressed=include_suppressed,
            )

    def create_ai_run(self, run: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        from .historical_ai_storage import reject_generic_historical

        reject_generic_historical(run)
        with self._historical_connection() as connection:
            with historical_sql.transaction(connection, postgres=False, write=True) as cursor:
                existing = historical_sql.RunSQL(cursor, False).get(
                    "analysis_job_id=? AND idempotency_key=?",
                    (run["analysis_job_id"], run["idempotency_key"]),
                )
                if existing is not None:
                    historical_runs.require(
                        historical_runs.OWNER_KEY not in existing, "BASELINE_IDEMPOTENCY_CONFLICT"
                    )
                    return existing, False
                cursor.execute(
                    "INSERT INTO ai_analysis_runs"
                    "(run_id,analysis_job_id,idempotency_key,created_at,data) VALUES(?,?,?,?,?)",
                    (
                        run["id"],
                        run["analysis_job_id"],
                        run["idempotency_key"],
                        run["created_at"],
                        self._serialize(run),
                    ),
                )
            return deepcopy(run), True

    @contextmanager
    def _historical_connection(self) -> Iterator[Any]:
        with self._lock:
            historical_runs.require(not getattr(self, "_historical_quarantined", False))
            connection = self.connection
            try:
                yield connection
            except historical_runs.HistoricalStorageOutcomeUnknown:
                self._historical_quarantined = True
                historical_sql.close_quarantined(connection)
                raise

    def save_ai_run(self, run: dict[str, Any]) -> dict[str, Any]:
        with self._historical_connection() as connection:
            with historical_sql.transaction(connection, postgres=False, write=True) as cursor:
                historical_sql.sqlite_schema(cursor)
                saved = historical_sql.RunSQL(cursor, False).save(run)
                if historical_runs.OWNER_KEY in saved:
                    uri = historical_sql.sqlite_readback_uri(cursor)
            if historical_runs.OWNER_KEY in saved:
                historical_sql.confirm_run(
                    saved, lambda: sqlite3.connect(uri, uri=True), postgres=False
                )
            return deepcopy(saved)

    def admit_historical_ai_run(
        self,
        request: historical_dto.HistoricalAdmissionRequest,
        builder: historical_runs.Builder,
        *,
        admission: BaselineAdmission | None = None,
    ) -> tuple[dict[str, Any], bool]:
        request = historical_dto.checked_request(request)
        with BaselineLease(admission) as lease, self._historical_connection() as connection:
            with historical_sql.transaction(connection, postgres=False, write=True) as cursor:
                historical_sql.sqlite_schema(cursor)
                run, created = historical_sql.RunSQL(cursor, False).admit(request, builder, lease)
                uri = historical_sql.sqlite_readback_uri(cursor)
            historical_sql.confirm_run(run, lambda: sqlite3.connect(uri, uri=True), postgres=False)
            return run, created

    def get_ai_run_by_request(self, job_id: str, idempotency_key: str) -> dict[str, Any] | None:
        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=False) as cursor,
        ):
            historical_sql.sqlite_schema(cursor)
            return historical_sql.RunSQL(cursor, False).get(
                "analysis_job_id=? AND idempotency_key=?", (job_id, idempotency_key)
            )

    def get_ai_run(self, run_id: str) -> dict[str, Any] | None:
        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=False) as cursor,
        ):
            historical_sql.sqlite_schema(cursor)
            return historical_sql.RunSQL(cursor, False).get("run_id=?", (run_id,), compact=True)

    def list_ai_runs(self, job_id: str) -> list[dict[str, Any]]:
        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=False) as cursor,
        ):
            historical_sql.sqlite_schema(cursor)
            ids = cursor.execute(
                "SELECT rowid FROM ai_analysis_runs WHERE "
                "analysis_job_id=? ORDER BY created_at DESC",
                (job_id,),
            ).fetchall()
            store = historical_sql.RunSQL(cursor, False)
            return [
                cast(dict[str, Any], store.get("rowid=?", (row[0],), compact=True)) for row in ids
            ]

    def save_ai_assessment(self, assessment: dict[str, Any]) -> dict[str, Any]:
        from .historical_ai_descendants import SQLAccess, confirm_descendant

        with self._historical_connection() as connection:
            with historical_sql.transaction(connection, postgres=False, write=True) as cursor:
                saved = SQLAccess(cursor, False).save("A", assessment)
                if saved.get("baseline_mode") == "historical":
                    uri = historical_sql.sqlite_readback_uri(cursor)
            if saved.get("baseline_mode") == "historical":
                confirm_descendant(
                    "A", saved, lambda: sqlite3.connect(uri, uri=True), postgres=False
                )
            return saved

    def get_ai_assessment(self, assessment_id: str) -> dict[str, Any] | None:
        from .historical_ai_descendants import SQLAccess

        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=False) as cursor,
        ):
            return SQLAccess(cursor, False).get("A", assessment_id)

    def list_ai_assessments(self, run_id: str) -> list[dict[str, Any]]:
        from .historical_ai_descendants import SQLAccess

        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=False) as cursor,
        ):
            return SQLAccess(cursor, False).list("A", run_id)

    def save_ai_artifact(self, artifact: dict[str, Any]) -> dict[str, Any]:
        from .historical_ai_descendants import SQLAccess, confirm_descendant

        with self._historical_connection() as connection:
            with historical_sql.transaction(connection, postgres=False, write=True) as cursor:
                saved = SQLAccess(cursor, False).save("T", artifact)
                if saved.get("baseline_mode") == "historical":
                    uri = historical_sql.sqlite_readback_uri(cursor)
            if saved.get("baseline_mode") == "historical":
                confirm_descendant(
                    "T", saved, lambda: sqlite3.connect(uri, uri=True), postgres=False
                )
            return saved

    def get_ai_artifact(self, artifact_id: str) -> dict[str, Any] | None:
        from .historical_ai_descendants import SQLAccess

        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=False) as cursor,
        ):
            return SQLAccess(cursor, False).get("T", artifact_id)

    def list_ai_artifacts(self, assessment_id: str) -> list[dict[str, Any]]:
        from .historical_ai_descendants import SQLAccess

        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=False) as cursor,
        ):
            return SQLAccess(cursor, False).list("T", assessment_id)

    def save_ai_feedback(self, feedback: dict[str, Any]) -> dict[str, Any]:
        from .historical_ai_descendants import SQLAccess, confirm_descendant

        with self._historical_connection() as connection:
            with historical_sql.transaction(connection, postgres=False, write=True) as cursor:
                saved = SQLAccess(cursor, False).save("F", feedback)
                if saved.get("baseline_mode") == "historical":
                    uri = historical_sql.sqlite_readback_uri(cursor)
            if saved.get("baseline_mode") == "historical":
                confirm_descendant(
                    "F", saved, lambda: sqlite3.connect(uri, uri=True), postgres=False
                )
            return saved

    def list_ai_feedback(self, assessment_id: str) -> list[dict[str, Any]]:
        from .historical_ai_descendants import SQLAccess

        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=False) as cursor,
        ):
            return SQLAccess(cursor, False).list("F", assessment_id)

    def append_audit_event(self, kind: str, object_id: str, data: dict[str, Any]) -> None:
        with self._lock, self._sqlite_write():
            self.connection.execute(
                "INSERT INTO audit_events(kind,object_id,occurred_at,data) VALUES(?,?,?,?)",
                (kind, object_id, datetime.now().astimezone().isoformat(), self._serialize(data)),
            )

    def query_dashboard(self, generated_at: datetime) -> dict[str, Any]:
        with self._lock:
            return dashboard_storage.sqlite_dashboard(self, generated_at)

    def list_candidate_sets(self) -> dict[str, list[dict[str, Any]]]:
        with self._lock:
            return candidate_result_storage.sqlite_list_candidate_sets(self)

    def get_integration_settings(self) -> dict[str, Any] | None:
        return self._get("integration_settings", "global")

    def save_integration_settings(
        self, settings: dict[str, Any], expected_version: int
    ) -> tuple[dict[str, Any] | None, str]:
        with self._lock:
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                row = self.connection.execute(
                    "SELECT data FROM objects WHERE kind='integration_settings' AND id='global'"
                ).fetchone()
                current = json.loads(row[0]) if row else None
                if int((current or {}).get("version", 0)) != expected_version:
                    self.connection.commit()
                    return current, "CONFLICT"
                self.connection.execute(
                    "INSERT INTO objects(kind,id,data) VALUES('integration_settings','global',?) "
                    "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
                    (self._serialize(settings),),
                )
                self.connection.commit()
                return deepcopy(settings), "OK"
            except Exception:
                self.connection.rollback()
                raise

    def save_candidate_decision(self, decision: dict[str, Any]) -> dict[str, Any]:
        return self._put("candidate-decision", decision["id"], decision)

    def list_candidate_decisions(self, candidate_id: str | None = None) -> list[dict[str, Any]]:
        return candidate_workflow_storage.sqlite_list_candidate_decisions(self, candidate_id)

    def save_candidate_action(self, action: dict[str, Any]) -> dict[str, Any]:
        return self._put("candidate-action", action["id"], action)

    def list_candidate_actions(self, candidate_id: str | None = None) -> list[dict[str, Any]]:
        return candidate_workflow_storage.sqlite_list_candidate_actions(self, candidate_id)

    def save_candidate_ti_lookup(self, lookup: dict[str, Any]) -> dict[str, Any]:
        return self._put("candidate-ti-lookup", lookup["id"], lookup)

    def list_candidate_ti_lookups(self, candidate_id: str | None = None) -> list[dict[str, Any]]:
        return candidate_workflow_storage.sqlite_list_candidate_ti_lookups(self, candidate_id)

    def save_candidate_misp_action(self, action: dict[str, Any]) -> dict[str, Any]:
        return self._put("candidate-misp-action", action["id"], action)

    def claim_candidate_misp_action(self, action: dict[str, Any]) -> bool:
        with self._lock:
            return candidate_workflow_storage.sqlite_claim_candidate_misp_action(self, action)

    def list_candidate_misp_actions(self, candidate_id: str | None = None) -> list[dict[str, Any]]:
        return candidate_workflow_storage.sqlite_list_candidate_misp_actions(self, candidate_id)

    def list_candidate_workflow_records(
        self, candidate_ids: list[str]
    ) -> dict[str, list[dict[str, Any]]]:
        return candidate_workflow_storage.sqlite_list_candidate_workflow_records(
            self, candidate_ids
        )

    def update_candidate(self, candidate_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
        "Update a candidate by ID across all jobs."
        with self._lock, self.connection:
            return candidate_workflow_storage.sqlite_update_candidate(self, candidate_id, updates)

    def delete_candidate(self, candidate_id: str) -> bool:
        "Delete a candidate by ID across all jobs."
        with self._lock, self.connection:
            return candidate_workflow_storage.sqlite_delete_candidate(self, candidate_id)

    def save_flow_label(self, label: dict[str, Any]) -> dict[str, Any]:
        return self._put("flow_label", label["id"], label)

    def list_flow_labels(self, job_id: str | None = None) -> list[dict[str, Any]]:
        labels = self._list("flow_label")
        if job_id is not None:
            labels = [label for label in labels if label.get("job_id") == job_id]
        return sorted(labels, key=lambda item: str(item["created_at"]))

    def save_payload_signature(self, signature: dict[str, Any]) -> dict[str, Any]:
        return self._put("payload_signature", signature["id"], signature)

    def get_payload_signature(self, signature_id: str) -> dict[str, Any] | None:
        return self._get("payload_signature", signature_id)

    def list_payload_signatures(self) -> list[dict[str, Any]]:
        return sorted(
            self._list("payload_signature"),
            key=lambda item: str(item["created_at"]),
        )

    def delete_payload_signature(self, signature_id: str) -> bool:
        with self._lock, self._sqlite_write():
            cursor = self.connection.execute(
                "DELETE FROM objects WHERE kind='payload_signature' AND id=?", (signature_id,)
            )
            return cursor.rowcount > 0

    def save_allowlist(self, entry: dict[str, Any]) -> dict[str, Any]:
        return self._put("allowlist", entry["id"], entry)

    def list_allowlist(self) -> list[dict[str, Any]]:
        return self._list("allowlist")

    def delete_allowlist(self, entry_id: str) -> bool:
        with self._lock:
            with self._sqlite_write():
                cursor = self.connection.execute(
                    "DELETE FROM objects WHERE kind='allowlist' AND id=?", (entry_id,)
                )
            return cursor.rowcount > 0

    def _check_export_insert_locked(self, export: dict[str, Any]) -> None:
        # A late producer cannot refill a slot freed by lease recovery. Direct
        # saves without a lifecycle still follow the immutable insert contract.
        export_id = export["id"]
        job = self.get_pcap_export_job(export_id)
        if job is not None and not self._owns_export_stage(job, export):
            raise ArtifactAlreadyExistsError(f"export lifecycle already owns: {export_id}")
        existing = self.connection.execute(
            "SELECT 1 FROM objects WHERE kind='export' AND id=?", (export_id,)
        ).fetchone()
        if existing is not None:
            raise ArtifactAlreadyExistsError(f"export already exists: {export_id}")

    def save_export(self, export: dict[str, Any], content: bytes) -> dict[str, Any] | None:
        return self.save_export_stream(export, iter((content,)), size_hint=len(content))

    def save_export_stream(
        self, export: dict[str, Any], chunks: Iterable[bytes], *, size_hint: int
    ) -> dict[str, Any] | None:
        if size_hint < 0:
            raise ArtifactProducerError("artifact size hint must be non-negative")
        with self._lock:
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                parent = self.connection.execute(
                    "SELECT 1 FROM objects WHERE kind='job' AND id=?",
                    (str(export["job_id"]),),
                ).fetchone()
                if parent is None:
                    self.connection.commit()
                    return None
                self._check_export_insert_locked(export)
                self.connection.execute(
                    "INSERT INTO objects(kind,id,data) VALUES('export',?,?)",
                    (export["id"], self._serialize(export)),
                )
                self.connection.execute(
                    "INSERT INTO export_blobs(export_id,content) VALUES(?,zeroblob(?))",
                    (export["id"], size_hint),
                )
                row = self.connection.execute(
                    "SELECT rowid FROM export_blobs WHERE export_id=?", (export["id"],)
                ).fetchone()
                if row is None:
                    raise ArtifactStorageError("artifact blob row disappeared")
                digest = hashlib.sha256()
                size = 0
                blob = self.connection.blobopen(
                    "export_blobs", "content", int(row[0]), readonly=False
                )
                stream_error: Exception | None = None
                try:
                    iterator = iter(chunks)
                    while True:
                        try:
                            chunk = next(iterator)
                        except StopIteration:
                            break
                        except Exception as exc:
                            raise ArtifactProducerError("artifact producer failed") from exc
                        if type(chunk) is not bytes:
                            raise ArtifactProducerError(
                                "artifact chunks must be exact bytes values"
                            )
                        if not chunk:
                            continue
                        size += len(chunk)
                        if size > size_hint:
                            raise ArtifactProducerError(
                                "artifact producer yielded more than size hint"
                            )
                        try:
                            blob.write(chunk)
                        except Exception as exc:
                            raise ArtifactStorageError("SQLite artifact blob write failed") from exc
                        digest.update(chunk)
                except Exception as exc:
                    stream_error = exc
                try:
                    blob.close()
                except Exception as exc:
                    if stream_error is None:
                        raise ArtifactStorageError("SQLite artifact blob close failed") from exc
                if stream_error is not None:
                    raise stream_error
                if size != size_hint:
                    raise ArtifactProducerError("artifact producer ended before size hint")
                stored = {
                    **deepcopy(export),
                    "size_bytes": size,
                    "sha256": digest.hexdigest(),
                }
                self.connection.execute(
                    "UPDATE objects SET data=? WHERE kind='export' AND id=?",
                    (self._serialize(stored), export["id"]),
                )
                self.connection.commit()
                return deepcopy(stored)
            except (ArtifactProducerError, ArtifactAlreadyExistsError):
                self.connection.rollback()
                raise
            except Exception as exc:
                self.connection.rollback()
                if isinstance(exc, ArtifactStorageError):
                    raise
                raise ArtifactStorageError("SQLite artifact persistence failed") from exc

    def get_export_metadata(self, export_id: str) -> dict[str, Any] | None:
        try:
            metadata = self._get("export", export_id)
            return None if metadata is not None and metadata.get("published") is False else metadata
        except ArtifactStorageError:
            raise
        except Exception as exc:
            raise ArtifactStorageError("SQLite export metadata lookup failed") from exc

    def open_export_stream(
        self, export_id: str
    ) -> tuple[dict[str, Any], AbstractContextManager[Iterator[bytes]]] | None:
        try:
            with self._lock:
                metadata = self._get("export", export_id)
                if metadata is not None and metadata.get("published") is False:
                    return None
                if metadata is None:
                    return None
                row = self.connection.execute(
                    "SELECT rowid FROM export_blobs WHERE export_id=?", (export_id,)
                ).fetchone()
                if row is None:
                    raise ArtifactMissingError(f"artifact content is missing: {export_id}")
                rowid = int(row[0])
        except ArtifactMissingError:
            raise
        except ArtifactStorageError:
            raise
        except Exception as exc:
            raise ArtifactStorageError("SQLite export stream resolution failed") from exc

        @contextmanager
        def opened() -> Iterator[Iterator[bytes]]:
            self._lock.acquire()
            blob: Any = None
            lock_held = True
            closed = False

            def close() -> None:
                nonlocal closed, lock_held
                if closed:
                    return
                closed = True
                failure: Exception | None = None
                try:
                    if blob is not None:
                        blob.close()
                except Exception as exc:
                    failure = exc
                finally:
                    if lock_held:
                        lock_held = False
                        self._lock.release()
                if failure is not None:
                    raise ArtifactStorageError("SQLite artifact blob close failed") from failure

            class OwnedIterator(Iterator[bytes]):
                def __next__(self) -> bytes:
                    if closed:
                        raise StopIteration
                    try:
                        chunk = blob.read(_DEFAULT_ARTIFACT_CHUNK_SIZE)
                        if type(chunk) is not bytes:
                            raise ArtifactStorageError(
                                "SQLite artifact reader returned a non-bytes chunk"
                            )
                        if not chunk:
                            close()
                            raise StopIteration
                        return chunk
                    except StopIteration:
                        raise
                    except ArtifactStorageError:
                        try:
                            close()
                        except ArtifactStorageError:
                            pass
                        raise
                    except Exception as exc:
                        try:
                            close()
                        except ArtifactStorageError:
                            pass
                        raise ArtifactStorageError("SQLite artifact read failed") from exc

                def close(self) -> None:
                    close()

            try:
                blob = self.connection.blobopen("export_blobs", "content", rowid, readonly=True)
                owned = OwnedIterator()
                try:
                    yield owned
                except BaseException:
                    try:
                        owned.close()
                    except ArtifactStorageError:
                        pass
                    raise
                else:
                    owned.close()
            except ArtifactError:
                raise
            except Exception as exc:
                try:
                    close()
                except ArtifactStorageError:
                    pass
                raise ArtifactStorageError("SQLite artifact read failed") from exc
            finally:
                if not closed:
                    close()

        return metadata, opened()

    def get_export(self, export_id: str) -> tuple[dict[str, Any], bytes] | None:
        opened = self.open_export_stream(export_id)
        if opened is None:
            return None
        metadata, stream = opened
        with stream as chunks:
            return metadata, b"".join(chunks)

    def create_enrollment(self, enrollment: dict[str, Any]) -> dict[str, Any]:
        return self._put("enrollment", enrollment["enrollment_id"], enrollment)

    def get_enrollment(self, enrollment_id: str) -> dict[str, Any] | None:
        return self._get("enrollment", enrollment_id)

    def list_enrollments(self) -> list[dict[str, Any]]:
        return self._list("enrollment")

    def save_enrollment(self, enrollment: dict[str, Any]) -> dict[str, Any]:
        return self.create_enrollment(enrollment)

    def claim_enrollment(self, token_hash: str, now: datetime) -> tuple[dict[str, Any] | None, str]:
        with self._lock:
            row = self.connection.execute(
                "SELECT id,data FROM objects WHERE kind='enrollment' "
                "AND json_extract(data, '$.token_hash')=?",
                (token_hash,),
            ).fetchone()
            if row is None:
                return None, "NOT_FOUND"
            enrollment = json.loads(row[1])
            if enrollment.get("revoked_at") is not None:
                return enrollment, "REVOKED"
            if enrollment.get("claimed_at") is not None:
                return enrollment, "CLAIMED"
            if datetime.fromisoformat(enrollment["expires_at"]) <= now:
                return enrollment, "EXPIRED"
            enrollment["claimed_at"] = now.isoformat()
            self._put("enrollment", str(row[0]), enrollment)
            return enrollment, "OK"

    def save_sensor_credential(self, credential: dict[str, Any]) -> dict[str, Any]:
        return self._put("sensor_credential", credential["sensor_id"], credential)

    def get_sensor_credential(self, sensor_id: str) -> dict[str, Any] | None:
        return self._get("sensor_credential", sensor_id)

    def update_sensor_configuration(
        self, sensor_id: str, expected_version: int, configuration: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, str]:
        with self._lock:
            sensor = self.get_sensor(sensor_id)
            if sensor is None:
                return None, "NOT_FOUND"
            if sensor.get("config_version") != expected_version:
                return sensor, "CONFLICT"
            sensor.update(configuration)
            sensor["config_version"] = expected_version + 1
            return self.upsert_sensor(sensor), "OK"

    def update_sensor_heartbeat(
        self,
        sensor_id: str,
        fields: dict[str, Any],
        *,
        clock_skew_threshold_seconds: float | None = None,
        heartbeat_timeout_seconds: float | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            sensor = self.get_sensor(sensor_id)
            if sensor is None:
                return None
            sensor.update(fields)
            return self.upsert_sensor(sensor)

    def save_detector_weight_preset(self, preset: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            return detector_preset_storage.sqlite_save(self, preset)

    def get_detector_weight_preset(self, preset_id: str) -> dict[str, Any] | None:
        return self._get("detector_weight_preset", preset_id)

    def update_detector_weight_preset(
        self, preset_id: str, updates: dict[str, Any], *, set_as_default: bool = False
    ) -> dict[str, Any] | None:
        with self._lock:
            return detector_preset_storage.sqlite_update(
                self, preset_id, updates, set_as_default=set_as_default
            )

    def list_detector_weight_presets(self) -> list[dict[str, Any]]:
        with self._lock:
            return self._list("detector_weight_preset")

    def delete_detector_weight_preset(self, preset_id: str) -> bool:
        with self._lock:
            return detector_preset_storage.sqlite_delete(self, preset_id)

    def set_default_detector_weight_preset(self, preset_id: str) -> dict[str, Any] | None:
        with self._lock:
            return detector_preset_storage.sqlite_set_default(self, preset_id)
