"""SQLite jobs, capture storage and export queue operations."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Callable
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

from c2hunter_analysis.pcap_index import (
    PCAP_OFFSET_INDEX_PARSER_CONTRACT_VERSION,
    PCAP_OFFSET_INDEX_SCHEMA_VERSION,
)

from . import job_history
from ._capture_delivery_rows import delivery_kind
from ._capture_policy import (
    _AI_TERMINAL_STATUSES,
    _JOB_TERMINAL_STATUSES,
    _bytes_source,
    _claim_pcap_preparation_metadata,
    _exhaust_pcap_preparation_metadata,
    _owns_pcap_preparation,
    _pcap_export_admission_matches,
    _pcap_export_snapshot,
)
from ._job_lifecycle import terminal_metadata
from ._posting_index_storage import PostingIndexQueueRepositoryMixin
from ._sqlite_objects import SQLiteObjectStore
from .capture_source import CaptureSource
from .pcap_attack_guidance_schema import project_job_guidance, validate_job_guidance
from .pcap_export_store import ExportQueueStorageError, RepositoryQueueStore
from .pcap_indexed_export import (
    CaptureByteRange,
    CaptureRangeMissing,
    CaptureRangeShortRead,
    CaptureRangeUnavailable,
    CaptureRangeVersionDrift,
)
from .pcap_offset_index import (
    CaptureSourceVersion,
)
from .pcap_offset_index_queue import (
    eligible_live_segment,
)

_T = TypeVar("_T")


def _is_retained_export(
    lifecycle_job: dict[str, Any] | None, attempt: int, artifact: dict[str, Any]
) -> bool:
    return bool(
        lifecycle_job is not None
        and lifecycle_job.get("status") in {"COMPLETED", "FAILED"}
        and int(lifecycle_job.get("attempt", 0)) == attempt
        and isinstance(artifact.get("sha256"), str)
        and isinstance(artifact.get("size_bytes"), int)
        and lifecycle_job.get("sha256") == artifact.get("sha256")
        and lifecycle_job.get("size_bytes") == artifact.get("size_bytes")
    )


class SQLiteJobStorage(SQLiteObjectStore, PostingIndexQueueRepositoryMixin):
    def snapshot_pcap_export_source(
        self,
        job_id: str,
        canonical_request: dict[str, Any],
        effective_limits: dict[str, int],
    ) -> dict[str, Any] | None:
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                snapshot = _pcap_export_snapshot(self, job_id, canonical_request, effective_limits)
                self.connection.commit()
                return snapshot
            except Exception:
                self.connection.rollback()
                raise

    def validate_pcap_export_admission(self, job: dict[str, Any]) -> bool:
        with self._lock:
            return _pcap_export_admission_matches(self, job)

    def _pcap_store(self) -> RepositoryQueueStore:
        return RepositoryQueueStore(self)

    def _pcap_storage_call(self, operation: Callable[[], _T]) -> _T:
        try:
            return operation()
        except ExportQueueStorageError:
            raise
        except sqlite3.Error as exc:
            raise ExportQueueStorageError("PCAP export lifecycle storage unavailable") from exc

    def enqueue_pcap_export_job(
        self, job: dict[str, Any], *, capacity: int, per_principal_limit: int
    ) -> tuple[dict[str, Any], bool]:
        return self._pcap_storage_call(
            lambda: self._pcap_store().enqueue(
                job, capacity=capacity, per_principal_limit=per_principal_limit
            )
        )

    def get_pcap_export_job(self, export_id: str) -> dict[str, Any] | None:
        return self._pcap_storage_call(lambda: self._pcap_store().get(export_id))

    def find_pcap_export_job(
        self, principal_scope: str, idempotency_key: str, request_fingerprint: str
    ) -> dict[str, Any] | None:
        def find() -> dict[str, Any] | None:
            with self._lock:
                row = self.connection.execute(
                    "SELECT data FROM pcap_export_jobs WHERE principal_scope=? "
                    "AND idempotency_key=?",
                    (principal_scope, idempotency_key),
                ).fetchone()
            found = json.loads(row[0]) if row is not None else None
            if found is not None and found.get("request_fingerprint") != request_fingerprint:
                raise ValueError("idempotency_conflict")
            return found

        return self._pcap_storage_call(find)

    def count_pcap_export_jobs_by_status(self) -> dict[str, int]:
        def count() -> dict[str, int]:
            with self._lock:
                rows = self.connection.execute(
                    "SELECT status,COUNT(*) FROM pcap_export_jobs "
                    "WHERE status IN ('QUEUED','RUNNING') GROUP BY status"
                ).fetchall()
            found = {str(status): int(value) for status, value in rows}
            return {status: found.get(status, 0) for status in ("QUEUED", "RUNNING")}

        return self._pcap_storage_call(count)

    def claim_pcap_export_job(
        self, *, now: datetime | None = None, lease_seconds: int = 120
    ) -> dict[str, Any] | None:
        return self._pcap_storage_call(
            lambda: self._pcap_store().claim(now=now, lease_seconds=lease_seconds)
        )

    def heartbeat_pcap_export_job(
        self, export_id: str, *, attempt: int, lease_token: str, lease_seconds: int
    ) -> bool:
        return self._pcap_storage_call(
            lambda: self._pcap_store().heartbeat(
                export_id, attempt=attempt, lease_token=lease_token, lease_seconds=lease_seconds
            )
        )

    def progress_pcap_export_job(
        self,
        export_id: str,
        *,
        attempt: int,
        lease_token: str,
        progress: dict[str, Any],
    ) -> bool:
        return self._pcap_storage_call(
            lambda: self._pcap_store().progress(
                export_id, attempt=attempt, lease_token=lease_token, progress=progress
            )
        )

    def complete_pcap_export_job(
        self,
        export_id: str,
        *,
        attempt: int,
        lease_token: str,
        artifact: dict[str, Any],
    ) -> bool:
        return self._pcap_storage_call(
            lambda: self._pcap_store().complete(
                export_id, attempt=attempt, lease_token=lease_token, artifact=artifact
            )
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
        return self._pcap_storage_call(
            lambda: self._pcap_store().retry_or_fail(
                export_id,
                attempt=attempt,
                lease_token=lease_token,
                transient=transient,
                error_code=error_code,
                error=error,
                retry_base_seconds=retry_base_seconds,
            )
        )

    def cancel_pcap_export_job(
        self, export_id: str, *, reason: str | None = None
    ) -> dict[str, Any]:
        return self._pcap_storage_call(lambda: self._pcap_store().cancel(export_id, reason=reason))

    def recover_pcap_export_jobs(self, *, now: datetime | None = None) -> int:
        return self._pcap_storage_call(lambda: self._pcap_store().recover_expired(now=now))

    def has_active_pcap_exports(self, job_id: str) -> bool:
        return bool(
            self._pcap_storage_call(
                lambda: self.connection.execute(
                    "SELECT 1 FROM pcap_export_jobs WHERE (json_extract(data,'$.job_id')=? "
                    "OR json_extract(data,'$.source_job_id')=? "
                    "OR EXISTS (SELECT 1 FROM json_each(data,'$.provenance_job_ids') "
                    "WHERE value=?)) "
                    "AND status IN ('QUEUED','RUNNING') LIMIT 1",
                    (job_id, job_id, job_id),
                ).fetchone()
            )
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

    @staticmethod
    def _owns_export_stage(job: dict[str, Any], stage: dict[str, Any]) -> bool:
        return bool(
            job.get("status") == "RUNNING"
            and job["id"] == stage.get("id")
            and job["job_id"] == stage.get("job_id")
            and job.get("object_key") is None
            and stage.get("published") is False
            and type(stage.get("attempt")) is int
            and type(job.get("attempt")) is int
            and job["attempt"] == stage["attempt"]
            and isinstance(job.get("lease_token"), str)
            and job["lease_token"]
            and job["lease_token"] == stage.get("lease_token")
        )

    def _retire_interrupted_export_locked(self, job: dict[str, Any]) -> None:
        """Use the queue's BEGIN IMMEDIATE, never an independent cleanup commit."""
        export_id = job["id"]
        stage = self._get("export", export_id)
        if (
            stage is None
            or stage.get("object_key") is not None
            or not self._owns_export_stage(job, stage)
        ):
            return
        self.connection.execute("DELETE FROM export_blobs WHERE export_id=?", (export_id,))
        self.connection.execute("DELETE FROM objects WHERE kind='export' AND id=?", (export_id,))

    def compensate_pcap_export_artifact(
        self,
        export_id: str,
        *,
        attempt: int,
        lease_token: str,
        artifact: dict[str, Any],
    ) -> None:
        def compensate() -> None:
            with self._lock, self._sqlite_write():
                self.connection.execute("BEGIN IMMEDIATE")
                object_key = artifact.get("object_key")
                lifecycle = self.connection.execute(
                    "SELECT data FROM pcap_export_jobs WHERE export_id=?",
                    (export_id,),
                ).fetchone()
                lifecycle_job = json.loads(lifecycle[0]) if lifecycle is not None else None
                # The caller may have lost the completion reply. Check the
                # durable copy, including an accepted but hidden FAILED result.
                metadata = self._get("export", export_id)
                if metadata is None or _is_retained_export(lifecycle_job, attempt, metadata):
                    return
                if (
                    object_key
                    and lifecycle_job is not None
                    and lifecycle_job.get("object_key") == object_key
                ):
                    return
                if (
                    metadata.get("attempt") == attempt
                    and metadata.get("lease_token") == lease_token
                    and metadata.get("object_key") == object_key
                ):
                    self.connection.execute(
                        "DELETE FROM export_blobs WHERE export_id=?", (export_id,)
                    )
                    self.connection.execute(
                        "DELETE FROM objects WHERE kind='export' AND id=?", (export_id,)
                    )

        self._pcap_storage_call(compensate)

    def cleanup_pcap_export_orphans(
        self, *, now: datetime, max_age_seconds: int, limit: int
    ) -> list[str]:
        """Return removed object keys, or the local export IDs for keyless blobs."""

        def cleanup() -> list[str]:
            if limit <= 0:
                return []
            cutoff = (now - timedelta(seconds=max_age_seconds)).isoformat()
            with self._lock, self._sqlite_write(batch=True):
                # Select inside the write so another connection cannot acquire an
                # export between the ownership check and deletion. Even an unpublished
                # no-match result belongs to its lifecycle until terminal retention.
                rows = self.connection.execute(
                    """DELETE FROM objects WHERE kind='export' AND id IN (
                        SELECT a.id FROM objects AS a
                        WHERE a.kind='export' AND json_extract(a.data,'$.published')=0
                          AND json_extract(a.data,'$.created_at')<=?
                          AND NOT EXISTS (SELECT 1 FROM pcap_export_jobs WHERE export_id=a.id)
                          AND (json_extract(a.data,'$.object_key') IS NULL OR NOT EXISTS (
                              SELECT 1 FROM pcap_export_jobs AS job
                              WHERE json_extract(job.data,'$.object_key')=
                                    json_extract(a.data,'$.object_key')
                          ))
                        ORDER BY json_extract(a.data,'$.created_at'),a.id LIMIT ?
                    ) RETURNING json_extract(data,'$.created_at'), id,
                                json_extract(data,'$.object_key')""",
                    (cutoff, limit),
                ).fetchall()
                # RETURNING does not guarantee the selection order.
                removed = []
                for _, export_id, object_key in sorted(rows):
                    self.connection.execute(
                        "DELETE FROM export_blobs WHERE export_id=?", (export_id,)
                    )
                    removed.append(str(object_key or export_id))
                return removed

        return self._pcap_storage_call(cleanup)

    def retain_pcap_export_jobs(
        self,
        *,
        now: datetime,
        max_age_seconds: int,
        max_count: int,
        max_artifact_bytes: int,
    ) -> list[str]:
        return self._pcap_storage_call(
            lambda: self._pcap_store().retain_terminal(
                now=now,
                max_age_seconds=max_age_seconds,
                max_count=max_count,
                max_artifact_bytes=max_artifact_bytes,
            )
        )

    def create_job(
        self, job: dict[str, Any], *, before_create: Callable[[], object] | None = None
    ) -> tuple[dict[str, Any], bool]:
        validate_job_guidance(job)
        with self._lock, self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            row = self.connection.execute(
                "SELECT job_id FROM idempotency WHERE key=?", (job["idempotency_key"],)
            ).fetchone()
            if row:
                existing = self.get_job(row[0])
                if existing is None:
                    raise RuntimeError("idempotency ledger references missing job")
                return existing, False
            if before_create is not None:
                before_create()
            self._save_job_parts(job)
            self.connection.execute(
                "INSERT INTO idempotency(key,job_id) VALUES(?,?)",
                (job["idempotency_key"], job["id"]),
            )
            return deepcopy(job), True

    def save_job(self, job: dict[str, Any]) -> dict[str, Any]:
        validate_job_guidance(job)
        with self._lock, self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            self._save_job_parts(job)
            return deepcopy(job)

    def save_job_metadata(self, job: dict[str, Any]) -> dict[str, Any]:
        validate_job_guidance(job)
        metadata = {
            key: value
            for key, value in job.items()
            if key not in {"flow_records", "payload_signatures"}
        }
        return self._put("job", job["id"], metadata)

    def transition_job_terminal(self, job: dict[str, Any]) -> bool:
        validate_job_guidance(job)
        if job.get("status") not in _JOB_TERMINAL_STATUSES:
            raise ValueError("terminal transition requires a terminal target status")
        with self._lock, self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            row = self.connection.execute(
                "SELECT data FROM objects WHERE kind='job' AND id=?", (str(job["id"]),)
            ).fetchone()
            current = json.loads(row[0]) if row is not None else None
            if current is None or current.get("status") in _JOB_TERMINAL_STATUSES:
                return False
            metadata = terminal_metadata(job, current)
            cursor = self.connection.execute(
                "UPDATE objects SET data=? WHERE kind='job' AND id=?",
                (self._serialize(metadata), str(job["id"])),
            )
            return cursor.rowcount == 1

    def complete_job_with_candidates(
        self, job: dict[str, Any], candidates: list[dict[str, Any]]
    ) -> bool:
        validate_job_guidance(job)
        if job.get("status") not in {"COMPLETED", "PARTIALLY_COMPLETED"}:
            raise ValueError("successful publication requires a successful terminal status")
        if type(job.get("candidate_count")) is not int or job["candidate_count"] != len(candidates):
            raise ValueError("candidate_count must match candidates")
        with self._lock, self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            row = self.connection.execute(
                "SELECT data FROM objects WHERE kind='job' AND id=?", (str(job["id"]),)
            ).fetchone()
            current = json.loads(row[0]) if row is not None else None
            if current is None or current.get("status") in _JOB_TERMINAL_STATUSES:
                return False
            metadata = terminal_metadata(job, current)
            self.connection.execute("DELETE FROM candidate_records WHERE job_id=?", (job["id"],))
            self.connection.executemany(
                "INSERT INTO candidate_records("
                "candidate_id,job_id,position,score,severity,excluded,data"
                ") VALUES(?,?,?,?,?,?,?)",
                [
                    (
                        str(candidate["id"]),
                        str(job["id"]),
                        position,
                        int(candidate.get("score", 0)),
                        str(candidate.get("severity", "")),
                        int(bool(candidate.get("excluded", False))),
                        self._serialize(candidate),
                    )
                    for position, candidate in enumerate(candidates)
                ],
            )
            self.connection.execute(
                "UPDATE objects SET data=? WHERE kind='job' AND id=?",
                (self._serialize(metadata), str(job["id"])),
            )
            for kind, value in (("job", metadata), ("candidates", candidates)):
                self.connection.execute(
                    "INSERT INTO audit_events(kind,object_id,occurred_at,data) VALUES(?,?,?,?)",
                    (kind, str(job["id"]), datetime.now(UTC).isoformat(), self._serialize(value)),
                )
            return True

    def mark_analysis_started(
        self,
        job_id: str,
        occurred_at: str,
        *,
        attempt: int | None = None,
        lease_token: str | None = None,
    ) -> bool:
        with self._lock, self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            row = self.connection.execute(
                "SELECT data FROM objects WHERE kind='job' AND id=?", (job_id,)
            ).fetchone()
            current = json.loads(row[0]) if row is not None else None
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
            cursor = self.connection.execute(
                "UPDATE objects SET data=? WHERE kind='job' AND id=?",
                (self._serialize(current), job_id),
            )
            return cursor.rowcount == 1

    def read_ddos_reference(self, job_id: str, dataset_id: str) -> dict[str, Any]:
        from .ddos_reference import ReferenceError, sqlite_read

        with self._lock:
            if self.connection.in_transaction:
                raise ReferenceError("DDOS_REFERENCE_BUSY")
            self.connection.execute("BEGIN")
            try:
                return sqlite_read(self.connection, job_id, dataset_id)
            finally:
                self.connection.rollback()

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self.get_job_summary(job_id)
            if job is None:
                return None
            row = self.connection.execute(
                "SELECT data FROM job_flow_records WHERE job_id=?", (job_id,)
            ).fetchone()
            job["flow_records"] = json.loads(row[0]) if row else []
            row = self.connection.execute(
                "SELECT data FROM job_payload_signatures WHERE job_id=?", (job_id,)
            ).fetchone()
            job["payload_signatures"] = json.loads(row[0]) if row else []
            return job

    def get_job_by_idempotency(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.connection.execute(
                "SELECT o.data FROM idempotency i JOIN objects o ON o.id=i.job_id "
                "AND o.kind='job' WHERE i.key=?",
                (key,),
            ).fetchone()
            return json.loads(row[0]) if row is not None else None

    def get_job_summary(self, job_id: str) -> dict[str, Any] | None:
        job = self._get("job", job_id)
        return project_job_guidance(job) if job is not None else None

    def get_job_summaries(self, job_ids: list[str]) -> dict[str, dict[str, Any]]:
        selected = list(dict.fromkeys(job_ids))
        if not selected:
            return {}
        placeholders = ",".join("?" for _ in selected)
        with self._lock:
            rows = self.connection.execute(
                f"SELECT id,data FROM objects WHERE kind='job' AND id IN ({placeholders})",  # noqa: S608 -- placeholders contain only generated question marks
                selected,
            ).fetchall()
            return {
                str(row[0]): project_job_guidance(json.loads(row[1]), compact=True) for row in rows
            }

    def query_job_page(self, query: job_history.HistoryQuery) -> dict[str, Any]:
        with self._lock:
            return job_history.sqlite_page(self.connection, query)

    def list_jobs(self) -> list[dict[str, Any]]:
        return [project_job_guidance(job, compact=True) for job in self._list("job")]

    def claim_pcap_preparation(
        self, *, now: datetime, lease_seconds: int, max_attempts: int = 3
    ) -> dict[str, Any] | None:
        del now
        with self._lock, self.connection:
            authoritative_now = self._lease_clock()
            self.connection.execute("BEGIN IMMEDIATE")
            rows = self.connection.execute(
                "SELECT id,data FROM objects WHERE kind='job' "
                "AND json_extract(data,'$.mode')='PCAP_UPLOAD' "
                "AND json_extract(data,'$.processing.phase') IN "
                "('UPLOAD_STORED','PARSING','ANALYSIS_ENQUEUE_PENDING') "
                "ORDER BY json_extract(data,'$.created_at'),id"
            ).fetchall()
            for row in rows:
                raw_job = json.loads(row[1])
                exhausted = _exhaust_pcap_preparation_metadata(
                    raw_job, now=authoritative_now, max_attempts=max_attempts
                )
                if exhausted is not None:
                    self.connection.execute(
                        "UPDATE objects SET data=? WHERE kind='job' AND id=?",
                        (self._serialize(exhausted), str(row[0])),
                    )
                    continue
                claimed = _claim_pcap_preparation_metadata(
                    raw_job,
                    now=authoritative_now,
                    lease_seconds=lease_seconds,
                    max_attempts=max_attempts,
                )
                if claimed is None:
                    continue
                self.connection.execute(
                    "UPDATE objects SET data=? WHERE kind='job' AND id=?",
                    (self._serialize(claimed), str(row[0])),
                )
                signature_row = self.connection.execute(
                    "SELECT data FROM job_payload_signatures WHERE job_id=?", (str(row[0]),)
                ).fetchone()
                claimed["payload_signatures"] = (
                    json.loads(signature_row[0]) if signature_row is not None else []
                )
                flow_row = self.connection.execute(
                    "SELECT data FROM job_flow_records WHERE job_id=?", (str(row[0]),)
                ).fetchone()
                claimed["flow_records"] = json.loads(flow_row[0]) if flow_row is not None else []
                return claimed
        return None

    def renew_pcap_preparation(
        self, job_id: str, *, attempt: int, lease_token: str, lease_seconds: int
    ) -> bool:
        with self._lock, self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            row = self.connection.execute(
                "SELECT data FROM objects WHERE kind='job' AND id=?", (job_id,)
            ).fetchone()
            current = json.loads(row[0]) if row is not None else None
            now = self._lease_clock()
            if current is None or not _owns_pcap_preparation(
                current,
                attempt=attempt,
                lease_token=lease_token,
                now=now,
                phases=frozenset({"PARSING", "ANALYSIS_ENQUEUE_PENDING"}),
            ):
                return False
            processing = dict(current["processing"])
            processing["lease_expires_at"] = (now + timedelta(seconds=lease_seconds)).isoformat()
            processing["updated_at"] = now.isoformat()
            current["processing"] = processing
            self.connection.execute(
                "UPDATE objects SET data=? WHERE kind='job' AND id=?",
                (self._serialize(current), job_id),
            )
            return True

    def publish_pcap_preparation(
        self,
        job: dict[str, Any],
        *,
        attempt: int,
        lease_token: str,
    ) -> bool:
        with self._lock, self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            row = self.connection.execute(
                "SELECT data FROM objects WHERE kind='job' AND id=?", (str(job["id"]),)
            ).fetchone()
            current = json.loads(row[0]) if row is not None else None
            if current is None or not _owns_pcap_preparation(
                current, attempt=attempt, lease_token=lease_token, now=self._lease_clock()
            ):
                return False
            metadata = {
                key: value
                for key, value in job.items()
                if key not in {"flow_records", "payload_signatures"}
            }
            metadata_processing = dict(metadata["processing"])
            current_processing = dict(current["processing"])
            metadata_processing["lease_expires_at"] = current_processing["lease_expires_at"]
            metadata_processing["lease_token"] = current_processing["lease_token"]
            metadata["processing"] = metadata_processing
            self.connection.execute(
                "UPDATE objects SET data=? WHERE kind='job' AND id=?",
                (self._serialize(metadata), str(job["id"])),
            )
            self.connection.execute(
                "INSERT INTO job_flow_records(job_id,data) VALUES(?,?) "
                "ON CONFLICT(job_id) DO UPDATE SET data=excluded.data",
                (str(job["id"]), self._serialize(job.get("flow_records", []))),
            )
            return True

    def complete_pcap_preparation(
        self, job: dict[str, Any], *, attempt: int, lease_token: str
    ) -> bool:
        with self._lock, self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            row = self.connection.execute(
                "SELECT data FROM objects WHERE kind='job' AND id=?", (str(job["id"]),)
            ).fetchone()
            current = json.loads(row[0]) if row is not None else None
            if current is None or not _owns_pcap_preparation(
                current,
                attempt=attempt,
                lease_token=lease_token,
                now=self._lease_clock(),
                phases=frozenset({"ANALYSIS_ENQUEUE_PENDING"}),
            ):
                return False
            metadata = {
                key: value
                for key, value in job.items()
                if key not in {"flow_records", "payload_signatures"}
            }
            self.connection.execute(
                "UPDATE objects SET data=? WHERE kind='job' AND id=?",
                (self._serialize(metadata), str(job["id"])),
            )
            return True

    def fail_pcap_preparation(self, job: dict[str, Any], *, attempt: int, lease_token: str) -> bool:
        with self._lock, self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            row = self.connection.execute(
                "SELECT data FROM objects WHERE kind='job' AND id=?", (str(job["id"]),)
            ).fetchone()
            current = json.loads(row[0]) if row is not None else None
            if current is None or not _owns_pcap_preparation(
                current, attempt=attempt, lease_token=lease_token, now=self._lease_clock()
            ):
                return False
            metadata = {
                key: value
                for key, value in job.items()
                if key not in {"flow_records", "payload_signatures"}
            }
            self.connection.execute(
                "UPDATE objects SET data=? WHERE kind='job' AND id=?",
                (self._serialize(metadata), str(job["id"])),
            )
            return True

    def list_active_live_jobs(self) -> list[dict[str, Any]]:
        # The shared connection can see a CAPTURING proposal before the
        # idempotency INSERT commits. Serialize assignment with its writer.
        with self._lock:
            rows = self.connection.execute(
                "SELECT data FROM objects WHERE kind='job' "
                "AND json_extract(data, '$.mode')='LIVE' "
                "AND json_extract(data, '$.status') IN ('CAPTURING','UPLOADING') "
                "ORDER BY rowid"
            ).fetchall()
            return [json.loads(row[0]) for row in rows]

    def _delete_connection(self) -> sqlite3.Connection:
        # Called under _lock, before entering a context that can roll back on error.
        if self.connection.in_transaction or self.connection.autocommit is True:
            raise sqlite3.OperationalError("job deletion requires an idle connection")
        return self.connection

    def _delete_job_objects(self, job_id: str) -> None:
        self.connection.execute(
            "DELETE FROM objects WHERE kind='c2-manual-review-v1' AND id=?", (job_id,)
        )
        self.connection.execute("DELETE FROM objects WHERE kind='job' AND id=?", (job_id,))
        if self.connection.execute(
            "SELECT 1 FROM objects WHERE kind IN ('job','c2-manual-review-v1') AND id=?",
            (job_id,),
        ).fetchone():
            raise sqlite3.IntegrityError("incomplete job deletion")

    def _can_delete_job_locked(self, job_id: str) -> bool:
        if self.get_job(job_id) is None:
            return False
        row = self.connection.execute(
            "SELECT 1 FROM pcap_export_jobs "
            "WHERE (json_extract(data,'$.job_id')=? "
            "OR json_extract(data,'$.source_job_id')=? "
            "OR EXISTS (SELECT 1 FROM json_each(data,'$.provenance_job_ids') "
            "WHERE value=?)) "
            "AND status IN ('QUEUED','RUNNING') LIMIT 1",
            (job_id, job_id, job_id),
        ).fetchone()
        return row is None

    def delete_job(self, job_id: str) -> bool:
        with self._lock, self._delete_connection():
            self.connection.execute("BEGIN IMMEDIATE")
            if not self._can_delete_job_locked(job_id):
                return False
            run_rows = self.connection.execute(
                "SELECT run_id,data FROM ai_analysis_runs WHERE analysis_job_id=?", (job_id,)
            ).fetchall()
            if any(
                json.loads(str(row[1])).get("status") not in _AI_TERMINAL_STATUSES
                for row in run_rows
            ):
                return False
            run_ids = [str(row[0]) for row in run_rows]
            assessment_ids: list[str] = []
            if run_ids:
                placeholders = ",".join("?" for _ in run_ids)
                assessment_rows = self.connection.execute(
                    f"SELECT assessment_id FROM ai_candidate_assessments "  # noqa: S608 -- generated placeholders only
                    f"WHERE ai_run_id IN ({placeholders})",
                    run_ids,
                ).fetchall()
                assessment_ids = [str(row[0]) for row in assessment_rows]
            if assessment_ids:
                placeholders = ",".join("?" for _ in assessment_ids)
                self.connection.execute(
                    f"DELETE FROM ai_feedback WHERE assessment_id IN ({placeholders})",  # noqa: S608 -- generated placeholders only
                    assessment_ids,
                )
                self.connection.execute(
                    f"DELETE FROM ai_generated_artifacts WHERE assessment_id IN ({placeholders})",  # noqa: S608 -- generated placeholders only
                    assessment_ids,
                )
            if run_ids:
                placeholders = ",".join("?" for _ in run_ids)
                self.connection.execute(
                    f"DELETE FROM ai_candidate_assessments WHERE ai_run_id IN ({placeholders})",  # noqa: S608 -- generated placeholders only
                    run_ids,
                )
            self.connection.execute(
                "DELETE FROM ai_analysis_runs WHERE analysis_job_id=?", (job_id,)
            )
            export_rows = self.connection.execute(
                "SELECT id FROM objects WHERE kind='export' AND json_extract(data, '$.job_id')=?",
                (job_id,),
            ).fetchall()
            export_ids = [str(row[0]) for row in export_rows]
            if export_ids:
                placeholders = ",".join("?" for _ in export_ids)
                self.connection.execute(
                    f"DELETE FROM export_blobs WHERE export_id IN ({placeholders})",  # noqa: S608 -- generated placeholders only
                    export_ids,
                )
                self.connection.execute(
                    f"DELETE FROM objects WHERE kind='export' AND id IN ({placeholders})",  # noqa: S608 -- generated placeholders only
                    export_ids,
                )
            self.connection.execute("DELETE FROM candidates WHERE job_id=?", (job_id,))
            self.connection.execute("DELETE FROM candidate_records WHERE job_id=?", (job_id,))
            self.connection.execute("DELETE FROM job_flow_records WHERE job_id=?", (job_id,))
            self.connection.execute("DELETE FROM job_payload_signatures WHERE job_id=?", (job_id,))
            self._delete_live_sources_locked(job_id)
            self.connection.execute(
                "DELETE FROM pcap_offset_index_generations WHERE source_kind='PCAP_UPLOAD' "
                "AND source_id=?",
                (job_id,),
            )
            self.connection.execute("DELETE FROM job_capture_blobs WHERE job_id=?", (job_id,))
            self.connection.execute(
                "DELETE FROM pcap_capture_source_versions WHERE source_kind='PCAP_UPLOAD' "
                "AND source_id=?",
                (job_id,),
            )
            self.connection.execute("DELETE FROM idempotency WHERE job_id=?", (job_id,))
            self.connection.execute(
                "DELETE FROM pcap_export_jobs WHERE json_extract(data,'$.job_id')=?", (job_id,)
            )
            self._delete_job_objects(job_id)
            self.connection.commit()
            return True

    def _delete_live_sources_locked(self, job_id: str) -> None:
        self.connection.execute("DELETE FROM objects WHERE kind=?", (delivery_kind(job_id),))
        live_segment_rows = self.connection.execute(
            "SELECT id FROM objects WHERE kind='sensor_pcap' "
            "AND json_extract(data,'$.analysis_job_id')=? ORDER BY id",
            (job_id,),
        ).fetchall()
        for row in live_segment_rows:
            segment_id = str(row[0])
            self.connection.execute(
                "DELETE FROM pcap_offset_index_jobs "
                "WHERE source_kind='LIVE_SEGMENT' AND source_id=?",
                (segment_id,),
            )
            self.connection.execute(
                "DELETE FROM pcap_capture_source_versions "
                "WHERE source_kind='LIVE_SEGMENT' AND source_id=?",
                (segment_id,),
            )
            self.connection.execute(
                "DELETE FROM pcap_offset_index_generations "
                "WHERE source_kind='LIVE_SEGMENT' AND source_id=?",
                (segment_id,),
            )
            self.connection.execute(
                "DELETE FROM sensor_pcap_blobs WHERE segment_id=?", (segment_id,)
            )
            self.connection.execute(
                "DELETE FROM objects WHERE kind='sensor_pcap' AND id=?", (segment_id,)
            )

    def delete_retained_source(self, job_id: str) -> bool:
        """Retention seam: metadata/index deletion shares the canonical job transaction."""
        return self.delete_job(job_id)

    def save_job_capture(self, job_id: str, content: bytes) -> None:
        with self._lock, self._sqlite_write(batch=True):
            digest = hashlib.sha256(content).hexdigest()
            self.connection.execute(
                "INSERT INTO job_capture_blobs(job_id,content) VALUES(?,?) "
                "ON CONFLICT(job_id) DO UPDATE SET content=excluded.content",
                (job_id, content),
            )
            self.connection.execute(
                "INSERT INTO pcap_capture_source_versions("
                "source_kind,source_id,object_key,source_version_id,source_size_bytes,source_sha256"
                ") VALUES('PCAP_UPLOAD',?,?,?,?,?) "
                "ON CONFLICT(source_kind,source_id) DO UPDATE SET "
                "object_key=excluded.object_key,source_version_id=excluded.source_version_id,"
                "source_size_bytes=excluded.source_size_bytes,source_sha256=excluded.source_sha256",
                (job_id, f"captures/{job_id}.pcap", f"sha256:{digest}", len(content), digest),
            )

    def publish_job_capture(self, job: dict[str, Any], content: bytes) -> dict[str, Any] | None:
        with self._lock, self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            job_id = str(job["id"])
            row = self.connection.execute(
                "SELECT data FROM objects WHERE kind='job' AND id=?", (job_id,)
            ).fetchone()
            current = json.loads(row[0]) if row is not None else None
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
            digest = hashlib.sha256(content).hexdigest()
            published_source = job.get("source")
            if (
                not isinstance(published_source, dict)
                or published_source.get("packet_bytes_retained") is not True
                or published_source.get("size_bytes") != len(content)
                or published_source.get("sha256") != digest
            ):
                raise ValueError("published capture metadata does not match content")
            self.connection.execute(
                "INSERT INTO job_capture_blobs(job_id,content) VALUES(?,?) "
                "ON CONFLICT(job_id) DO UPDATE SET content=excluded.content",
                (job_id, content),
            )
            self.connection.execute(
                "INSERT INTO pcap_capture_source_versions("
                "source_kind,source_id,object_key,source_version_id,source_size_bytes,source_sha256"
                ") VALUES('PCAP_UPLOAD',?,?,?,?,?) "
                "ON CONFLICT(source_kind,source_id) DO UPDATE SET "
                "object_key=excluded.object_key,source_version_id=excluded.source_version_id,"
                "source_size_bytes=excluded.source_size_bytes,source_sha256=excluded.source_sha256",
                (job_id, f"captures/{job_id}.pcap", f"sha256:{digest}", len(content), digest),
            )
            metadata = {
                key: value
                for key, value in job.items()
                if key not in {"flow_records", "payload_signatures"}
            }
            self.connection.execute(
                "UPDATE objects SET data=? WHERE kind='job' AND id=?",
                (self._serialize(metadata), job_id),
            )
            return deepcopy(job)

    def get_capture_source_version(self, job_id: str) -> CaptureSourceVersion | None:
        with self._lock:
            row = self.connection.execute(
                "SELECT source_kind,source_id,object_key,source_version_id,source_size_bytes,"
                "source_sha256 FROM pcap_capture_source_versions "
                "WHERE source_kind='PCAP_UPLOAD' AND source_id=?",
                (job_id,),
            ).fetchone()
        return CaptureSourceVersion(*row) if row is not None else None

    def read_capture_range(
        self, source: CaptureSourceVersion, byte_range: CaptureByteRange
    ) -> bytes:
        byte_range.validate_for_source(source)
        blob_table, blob_id = (
            ("job_capture_blobs", "job_id")
            if source.source_kind == "PCAP_UPLOAD"
            else ("sensor_pcap_blobs", "segment_id")
        )
        try:
            with self._lock:
                self.connection.execute("BEGIN")
                row = self.connection.execute(
                    "SELECT source_kind,source_id,object_key,source_version_id,"
                    "source_size_bytes,source_sha256 FROM pcap_capture_source_versions "
                    "WHERE source_kind=? AND source_id=?",
                    (source.source_kind, source.source_id),
                ).fetchone()
                if row is None:
                    self.connection.rollback()
                    raise CaptureRangeMissing("capture source row is missing")
                if CaptureSourceVersion(*row) != source:
                    self.connection.rollback()
                    raise CaptureRangeVersionDrift("capture source version changed")
                content_row = self.connection.execute(
                    f"SELECT substr(content, ?, ?) FROM {blob_table} WHERE {blob_id}=?",  # noqa: S608 -- table and identifier are selected from fixed internal constants
                    (byte_range.offset + 1, byte_range.length, source.source_id),
                ).fetchone()
                if content_row is None:
                    self.connection.rollback()
                    raise CaptureRangeMissing("capture object is missing")
                result = bytes(content_row[0])
                post = self.connection.execute(
                    "SELECT source_kind,source_id,object_key,source_version_id,"
                    "source_size_bytes,source_sha256 FROM pcap_capture_source_versions "
                    "WHERE source_kind=? AND source_id=?",
                    (source.source_kind, source.source_id),
                ).fetchone()
                self.connection.commit()
        except (CaptureRangeMissing, CaptureRangeVersionDrift):
            raise
        except sqlite3.Error as exc:
            self.connection.rollback()
            raise CaptureRangeUnavailable("SQLite capture range read failed") from exc
        if post is None:
            raise CaptureRangeMissing("capture source disappeared during range read")
        if CaptureSourceVersion(*post) != source:
            raise CaptureRangeVersionDrift("capture source changed during range read")
        if len(result) != byte_range.length:
            raise CaptureRangeShortRead("capture range returned fewer bytes than requested")
        return result

    def get_job_capture(self, job_id: str) -> bytes | None:
        source = self.open_job_capture(job_id)
        if source is None:
            return None
        with source:
            return b"".join(source.iter_chunks())

    def open_job_capture(self, job_id: str) -> CaptureSource | None:
        with self._lock:
            row = self.connection.execute(
                "SELECT content FROM job_capture_blobs WHERE job_id=?", (job_id,)
            ).fetchone()
            return _bytes_source(bytes(row[0])) if row else None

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
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                analysis_job_id = segment.get("analysis_job_id")
                job_row = (
                    self.connection.execute(
                        "SELECT data FROM objects WHERE kind='job' AND id=?",
                        (analysis_job_id,),
                    ).fetchone()
                    if analysis_job_id is not None
                    else None
                )
                job = json.loads(job_row[0]) if job_row is not None else None
                if require_open_job and analysis_job_id is not None:
                    if job is None or job.get("status") in _JOB_TERMINAL_STATUSES:
                        self.connection.commit()
                        return None, "JOB_CLOSED"
                row = self.connection.execute(
                    "SELECT data FROM objects WHERE kind='sensor_pcap' AND id=?",
                    (segment["id"],),
                ).fetchone()
                if row is not None:
                    existing = json.loads(row[0])
                    matches = all(
                        existing.get(field) == segment.get(field)
                        for field in ("sensor_id", "analysis_job_id", "sha256")
                    )
                    self.connection.commit()
                    return (existing, "EXISTS") if matches else (None, "CONFLICT")
                if max_total_bytes is not None and analysis_job_id is not None:
                    used_row = self.connection.execute(
                        "SELECT COALESCE("
                        "SUM(CAST(json_extract(data, '$.size_bytes') AS INTEGER)),0) "
                        "FROM objects WHERE kind='sensor_pcap' "
                        "AND json_extract(data, '$.analysis_job_id')=?",
                        (analysis_job_id,),
                    ).fetchone()
                    used = int(used_row[0] if used_row else 0)
                    if used + len(content) > max_total_bytes:
                        self.connection.commit()
                        return None, "LIMIT"
                stored = deepcopy(segment)
                if eligible_live_segment(job, stored):
                    stored["index_requested_at"] = datetime.now().astimezone().isoformat()
                    stored["index_intent_state"] = "PENDING"
                    stored["index_intent_schema_version"] = PCAP_OFFSET_INDEX_SCHEMA_VERSION
                    stored["index_intent_parser_contract_version"] = (
                        PCAP_OFFSET_INDEX_PARSER_CONTRACT_VERSION
                    )
                self.connection.execute(
                    "INSERT INTO objects(kind,id,data) VALUES('sensor_pcap',?,?)",
                    (segment["id"], self._serialize(stored)),
                )
                self.connection.execute(
                    "INSERT INTO sensor_pcap_blobs(segment_id,content) VALUES(?,?)",
                    (segment["id"], content),
                )
                self.connection.commit()
                return deepcopy(stored), "OK"
            except Exception:
                self.connection.rollback()
                raise

    def get_sensor_pcap(self, segment_id: str) -> tuple[dict[str, Any], bytes] | None:
        opened = self.open_sensor_pcap(segment_id)
        if opened is None:
            return None
        metadata, source = opened
        with source:
            return metadata, b"".join(source.iter_chunks())

    def open_sensor_pcap(self, segment_id: str) -> tuple[dict[str, Any], CaptureSource] | None:
        with self._lock:
            row = self.connection.execute(
                "SELECT objects.data,sensor_pcap_blobs.content FROM objects "
                "JOIN sensor_pcap_blobs ON sensor_pcap_blobs.segment_id=objects.id "
                "WHERE objects.kind='sensor_pcap' AND objects.id=?",
                (segment_id,),
            ).fetchone()
            if row is None:
                return None
            return json.loads(row[0]), _bytes_source(bytes(row[1]))

    def list_sensor_pcaps(self) -> list[dict[str, Any]]:
        return self._list("sensor_pcap")

    def list_sensor_pcaps_for_job(self, job_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.connection.execute(
                "SELECT data FROM objects WHERE kind='sensor_pcap' "
                "AND json_extract(data, '$.analysis_job_id')=? "
                "ORDER BY json_extract(data, '$.uploaded_at'),id",
                (job_id,),
            ).fetchall()
        return [json.loads(row[0]) for row in rows]
