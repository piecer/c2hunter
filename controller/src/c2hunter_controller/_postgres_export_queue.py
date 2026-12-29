"""PostgreSQL export admission, leasing, completion and retention."""

from __future__ import annotations

import json
import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, LiteralString, Protocol, TypeGuard
from uuid import uuid4

from c2hunter_controller.pcap_export_store import (
    TERMINAL_EXPORT_STATES,
    ExportPrincipalLimitError,
    ExportQueueFullError,
    ExportQueueStorageError,
    ExportSourceChangedError,
)
from c2hunter_controller.repositories import _pcap_export_snapshot as _default_snapshot

from ._postgres_session import (
    PostgresBlobKeys,
    PostgresSession,
    _serialize_shared_connection,
    deepcopy,
    logger,
)
from .minio_blob_store import _is_missing_object_error


class _SnapshotView(Protocol):
    def get_job_summary(self, value: str) -> dict[str, Any] | None: ...

    def list_sensor_pcaps_for_job(self, value: str) -> list[dict[str, Any]]: ...


# Production resolves its snapshot hook at the point of use inside each transaction.
_pcap_export_snapshot: Callable[
    [_SnapshotView, str, dict[str, Any], dict[str, int]], dict[str, Any] | None
] = _default_snapshot


class PostgresExportQueue(PostgresSession, PostgresBlobKeys):
    @_serialize_shared_connection
    def snapshot_pcap_export_source(
        self,
        job_id: str,
        canonical_request: dict[str, Any],
        effective_limits: dict[str, int],
    ) -> dict[str, Any] | None:
        connection = self.connection
        with self._lock, self._rollback_on_error(), connection.cursor() as cursor:
            cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")

            class AtomicSnapshotView:
                def get_job_summary(self, value: str) -> dict[str, Any] | None:
                    cursor.execute(
                        "SELECT data FROM controller_objects WHERE kind='job' AND id=%s",
                        (value,),
                    )
                    row = cursor.fetchone()
                    if row is None:
                        return None
                    data = row[0] if isinstance(row[0], dict) else json.loads(row[0])
                    return {key: item for key, item in data.items() if key != "flow_records"}

                def list_sensor_pcaps_for_job(self, value: str) -> list[dict[str, Any]]:
                    cursor.execute(
                        "SELECT data FROM controller_objects WHERE kind='sensor_pcap' "
                        "AND data->>'analysis_job_id'=%s ORDER BY data->>'uploaded_at',id",
                        (value,),
                    )
                    return [
                        row[0] if isinstance(row[0], dict) else json.loads(row[0])
                        for row in cursor.fetchall()
                    ]

            snapshot = _pcap_export_snapshot(
                AtomicSnapshotView(), job_id, canonical_request, effective_limits
            )
            connection.commit()
            return snapshot

    def validate_pcap_export_admission(self, job: dict[str, Any]) -> bool:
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
    def _queue_row(row: Any) -> dict[str, Any]:
        value = row[-1]
        return value if isinstance(value, dict) else json.loads(value)

    @staticmethod
    def _rollback_pcap_queue(connection: Any) -> None:
        try:
            connection.rollback()
        except Exception:
            logger.debug(
                "PCAP export queue rollback failed; preserving primary error", exc_info=True
            )

    @_serialize_shared_connection
    def enqueue_pcap_export_job(
        self, job: dict[str, Any], *, capacity: int, per_principal_limit: int
    ) -> tuple[dict[str, Any], bool]:
        connection = self.connection
        try:
            with self._lock, connection.cursor() as cursor:
                # One transaction-scoped lock serializes replay/conflict/coalescing,
                # both capacity counters, and insertion across all API processes.
                cursor.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                    ("pcap-export-admission",),
                )
                key = job.get("idempotency_key")
                if key is not None:
                    cursor.execute(
                        "SELECT data FROM pcap_export_jobs "
                        "WHERE principal_scope=%s AND idempotency_key=%s FOR UPDATE",
                        (job["principal_scope"], key),
                    )
                    row = cursor.fetchone()
                    if row is not None:
                        existing = self._queue_row(row)
                        if existing["request_fingerprint"] != job["request_fingerprint"]:
                            raise ValueError("idempotency_conflict")
                        connection.commit()
                        return existing, False
                cursor.execute(
                    "SELECT data FROM pcap_export_jobs "
                    "WHERE principal_scope=%s AND coalesce_fingerprint=%s "
                    "AND status IN ('QUEUED','RUNNING','COMPLETED') FOR UPDATE",
                    (job["principal_scope"], job["coalesce_fingerprint"]),
                )
                row = cursor.fetchone()
                if row is not None:
                    connection.commit()
                    return self._queue_row(row), False
                cursor.execute(
                    "SELECT COUNT(*),COUNT(*) FILTER (WHERE principal_scope=%s) "
                    "FROM pcap_export_jobs WHERE status IN ('QUEUED','RUNNING')",
                    (job["principal_scope"],),
                )
                counts = cursor.fetchone() or (0, 0)
                if int(counts[0]) >= capacity:
                    raise ExportQueueFullError("pcap export queue is full")
                if int(counts[1]) >= per_principal_limit:
                    raise ExportPrincipalLimitError("principal PCAP export limit reached")
                if "canonical_request" in job:

                    class AdmissionSnapshotView:
                        def get_job_summary(self, value: str) -> dict[str, Any] | None:
                            cursor.execute(
                                "SELECT data FROM controller_objects "
                                "WHERE kind='job' AND id=%s FOR UPDATE",
                                (value,),
                            )
                            row = cursor.fetchone()
                            if row is None:
                                return None
                            data = row[0] if isinstance(row[0], dict) else json.loads(row[0])
                            return {
                                key: item for key, item in data.items() if key != "flow_records"
                            }

                        def list_sensor_pcaps_for_job(self, value: str) -> list[dict[str, Any]]:
                            cursor.execute(
                                "SELECT data FROM controller_objects "
                                "WHERE kind='sensor_pcap' "
                                "AND data->>'analysis_job_id'=%s "
                                "ORDER BY data->>'uploaded_at',id FOR SHARE",
                                (value,),
                            )
                            return [
                                row[0] if isinstance(row[0], dict) else json.loads(row[0])
                                for row in cursor.fetchall()
                            ]

                    current_snapshot = _pcap_export_snapshot(
                        AdmissionSnapshotView(),
                        str(job["job_id"]),
                        dict(job.get("canonical_request", {})),
                        dict(job.get("effective_limits", {})),
                    )
                    if (
                        current_snapshot is None
                        or current_snapshot["source_generation"] != job.get("source_generation")
                        or current_snapshot["source_manifest"] != job.get("source_manifest", [])
                    ):
                        raise ExportSourceChangedError(
                            "PCAP export source changed before admission"
                        )
                cursor.execute(
                    "INSERT INTO pcap_export_jobs("
                    "export_id,principal_scope,idempotency_key,request_fingerprint,"
                    "coalesce_fingerprint,parent_job_id,source_job_id,source_generation,status,"
                    "attempt,lease_token,lease_expires_at,next_attempt_at,queued_at,data) VALUES("
                    "%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)",
                    (
                        job["id"],
                        job["principal_scope"],
                        key,
                        job["request_fingerprint"],
                        job["coalesce_fingerprint"],
                        job["job_id"],
                        job["source_job_id"],
                        job["source_generation"],
                        job["status"],
                        job.get("attempt", 0),
                        job.get("lease_token"),
                        job.get("lease_expires_at"),
                        job.get("next_attempt_at"),
                        job["queued_at"],
                        self._json(job),
                    ),
                )
                connection.commit()
                return deepcopy(job), True
        except (
            ValueError,
            ExportQueueFullError,
            ExportPrincipalLimitError,
            ExportSourceChangedError,
        ):
            self._rollback_pcap_queue(connection)
            raise
        except Exception as exc:
            self._rollback_pcap_queue(connection)
            # A uniqueness race can still be observed during rolling upgrades or
            # if an older writer does not take the admission lock. Reconcile by
            # rereading the winner and applying the same exact replay semantics.
            try:
                with self._lock, connection.cursor() as cursor:
                    key = job.get("idempotency_key")
                    if key is not None:
                        cursor.execute(
                            "SELECT data FROM pcap_export_jobs WHERE principal_scope=%s "
                            "AND idempotency_key=%s",
                            (job["principal_scope"], key),
                        )
                        row = cursor.fetchone()
                        if row is not None:
                            existing = self._queue_row(row)
                            connection.commit()
                            if existing["request_fingerprint"] != job["request_fingerprint"]:
                                raise ValueError("idempotency_conflict") from exc
                            return existing, False
                    cursor.execute(
                        "SELECT data FROM pcap_export_jobs WHERE principal_scope=%s "
                        "AND coalesce_fingerprint=%s "
                        "AND status IN ('QUEUED','RUNNING','COMPLETED')",
                        (job["principal_scope"], job["coalesce_fingerprint"]),
                    )
                    row = cursor.fetchone()
                    if row is not None:
                        connection.commit()
                        return self._queue_row(row), False
                    connection.rollback()
            except ValueError:
                raise
            except Exception:
                self._rollback_pcap_queue(connection)
            raise ExportQueueStorageError("PCAP export lifecycle storage unavailable") from exc

    @_serialize_shared_connection
    def get_pcap_export_job(self, export_id: str) -> dict[str, Any] | None:
        try:
            with self._lock, self.connection.cursor() as cursor:
                cursor.execute("SELECT data FROM pcap_export_jobs WHERE export_id=%s", (export_id,))
                row = cursor.fetchone()
                self.connection.commit()
            return self._queue_row(row) if row is not None else None
        except Exception as exc:
            self._rollback_pcap_queue(self.connection)
            raise ExportQueueStorageError("PCAP export lifecycle storage unavailable") from exc

    @_serialize_shared_connection
    def find_pcap_export_job(
        self, principal_scope: str, idempotency_key: str, request_fingerprint: str
    ) -> dict[str, Any] | None:
        try:
            with self._lock, self.connection.cursor() as cursor:
                cursor.execute(
                    "SELECT data FROM pcap_export_jobs WHERE principal_scope=%s "
                    "AND idempotency_key=%s",
                    (principal_scope, idempotency_key),
                )
                row = cursor.fetchone()
                self.connection.commit()
            found = self._queue_row(row) if row is not None else None
            if found is not None and found.get("request_fingerprint") != request_fingerprint:
                raise ValueError("idempotency_conflict")
            return found
        except ValueError:
            raise
        except Exception as exc:
            self._rollback_pcap_queue(self.connection)
            raise ExportQueueStorageError("PCAP export lifecycle storage unavailable") from exc

    @_serialize_shared_connection
    def count_pcap_export_jobs_by_status(self) -> dict[str, int]:
        try:
            with self._lock, self.connection.cursor() as cursor:
                cursor.execute(
                    "SELECT status,COUNT(*) FROM pcap_export_jobs "
                    "WHERE status IN ('QUEUED','RUNNING') GROUP BY status"
                )
                found = {str(status): int(value) for status, value in cursor.fetchall()}
                self.connection.commit()
            return {status: found.get(status, 0) for status in ("QUEUED", "RUNNING")}
        except Exception as exc:
            self._rollback_pcap_queue(self.connection)
            raise ExportQueueStorageError("PCAP export lifecycle storage unavailable") from exc

    @_serialize_shared_connection
    def claim_pcap_export_job(
        self, *, now: datetime | None = None, lease_seconds: int = 120
    ) -> dict[str, Any] | None:
        connection = self.connection
        current = now or datetime.now(UTC)
        try:
            with self._lock, connection.cursor() as cursor:
                cursor.execute(
                    "SELECT export_id,data FROM pcap_export_jobs "
                    "WHERE status='QUEUED' AND (next_attempt_at IS NULL OR next_attempt_at<=%s) "
                    "ORDER BY queued_at,export_id FOR UPDATE SKIP LOCKED LIMIT 1",
                    (current,),
                )
                row = cursor.fetchone()
                if row is None:
                    connection.commit()
                    return None
                job = self._queue_row(row)
                token = secrets.token_urlsafe(32)
                job.update(
                    status="RUNNING",
                    attempt=int(job.get("attempt", 0)) + 1,
                    lease_token=token,
                    lease_expires_at=(current + timedelta(seconds=lease_seconds)).isoformat(),
                    started_at=job.get("started_at") or current.isoformat(),
                    updated_at=current.isoformat(),
                )
                job["progress"] = {**job.get("progress", {}), "phase": "SNAPSHOT_VALIDATION"}
                cursor.execute(
                    "UPDATE pcap_export_jobs SET status='RUNNING',attempt=%s,lease_token=%s,"
                    "lease_expires_at=%s,data=%s::jsonb WHERE export_id=%s AND status='QUEUED'",
                    (
                        job["attempt"],
                        token,
                        current + timedelta(seconds=lease_seconds),
                        self._json(job),
                        job["id"],
                    ),
                )
                if cursor.rowcount != 1:
                    connection.rollback()
                    return None
                connection.commit()
                return job
        except Exception as exc:
            connection.rollback()
            if isinstance(exc, ExportQueueStorageError):
                raise
            raise ExportQueueStorageError("PCAP export lifecycle storage unavailable") from exc

    @_serialize_shared_connection
    def _guarded_pcap_update(
        self,
        export_id: str,
        *,
        attempt: int,
        lease_token: str,
        mutate: Callable[[dict[str, Any]], bool],
    ) -> bool:
        connection = self.connection
        try:
            with self._lock, connection.cursor() as cursor:
                cursor.execute(
                    "SELECT data FROM pcap_export_jobs WHERE export_id=%s FOR UPDATE",
                    (export_id,),
                )
                row = cursor.fetchone()
                if row is None:
                    connection.commit()
                    return False
                job = self._queue_row(row)
                if (
                    job.get("status") != "RUNNING"
                    or int(job.get("attempt", 0)) != attempt
                    or not secrets.compare_digest(str(job.get("lease_token", "")), lease_token)
                    or not mutate(job)
                ):
                    connection.commit()
                    return False
                job["updated_at"] = datetime.now(UTC).isoformat()
                cursor.execute(
                    "UPDATE pcap_export_jobs SET status=%s,lease_token=%s,lease_expires_at=%s,"
                    "next_attempt_at=%s,completed_at=%s,artifact_size_bytes=%s,data=%s::jsonb "
                    "WHERE export_id=%s AND status='RUNNING' AND attempt=%s AND lease_token=%s",
                    (
                        job["status"],
                        job.get("lease_token"),
                        job.get("lease_expires_at"),
                        job.get("next_attempt_at"),
                        job.get("completed_at"),
                        job.get("size_bytes"),
                        self._json(job),
                        export_id,
                        attempt,
                        lease_token,
                    ),
                )
                won = bool(cursor.rowcount == 1)
                connection.commit()
                return won
        except Exception as exc:
            connection.rollback()
            raise ExportQueueStorageError("PCAP export lifecycle storage unavailable") from exc

    def heartbeat_pcap_export_job(
        self, export_id: str, *, attempt: int, lease_token: str, lease_seconds: int
    ) -> bool:
        def mutate(job: dict[str, Any]) -> bool:
            job["lease_expires_at"] = (
                datetime.now(UTC) + timedelta(seconds=lease_seconds)
            ).isoformat()
            return True

        return self._guarded_pcap_update(
            export_id, attempt=attempt, lease_token=lease_token, mutate=mutate
        )

    def progress_pcap_export_job(
        self,
        export_id: str,
        *,
        attempt: int,
        lease_token: str,
        progress: dict[str, Any],
    ) -> bool:
        def mutate(job: dict[str, Any]) -> bool:
            current = dict(job.get("progress", {}))
            for key, value in progress.items():
                if key == "phase":
                    current[key] = str(value)
                elif key in {
                    "percent",
                    "scanned_source_bytes",
                    "scanned_packet_count",
                    "matched_packet_count",
                    "exported_packet_count",
                }:
                    limit = 99 if key == "percent" else int(value)
                    current[key] = max(int(current.get(key, 0)), min(limit, int(value)))
            job["progress"] = current
            return True

        return self._guarded_pcap_update(
            export_id, attempt=attempt, lease_token=lease_token, mutate=mutate
        )

    def complete_pcap_export_job(
        self,
        export_id: str,
        *,
        attempt: int,
        lease_token: str,
        artifact: dict[str, Any],
    ) -> bool:
        artifact_accepted = False

        def mutate(job: dict[str, Any]) -> bool:
            nonlocal artifact_accepted
            now = datetime.now(UTC).isoformat()
            artifact_status = str(artifact.get("status", "COMPLETED"))
            if artifact_status not in {"COMPLETED", "FAILED"}:
                return False
            if job.get("cancellation_requested"):
                job.update(
                    status="CANCELLED",
                    completed_at=now,
                    error_code="PCAP_EXPORT_CANCELLED",
                    error="PCAP export was cancelled",
                )
            elif artifact_status == "COMPLETED":
                with self.connection.cursor() as publication_cursor:
                    publication_cursor.execute(
                        "SELECT 1 FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
                        (str(job["job_id"]),),
                    )
                    if publication_cursor.fetchone() is None:
                        return False

                    class CompletionSnapshotView:
                        def get_job_summary(self, value: str) -> dict[str, Any] | None:
                            publication_cursor.execute(
                                "SELECT data FROM controller_objects "
                                "WHERE kind='job' AND id=%s FOR UPDATE",
                                (value,),
                            )
                            row = publication_cursor.fetchone()
                            if row is None:
                                return None
                            data = row[0] if isinstance(row[0], dict) else json.loads(row[0])
                            return {
                                key: item for key, item in data.items() if key != "flow_records"
                            }

                        def list_sensor_pcaps_for_job(self, value: str) -> list[dict[str, Any]]:
                            publication_cursor.execute(
                                "SELECT data FROM controller_objects WHERE kind='sensor_pcap' "
                                "AND data->>'analysis_job_id'=%s "
                                "ORDER BY data->>'uploaded_at',id FOR SHARE",
                                (value,),
                            )
                            return [
                                row[0] if isinstance(row[0], dict) else json.loads(row[0])
                                for row in publication_cursor.fetchall()
                            ]

                    current_snapshot = _pcap_export_snapshot(
                        CompletionSnapshotView(),
                        str(job["job_id"]),
                        dict(job.get("canonical_request", {})),
                        dict(job.get("effective_limits", {})),
                    )
                    if (
                        current_snapshot is None
                        or current_snapshot["source_generation"] != job.get("source_generation")
                        or current_snapshot["source_manifest"] != job.get("source_manifest", [])
                    ):
                        return False
                if artifact.get("published") is False:
                    with self.connection.cursor() as cursor:
                        cursor.execute(
                            "SELECT data FROM controller_objects "
                            "WHERE kind='export' AND id=%s FOR UPDATE",
                            (export_id,),
                        )
                        row = cursor.fetchone()
                        value = row[0] if row is not None else None
                        stored = (
                            value
                            if isinstance(value, dict)
                            else json.loads(value)
                            if value
                            else None
                        )
                        owner = {
                            "object_key": artifact.get("object_key"),
                            "attempt": attempt,
                            "lease_token": lease_token,
                        }
                        if not self._attempt_owner_matches(
                            stored, dict(owner, id=export_id, published=False)
                        ):
                            return False
                        object_key = str(artifact.get("object_key", ""))
                        cleanup_id = self._pcap_cleanup_id(f"publication:{export_id}", object_key)
                        cursor.execute(
                            "SELECT id,data FROM controller_objects "
                            "WHERE kind='pcap_export_cleanup' "
                            "AND data->>'object_key'=%s FOR UPDATE",
                            (object_key,),
                        )
                        cleanup_rows = cursor.fetchall()
                        cleanup_row = cleanup_rows[0] if len(cleanup_rows) == 1 else None
                        cleanup_row_id = cleanup_row[0] if cleanup_row is not None else None
                        cleanup_value = cleanup_row[1] if cleanup_row is not None else None
                        cleanup = (
                            cleanup_value
                            if isinstance(cleanup_value, dict)
                            else json.loads(cleanup_value)
                            if cleanup_value
                            else None
                        )
                        staged = dict(owner, export_id=export_id, state="STAGED")
                        if cleanup_row_id != cleanup_id or not self._attempt_owner_matches(
                            cleanup, staged
                        ):
                            return False
                        stored["published"] = True
                        cursor.execute(
                            "UPDATE controller_objects SET data=%s::jsonb "
                            "WHERE kind='export' AND id=%s",
                            (self._json(stored), export_id),
                        )
                        cursor.execute(
                            "DELETE FROM controller_objects "
                            "WHERE kind='pcap_export_cleanup' AND id=%s "
                            "AND data->>'object_key'=%s AND data->>'state'='STAGED' "
                            "AND data @> %s::jsonb",
                            (cleanup_id, object_key, self._json(staged)),
                        )
                        if cursor.rowcount != 1:
                            raise ExportQueueStorageError(
                                "PCAP export cleanup publication CAS failed"
                            )
                    artifact["published"] = True
                job.update(artifact)
                job.update(status="COMPLETED", completed_at=now, error_code=None, error=None)
                job["progress"] = {
                    **job.get("progress", {}),
                    "phase": "TERMINAL",
                    "percent": 100,
                }
            else:
                job.update(artifact)
                job.update(status="FAILED", completed_at=now)
                job["progress"] = {
                    **job.get("progress", {}),
                    "phase": "TERMINAL",
                    "percent": min(99, int(job.get("progress", {}).get("percent", 0))),
                }
            artifact_accepted = not job.get("cancellation_requested")
            job.update(lease_token=None, lease_expires_at=None)
            return True

        updated = self._guarded_pcap_update(
            export_id, attempt=attempt, lease_token=lease_token, mutate=mutate
        )
        return updated and artifact_accepted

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
        def mutate(job: dict[str, Any]) -> bool:
            now = datetime.now(UTC)
            if job.get("cancellation_requested"):
                job.update(
                    status="CANCELLED",
                    completed_at=now.isoformat(),
                    error_code="PCAP_EXPORT_CANCELLED",
                    error="PCAP export was cancelled",
                )
            elif transient and attempt < int(job.get("max_attempts", 3)):
                job.update(
                    status="QUEUED",
                    next_attempt_at=(
                        now + timedelta(seconds=retry_base_seconds * 2 ** (attempt - 1))
                    ).isoformat(),
                )
            else:
                job.update(
                    status="FAILED",
                    completed_at=now.isoformat(),
                    error_code="PCAP_EXPORT_RETRY_EXHAUSTED" if transient else error_code,
                    error=error,
                )
            job.update(lease_token=None, lease_expires_at=None)
            return True

        return self._guarded_pcap_update(
            export_id, attempt=attempt, lease_token=lease_token, mutate=mutate
        )

    @_serialize_shared_connection
    def cancel_pcap_export_job(
        self, export_id: str, *, reason: str | None = None
    ) -> dict[str, Any]:
        connection = self.connection
        try:
            with self._lock, connection.cursor() as cursor:
                cursor.execute(
                    "SELECT data FROM pcap_export_jobs WHERE export_id=%s FOR UPDATE",
                    (export_id,),
                )
                row = cursor.fetchone()
                if row is None:
                    raise KeyError(export_id)
                job = self._queue_row(row)
                if job["status"] not in TERMINAL_EXPORT_STATES:
                    now = datetime.now(UTC).isoformat()
                    job.update(
                        cancellation_requested=True,
                        cancellation_requested_at=now,
                        cancellation_reason=reason,
                        updated_at=now,
                    )
                    if job["status"] == "QUEUED":
                        job.update(
                            status="CANCELLED",
                            completed_at=now,
                            error_code="PCAP_EXPORT_CANCELLED",
                            error="PCAP export was cancelled",
                        )
                    cursor.execute(
                        "UPDATE pcap_export_jobs SET status=%s,completed_at=%s,data=%s::jsonb "
                        "WHERE export_id=%s AND status IN ('QUEUED','RUNNING')",
                        (job["status"], job.get("completed_at"), self._json(job), export_id),
                    )
                connection.commit()
                return job
        except KeyError:
            connection.rollback()
            raise
        except Exception as exc:
            connection.rollback()
            raise ExportQueueStorageError("PCAP export lifecycle storage unavailable") from exc

    @_serialize_shared_connection
    def recover_pcap_export_jobs(self, *, now: datetime | None = None) -> int:
        current = now or datetime.now(UTC)
        connection = self.connection
        try:
            with self._lock, connection.cursor() as cursor:
                cursor.execute(
                    "SELECT export_id,data FROM pcap_export_jobs WHERE status='RUNNING' "
                    "AND lease_expires_at<=%s FOR UPDATE SKIP LOCKED",
                    (current,),
                )
                rows = cursor.fetchall()
                for row in rows:
                    job = self._queue_row(row)
                    if job.get("cancellation_requested"):
                        job.update(
                            status="CANCELLED",
                            completed_at=current.isoformat(),
                            error_code="PCAP_EXPORT_CANCELLED",
                            error="PCAP export was cancelled",
                        )
                    elif int(job.get("attempt", 0)) >= int(job.get("max_attempts", 3)):
                        job.update(
                            status="FAILED",
                            completed_at=current.isoformat(),
                            error_code="PCAP_EXPORT_RETRY_EXHAUSTED",
                            error="PCAP export retry attempts were exhausted",
                        )
                    else:
                        job.update(status="QUEUED", next_attempt_at=current.isoformat())
                    job.update(
                        lease_token=None,
                        lease_expires_at=None,
                        updated_at=current.isoformat(),
                    )
                    cursor.execute(
                        "UPDATE pcap_export_jobs SET status=%s,lease_token=NULL,"
                        "lease_expires_at=NULL,next_attempt_at=%s,completed_at=%s,data=%s::jsonb "
                        "WHERE export_id=%s AND status='RUNNING'",
                        (
                            job["status"],
                            job.get("next_attempt_at"),
                            job.get("completed_at"),
                            self._json(job),
                            job["id"],
                        ),
                    )
                connection.commit()
                return len(rows)
        except Exception as exc:
            connection.rollback()
            raise ExportQueueStorageError("PCAP export lifecycle storage unavailable") from exc

    @_serialize_shared_connection
    def has_active_pcap_exports(self, job_id: str) -> bool:
        connection = self.connection
        try:
            with self._lock, connection.cursor() as cursor:
                cursor.execute(
                    "SELECT 1 FROM pcap_export_jobs WHERE (parent_job_id=%s "
                    "OR source_job_id=%s OR data->'provenance_job_ids' ? %s) "
                    "AND status IN ('QUEUED','RUNNING') LIMIT 1",
                    (job_id, job_id, job_id),
                )
                active = cursor.fetchone() is not None
            connection.commit()
            return active
        except Exception as exc:
            connection.rollback()
            raise ExportQueueStorageError("PCAP export lifecycle storage unavailable") from exc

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
    def _valid_compensation_target(
        export_id: str, key: str, attempt: int, lease_token: str
    ) -> bool:
        return (
            isinstance(export_id, str)
            and bool(export_id)
            and key.startswith("exports/")
            and not {"", ".", ".."}.intersection(key.split("/"))
            and type(attempt) is int
            and attempt > 0
            and isinstance(lease_token, str)
            and bool(lease_token)
        )

    @staticmethod
    def _attempt_owner_matches(data: Any, expected: dict[str, Any]) -> TypeGuard[dict[str, Any]]:
        # JSON booleans must not compare equal to numeric attempts (or vice versa).
        return isinstance(data, dict) and all(
            type(data.get(name)) is type(value) and data[name] == value
            for name, value in expected.items()
        )

    def _lock_compensation_owners(
        self, cursor: Any, export_id: str, key: str
    ) -> tuple[str, Any, list[Any]] | None:
        cursor.execute(
            "SELECT data->>'object_key',parent_job_id FROM pcap_export_jobs "
            "WHERE export_id=%s FOR UPDATE",
            (export_id,),
        )
        lifecycle = cursor.fetchone()
        if lifecycle is not None and lifecycle[0] == key:
            return None

        cursor.execute(
            "SELECT data FROM controller_objects WHERE kind='export' AND id=%s "
            "AND data->'object_key'=to_jsonb(%s::text) FOR UPDATE",
            (export_id, key),
        )
        stored = cursor.fetchone()
        parent = lifecycle[1] if lifecycle is not None else None
        if stored is not None:
            artifact_parent = stored[0].get("job_id")
            if not isinstance(artifact_parent, str) or not artifact_parent:
                logger.warning("PCAP cleanup held for %s: no export parent", export_id)
                return None
            if parent is not None and parent != artifact_parent:
                logger.warning("PCAP cleanup held for %s: conflicting export parent", export_id)
                return None
            parent = artifact_parent
        ids = self._export_cleanup_ids(export_id, key, parent)
        cursor.execute(
            "SELECT id,data FROM controller_objects WHERE kind='pcap_export_cleanup' "
            "AND (data->>'object_key'=%s OR id=ANY(%s)) ORDER BY id FOR UPDATE",
            (key, ids),
        )
        return ids[0], stored, cursor.fetchall()

    def _ready_pcap_compensation(
        self, cursor: Any, export_id: str, key: str, attempt: int, lease_token: str
    ) -> str | None:
        locked = self._lock_compensation_owners(cursor, export_id, key)
        if locked is None:
            return None
        cleanup_id, stored, intents = locked
        # The original STAGED intent alone can prove a duplicate upload. A deleted
        # job's cleanup can have the very same publication ID, but is no longer ours.
        owner = {"object_key": key, "attempt": attempt, "lease_token": lease_token}
        staged = {**owner, "export_id": export_id, "state": "STAGED"}
        hidden = {**owner, "id": export_id, "published": False}
        if (
            len(intents) != 1
            or intents[0][0] != cleanup_id
            or not self._attempt_owner_matches(intents[0][1], staged)
            or (stored is not None and not self._attempt_owner_matches(stored[0], hidden))
        ):
            logger.warning("PCAP cleanup held for %s: attempt no longer owns copy", cleanup_id)
            return None
        cursor.execute(
            "UPDATE controller_objects SET data=jsonb_set(data,'{state}','\"READY\"'::jsonb) "
            "WHERE kind='pcap_export_cleanup' AND id=%s AND data @> %s::jsonb",
            (cleanup_id, self._json(staged)),
        )
        if cursor.rowcount != 1:
            return None
        if stored is not None:
            cursor.execute(
                "DELETE FROM controller_objects WHERE kind='export' "
                "AND id=%s AND data @> %s::jsonb",
                (export_id, self._json(hidden)),
            )
            if cursor.rowcount != 1:
                raise ExportQueueStorageError("PCAP export compensation lost artifact ownership")
        return cleanup_id

    def compensate_pcap_export_artifact(
        self,
        export_id: str,
        *,
        attempt: int,
        lease_token: str,
        artifact: dict[str, Any],
    ) -> None:
        object_key = artifact.get("object_key")
        if not isinstance(object_key, str) or not self._valid_compensation_target(
            export_id, object_key, attempt, lease_token
        ):
            return
        try:
            with self._owned_export_cursor() as cursor:
                cleanup_id = self._ready_pcap_compensation(
                    cursor, export_id, object_key, attempt, lease_token
                )
            if cleanup_id is not None:
                self._cleanup_retained_export(cleanup_id, object_key)
        except Exception as exc:
            raise ExportQueueStorageError("PCAP export artifact compensation failed") from exc

    def _observed_upload(self, key: str) -> bool:
        # One immutable key per PUT. Only positive observation proves that
        # deleting it will follow the write. Absence and a failed STAT do not.
        try:
            self.blob_store.client.stat_object(self.blob_store.bucket, key)
        except Exception as exc:
            if not _is_missing_object_error(exc):
                logger.warning("PCAP expiry check unavailable for %s", key)
            return False
        return True

    def _ack_cleanup_claim(self, cleanup_id: str, key: str, claim: str, *, observed: bool) -> None:
        with self._owned_export_cursor() as cursor:
            cursor.execute(
                "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s "
                "AND data->>'object_key'=%s AND data->>'state'='DELETING' "
                "AND data->>'cleanup_claim'=%s RETURNING data->'expired_upload',"
                "data->'export_id',data->'capture_id',data->'segment_path'",
                (cleanup_id, key, claim),
            )
            row = cursor.fetchone()
            if row is None or row[0] is not True or observed:
                return
            # The DELETE only proves absence at that instant. The PUT may still
            # return, even while the publisher cannot reach PostgreSQL. Keep a
            # compact watch in the same commit, without the lease or payload.
            receipt = {"object_key": key, "expired_claim": claim}
            if row[3] is not None:
                receipt["segment_path"] = row[3]
            elif row[2] is not None:
                receipt["capture_id"] = row[2]
            else:
                receipt["export_id"] = row[1]
            # Join the back of the same persistent queue used for rechecks.
            # NULLS FIRST is reserved for finite pre-upgrade watch records.
            cursor.execute(
                "INSERT INTO controller_objects(kind,id,data) "
                "VALUES('pcap_export_expiry',%s,%s::jsonb || jsonb_build_object("
                "'checked_at',extract(epoch FROM clock_timestamp())))",
                (cleanup_id, self._json(receipt)),
            )

    def _expiry_key(self, cleanup_id: str, receipt: dict[str, Any]) -> str | None:
        if "segment_path" in receipt:
            field, directory, scope = "segment_path", "sensor-pcaps", "sensor-upload"
        elif "capture_id" in receipt:
            field, directory, scope = "capture_id", "captures", "capture-upload"
        else:
            field, directory, scope = "export_id", "exports", "publication"
        key = receipt.get("object_key")
        owner = receipt.get(field)
        if (
            set(receipt) != {"object_key", field, "expired_claim"}
            or not isinstance(owner, str)
            or not owner
            or (field == "segment_path" and owner.count("/") != 1)
            or not isinstance(key, str)
            or not key.startswith(f"{directory}/{owner}/")
            or {"", ".", ".."}.intersection(key.split("/"))
            or self._pcap_cleanup_id(f"{scope}:{owner}", key) != cleanup_id
            or not receipt.get("expired_claim")
        ):
            return None
        return key

    def _reconcile_expired_upload(self) -> None:
        # Rotate independently of the delete limit. A missing key isn't proof
        # of a finished upload. Never scan the bucket or hold SQL across STAT.
        with self._owned_export_cursor() as cursor:
            cursor.execute(
                "UPDATE controller_objects SET data=data || jsonb_build_object("
                "'checked_at',extract(epoch FROM clock_timestamp())) "
                "WHERE kind='pcap_export_expiry' AND id=(SELECT id FROM controller_objects "
                "WHERE kind='pcap_export_expiry' AND jsonb_typeof(data)='object' "
                "ORDER BY data->'checked_at' NULLS FIRST,id "
                "FOR UPDATE SKIP LOCKED LIMIT 1) RETURNING id,data",
            )
            row = cursor.fetchone()
        if not row:
            return
        cleanup_id, receipt = row
        receipt.pop("checked_at", None)  # Rotation by another worker is not a new owner.
        key = self._expiry_key(cleanup_id, receipt)
        if key is None:
            logger.warning("PCAP cleanup held for %s: invalid expiry receipt", cleanup_id)
            return
        if not self._observed_upload(key):
            return
        # Restore only this exact watch. An intervening publisher, a hold or a
        # newer reservation wins. The ordinary guarded claim still precedes I/O.
        with self._owned_export_cursor() as cursor:
            cursor.execute(
                "UPDATE controller_objects SET kind='pcap_export_cleanup', "  # noqa: S608 -- fixed guard
                "data=jsonb_build_object('state','READY','object_key',data->'object_key',"
                "'created_at',clock_timestamp()) WHERE kind='pcap_export_expiry' "
                "AND id=%s AND (data - 'checked_at')=%s::jsonb "
                "AND NOT EXISTS (SELECT 1 FROM controller_objects "
                "AS current WHERE current.kind='pcap_export_cleanup' "
                "AND (current.id=controller_objects.id OR current.data->>'object_key'=%s)) "
                + self._CLEANUP_UNREFERENCED,
                (cleanup_id, self._json(receipt), key),
            )
            if cursor.rowcount != 1:
                logger.warning("PCAP cleanup held for %s: expiry owner changed", cleanup_id)

    def _pending_cleanup_filter(self) -> LiteralString:
        return (
            "AND (COALESCE(data->>'state','READY') IN ('READY','DELETING') "  # noqa: S608 -- fixed ownership clause
            "OR (data->>'state'='UPLOADING' "
            "AND CASE WHEN pg_input_is_valid(data->>'created_at','timestamptz') "
            "THEN (data->>'created_at')::timestamptz END<=%s "
            "AND NOT EXISTS (SELECT 1 FROM pcap_export_jobs AS active "
            "WHERE active.export_id=(controller_objects.data->>'export_id') "
            "AND active.status='RUNNING' "
            "AND active.attempt::text=controller_objects.data->>'attempt' "
            "AND active.lease_token=(controller_objects.data->>'lease_token')))) "
            + self._CLEANUP_UNREFERENCED
        )

    def _aged_cleanup_filter(self) -> LiteralString:
        return (
            "FROM controller_objects AS artifact "  # noqa: S608 -- fixed ownership clause
            "WHERE kind='export' AND data->>'published'='false' "
            "AND jsonb_typeof(artifact.data->'object_key')='string' "
            "AND artifact.data->>'object_key' LIKE 'exports/%%' "
            "AND CASE WHEN pg_input_is_valid(data->>'created_at','timestamptz') "
            "THEN (data->>'created_at')::timestamptz END<=%s "
            "AND NOT EXISTS (SELECT 1 FROM pcap_export_jobs AS job "
            "WHERE job.data->>'object_key'=artifact.data->>'object_key') "
            "AND NOT EXISTS (SELECT 1 FROM pcap_export_jobs AS active "
            "WHERE active.export_id=artifact.id AND active.status='RUNNING' "
            "AND active.attempt::text=artifact.data->>'attempt' "
            "AND active.lease_token=artifact.data->>'lease_token') "
            "AND NOT EXISTS (SELECT 1 FROM pcap_capture_source_versions AS capture "
            "WHERE capture.object_key=artifact.data->>'object_key') "
            "AND NOT EXISTS (SELECT 1 FROM pcap_offset_index_jobs AS task "
            "WHERE task.object_key=artifact.data->>'object_key') "
            "AND NOT EXISTS (SELECT 1 FROM controller_objects "
            "WHERE kind='pcap_export_cleanup' "
            "AND data->>'object_key'=artifact.data->>'object_key' "
            "AND (data->>'state' IS DISTINCT FROM 'STAGED' "
            "OR data->'export_id' IS DISTINCT FROM to_jsonb(artifact.id) "
            "OR (" + self._STAGED_ATTEMPT + ") IS NOT TRUE "
            "OR id<>'publication:' || artifact.id || ':' || left(encode("
            "sha256(convert_to(artifact.data->>'object_key','UTF8')),'hex'),16))) "
            "AND NOT EXISTS (SELECT 1 FROM controller_objects AS occupant "
            "WHERE occupant.kind='pcap_export_cleanup' "
            "AND right(occupant.id,17)=':' || left(encode("
            "sha256(convert_to(artifact.data->>'object_key','UTF8')),'hex'),16) "
            "AND occupant.data->'object_key' IS DISTINCT FROM "
            "artifact.data->'object_key') "
            "AND NOT EXISTS (SELECT 1 FROM controller_objects AS owner "
            "WHERE owner.kind IN ('export','sensor_pcap') "
            "AND (owner.kind,owner.id)<>(artifact.kind,artifact.id) "
            "AND owner.data->>'object_key'=artifact.data->>'object_key') "
        )

    def _claim_aged_copy(
        self, cursor: Any, artifact_id: str, key: str, claim: str, cutoff: datetime, now: datetime
    ) -> str | None:
        owner = self._pcap_cleanup_id(f"publication:{artifact_id}", key)
        intent = {
            "object_key": key,
            "created_at": now.isoformat(),
            "state": "DELETING",
            "cleanup_claim": claim,
        }
        cursor.execute(
            "INSERT INTO controller_objects(kind,id,data) "  # noqa: S608 -- fixed owner CAS
            "SELECT 'pcap_export_cleanup',%s,%s::jsonb || "
            "jsonb_build_object('cleanup_attempted_at',clock_timestamp()) "
            + self._aged_cleanup_filter()
            + "AND artifact.id=%s AND artifact.data->>'object_key'=%s "
            + self._TAKE_STAGED,
            (owner, self._json(intent), cutoff, artifact_id, key, artifact_id),
        )
        if cursor.rowcount != 1:
            logger.warning("PCAP cleanup held for %s: owner changed", owner)
            return None
        cursor.execute(
            "DELETE FROM controller_objects WHERE kind='export' AND id=%s "
            "AND data->>'published'='false' AND data->>'object_key'=%s",
            (artifact_id, key),
        )
        if cursor.rowcount != 1:
            raise ExportQueueStorageError("PCAP orphan lost artifact ownership")
        return owner

    def _claim_pending_cleanups(
        self, cursor: Any, cutoff: datetime, limit: int, claim: str, now: datetime
    ) -> list[tuple[str, str, bool]]:
        # Both sources share one queue. Use the reservation's admission time,
        # not a backdated artifact timestamp. A claim moves to the back before
        # provider I/O, even if the process dies or a subsequent ACK fails.
        eligible = self._pending_cleanup_filter()
        cursor.execute(
            "WITH candidates(kind,id,turn) AS ("  # noqa: S608 -- fixed predicates
            "SELECT kind,id,COALESCE(data->>'cleanup_attempted_at',data->>'created_at') "
            "FROM controller_objects WHERE kind='pcap_export_cleanup' "
            + eligible
            + "UNION ALL SELECT kind,id,COALESCE((SELECT staged.data->>'created_at' "
            "FROM controller_objects AS staged WHERE staged.kind='pcap_export_cleanup' "
            "AND staged.id='publication:' || artifact.id || ':' || left(encode("
            "sha256(convert_to(artifact.data->>'object_key','UTF8')),'hex'),16)),"
            "artifact.data->>'created_at') "
            + self._aged_cleanup_filter()
            + ") SELECT target.kind,target.id,target.data->>'object_key',"
            "target.data->>'state'='UPLOADING' OR target.data->'expired_upload'='true'::jsonb "
            "FROM candidates JOIN controller_objects AS target USING(kind,id) "
            "ORDER BY CASE WHEN pg_input_is_valid(turn,'timestamptz') THEN turn::timestamptz "
            "END NULLS FIRST,target.id,target.kind FOR UPDATE OF target SKIP LOCKED LIMIT %s",
            (cutoff, cutoff, limit),
        )
        pending: list[tuple[str, str, bool]] = []
        # Preserve deterministic ID order inside the already bounded batch.
        for kind, row_id, key, uncertain in sorted(cursor.fetchall(), key=lambda row: row[1]):
            if kind == "export":
                owner = self._claim_aged_copy(cursor, row_id, key, claim, cutoff, now)
                if owner is not None:
                    pending.append((owner, key, False))
                continue
            cursor.execute(
                "UPDATE controller_objects "
                "SET data=jsonb_set(data,'{state}','\"DELETING\"'::jsonb) "
                "|| jsonb_build_object('cleanup_claim',%s::text,"
                "'cleanup_attempted_at',clock_timestamp()) "
                "|| CASE WHEN data->>'state'='UPLOADING' THEN '{\"expired_upload\":true}'::jsonb "
                "ELSE '{}'::jsonb END "
                "WHERE kind='pcap_export_cleanup' AND id=%s AND data->>'object_key'=%s " + eligible,
                (claim, row_id, key, cutoff),
            )
            if cursor.rowcount == 1:
                pending.append((row_id, key, bool(uncertain)))
        return pending

    def cleanup_pcap_export_orphans(
        self, *, now: datetime, max_age_seconds: int, limit: int
    ) -> list[str]:
        """Delete a bounded batch via the durable cleanup outbox without locking across MinIO."""
        cutoff = now - timedelta(seconds=max_age_seconds)
        # A provider delete may precede a late PUT. Its ACK must not consume a
        # replacement obligation even if the same ID/key is already DELETING again.
        claim = uuid4().hex
        try:
            if limit > 0:
                self._reconcile_expired_upload()
            with self._owned_export_cursor() as cursor:
                pending = self._claim_pending_cleanups(cursor, cutoff, limit, claim, now)
                self._report_cleanup_holds(cursor)
            return self._delete_claimed_objects(pending, claim)
        except Exception as exc:
            raise ExportQueueStorageError("PCAP export orphan cleanup failed") from exc

    def _delete_claimed_objects(
        self, pending: list[tuple[str, str, bool]], claim: str
    ) -> list[str]:
        removed: list[str] = []
        for cleanup_id, object_key, uncertain in pending:
            try:
                observed = uncertain and self._observed_upload(object_key)
                if not self._cleanup_claim_current(cleanup_id, object_key, claim):
                    continue
                self.blob_store.delete(object_key)
                self._ack_cleanup_claim(cleanup_id, object_key, claim, observed=observed)
                removed.append(object_key)
            except Exception:
                logger.warning("Deferred PCAP orphan cleanup failed", exc_info=True)
        return removed

    @staticmethod
    def _retention_lifecycle_matches(export_id: str, parent_id: str, status: str, job: Any) -> bool:
        if not isinstance(job, dict):
            return False
        size = job.get("size_bytes")
        return (
            bool(export_id)
            and bool(parent_id)
            and job.get("id") == export_id
            and job.get("job_id") == parent_id
            and job.get("status") == status
            and (size is None or (type(size) is int and size >= 0))
        )

    def _expired_pcap_exports(
        self, cursor: Any, cutoff: datetime, max_count: int, max_artifact_bytes: int
    ) -> dict[str, dict[str, Any]]:
        cursor.execute(
            "SELECT export_id,parent_job_id,status,data FROM pcap_export_jobs "
            "WHERE status IN ('COMPLETED','FAILED','CANCELLED') "
            "ORDER BY completed_at,export_id FOR UPDATE"
        )
        jobs: dict[str, dict[str, Any]] = {}
        survivors: list[str] = []
        for export_id, parent_id, status, job in cursor.fetchall():
            if not self._retention_lifecycle_matches(export_id, parent_id, status, job):
                logger.warning("PCAP retention held for %s: invalid lifecycle", export_id)
                continue
            completed = job.get("completed_at")
            try:
                if not completed or datetime.fromisoformat(completed) >= cutoff:
                    survivors.append(export_id)
            except (TypeError, ValueError):
                logger.warning("PCAP retention held for %s: invalid completion time", export_id)
                continue
            jobs[export_id] = job

        # Keep the newest suffix fitting both limits, preserving expiry order.
        for export_id in reversed(survivors):
            max_artifact_bytes -= jobs[export_id].get("size_bytes") or 0
            if max_count <= 0 or max_artifact_bytes < 0:
                break
            max_count -= 1
            del jobs[export_id]
        return jobs

    @staticmethod
    def _retention_artifact_matches(job: dict[str, Any], artifact: Any) -> bool:
        key = job.get("object_key")
        published = job.get("published", True)
        return (
            isinstance(key, str)
            and key.startswith("exports/")
            and not {"", ".", ".."}.intersection(key.split("/"))
            and isinstance(artifact, dict)
            and artifact.get("id") == job["id"]
            and artifact.get("job_id") == job["job_id"]
            and artifact.get("object_key") == key
            and artifact.get("status", job["status"]) == job["status"]
            and artifact.get("attempt", job.get("attempt")) == job.get("attempt")
            and job["status"] != "CANCELLED"
            and artifact.get("published", True) is published
            and (published is True or (published is False and job["status"] == "FAILED"))
        )

    @staticmethod
    def _shared_retention_keys(cursor: Any, keys: list[str]) -> set[str]:
        # Each validated key already has one locked artifact and one lifecycle.
        # Count before removing either, so even two expiring aliases veto each other.
        cursor.execute(
            "SELECT data->>'object_key' FROM controller_objects "
            "WHERE kind IN ('export','sensor_pcap') AND data->>'object_key'=ANY(%s) "
            "GROUP BY data->>'object_key' HAVING COUNT(*)>1 "
            "UNION ALL SELECT data->>'object_key' FROM pcap_export_jobs "
            "WHERE data->>'object_key'=ANY(%s) GROUP BY data->>'object_key' HAVING COUNT(*)>1 "
            "UNION ALL SELECT object_key FROM pcap_capture_source_versions "
            "WHERE object_key=ANY(%s) "
            "UNION ALL SELECT object_key FROM pcap_offset_index_jobs WHERE object_key=ANY(%s)",
            (keys, keys, keys, keys),
        )
        return {row[0] for row in cursor.fetchall()}

    def _lock_retention_intents(
        self, cursor: Any, keys: dict[str, str], jobs: dict[str, dict[str, Any]]
    ) -> dict[str, set[str]]:
        expected = {
            owner: key
            for export_id, key in keys.items()
            for owner in self._export_cleanup_ids(export_id, key, jobs[export_id]["job_id"])
        }
        cursor.execute(
            "SELECT id,data->>'object_key' FROM controller_objects "
            "WHERE kind='pcap_export_cleanup' AND (data->>'object_key'=ANY(%s) OR id=ANY(%s)) "
            "ORDER BY id FOR UPDATE",
            (list(keys.values()), list(expected)),
        )
        intents: dict[str, set[str]] = {key: set() for key in keys.values()}
        for owner, stored_key in cursor.fetchall():
            # A changed key reserves both the named key and the one bound by ID.
            if stored_key in intents:
                intents[stored_key].add(owner)
            if owner in expected:
                intents[expected[owner]].add(owner)
        return intents

    def _ready_retention_cleanup(
        self, cursor: Any, now: datetime, artifact: dict[str, Any], intents: set[str]
    ) -> str | None:
        export_id, key = artifact["id"], artifact["object_key"]
        if artifact.get("published") is False:
            # A failed no-match export can still own its hidden STAGED copy.
            cleanup_id = self._pcap_cleanup_id(f"publication:{export_id}", key)
            attempt, token = artifact.get("attempt"), artifact.get("lease_token")
            if (
                intents != {cleanup_id}
                or type(attempt) is not int
                or attempt < 1
                or not isinstance(token, str)
                or not token
            ):
                return None
            cursor.execute(
                "UPDATE controller_objects SET data=jsonb_set(data,'{state}','\"READY\"'::jsonb) "
                "WHERE kind='pcap_export_cleanup' AND id=%s AND data->>'object_key'=%s "
                "AND data->>'state'='STAGED' AND data->'export_id'=to_jsonb(%s::text) "
                "AND data->'attempt'=%s::jsonb AND data->'lease_token'=to_jsonb(%s::text)",
                (cleanup_id, key, export_id, self._json(attempt), token),
            )
        else:
            if intents:
                return None
            cleanup_id = self._pcap_cleanup_id(f"retention:{export_id}", key)
            ready = {"object_key": key, "created_at": now.isoformat(), "state": "READY"}
            cursor.execute(
                "INSERT INTO controller_objects(kind,id,data) "
                "VALUES('pcap_export_cleanup',%s,%s::jsonb) ON CONFLICT(kind,id) DO NOTHING",
                (cleanup_id, self._json(ready)),
            )
        return cleanup_id if cursor.rowcount == 1 else None

    def _retention_targets(
        self, jobs: dict[str, dict[str, Any]], artifacts: dict[str, Any]
    ) -> tuple[dict[str, str], set[str]]:
        keys: dict[str, str] = {}
        metadata_only: set[str] = set()
        for export_id, job in jobs.items():
            if self._retention_artifact_matches(job, artifacts.get(export_id)):
                keys[export_id] = job["object_key"]
            elif export_id in artifacts or "object_key" in job or job["status"] == "COMPLETED":
                logger.warning("PCAP retention held for %s: artifact ownership mismatch", export_id)
            else:
                metadata_only.add(export_id)
        return keys, metadata_only

    def _retire_pcap_exports(
        self, cursor: Any, now: datetime, jobs: dict[str, dict[str, Any]]
    ) -> tuple[list[str], list[tuple[str, str]]]:
        cursor.execute(
            "SELECT id,data FROM controller_objects "
            "WHERE kind='export' AND id=ANY(%s) ORDER BY id FOR UPDATE",
            (list(jobs),),
        )
        artifacts = dict(cursor.fetchall())
        keys, metadata_only = self._retention_targets(jobs, artifacts)
        shared = self._shared_retention_keys(cursor, list(keys.values())) if keys else set()
        intents = self._lock_retention_intents(cursor, keys, jobs) if keys else {}
        cleanup: dict[str, tuple[str, str]] = {}
        for export_id, key in keys.items():
            if key in shared:
                logger.warning("PCAP retention held for %s: shared object reference", export_id)
                continue
            cleanup_id = self._ready_retention_cleanup(
                cursor, now, artifacts[export_id], intents[key]
            )
            if cleanup_id is None:
                logger.warning("PCAP retention held for %s: conflicting cleanup intent", export_id)
                continue
            cleanup[export_id] = (cleanup_id, key)
        ordered = [item for item in jobs if item in metadata_only or item in cleanup]
        if cleanup:
            cursor.execute(
                "DELETE FROM controller_objects WHERE kind='export' AND id=ANY(%s)",
                (list(cleanup),),
            )
            if cursor.rowcount != len(cleanup):
                raise ExportQueueStorageError("PCAP retention lost artifact ownership")
        if ordered:
            cursor.execute("DELETE FROM pcap_export_jobs WHERE export_id=ANY(%s)", (ordered,))
            if cursor.rowcount != len(ordered):
                raise ExportQueueStorageError("PCAP retention lost lifecycle ownership")
        return ordered, list(cleanup.values())

    def _cleanup_retained_export(self, cleanup_id: str, object_key: str) -> None:
        with self._owned_export_cursor() as cursor:
            cursor.execute(
                "UPDATE controller_objects "
                "SET data=jsonb_set(data,'{state}','\"DELETING\"'::jsonb) "
                "WHERE kind='pcap_export_cleanup' AND id=%s "
                "AND data->>'object_key'=%s AND data->>'state'='READY' "
                + self._CLEANUP_UNREFERENCED,
                (cleanup_id, object_key),
            )
            if cursor.rowcount != 1:
                logger.warning("PCAP cleanup held for %s: changed intent or reference", cleanup_id)
                return
        if not self._cleanup_claim_current(cleanup_id, object_key):
            return
        self.blob_store.delete(object_key)
        with self._owned_export_cursor() as cursor:
            cursor.execute(
                "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s "
                "AND data->>'object_key'=%s AND data->>'state'='DELETING' "
                "AND NOT (data ? 'cleanup_claim')",
                (cleanup_id, object_key),
            )

    def retain_pcap_export_jobs(
        self,
        *,
        now: datetime,
        max_age_seconds: int,
        max_count: int,
        max_artifact_bytes: int,
    ) -> list[str]:
        try:
            with self._owned_export_cursor() as cursor:
                jobs = self._expired_pcap_exports(
                    cursor, now - timedelta(seconds=max_age_seconds), max_count, max_artifact_bytes
                )
                if not jobs:
                    return []
                ordered, cleanup = self._retire_pcap_exports(cursor, now, jobs)
        except Exception as exc:
            raise ExportQueueStorageError("PCAP export lifecycle storage unavailable") from exc

        for cleanup_id, object_key in cleanup:
            try:
                self._cleanup_retained_export(cleanup_id, object_key)
            except Exception:
                logger.warning("Deferred PCAP artifact cleanup failed", exc_info=True)
        return ordered
