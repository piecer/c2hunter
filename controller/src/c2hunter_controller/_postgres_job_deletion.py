"""Job deletion, derived-data fences and post-commit object cleanup."""

from __future__ import annotations

import json
from abc import abstractmethod
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager, suppress
from datetime import UTC, datetime
from typing import Any, NoReturn
from uuid import uuid4

from ._capture_delivery_rows import delivery_kind
from ._postgres_posting_rows import PostgresPostingRows
from ._postgres_session import _AI_TERMINAL_STATUSES, PostgresBlobKeys, PostgresSession, logger
from .pcap_export_store import ExportQueueStorageError


def _hold_deletion(job_id: str, reason: str) -> NoReturn:
    logger.warning("PCAP cleanup held for job %s: %s", job_id, reason)
    raise ExportQueueStorageError("PCAP cleanup ownership could not be verified")


def _check_key(job_id: str, key: str | None, prefix: str) -> None:
    if not key or not key.startswith(prefix) or {"", ".", ".."}.intersection(key.split("/")):
        _hold_deletion(job_id, "missing or invalid object key")


def _require_unreferenced(cursor: Any, job_id: str, keys: list[str]) -> None:
    # Inspect the transactional post-image. Any remaining owner (including an
    # unlinked sensor archive or another job's synchronous copy) vetoes commit.
    if not keys:
        return
    cursor.execute(
        "SELECT 1 FROM controller_objects WHERE kind IN ('export','sensor_pcap') "
        "AND data->>'object_key'=ANY(%s) "
        "UNION ALL SELECT 1 FROM pcap_export_jobs WHERE data->>'object_key'=ANY(%s) "
        "UNION ALL SELECT 1 FROM pcap_capture_source_versions WHERE object_key=ANY(%s) "
        "UNION ALL SELECT 1 FROM pcap_offset_index_jobs WHERE object_key=ANY(%s) LIMIT 1",
        (keys, keys, keys, keys),
    )
    if cursor.fetchall():
        _hold_deletion(job_id, "shared object")


@contextmanager
def _owned_transaction(connection: Any) -> Iterator[Any]:
    try:
        yield connection
    except BaseException:
        # Never reconnect to roll back a different session.
        if not connection.closed:
            try:
                connection.rollback()
            except Exception:
                with suppress(Exception):
                    connection.close()
        raise


class PostgresJobDeletion(PostgresSession, PostgresBlobKeys, PostgresPostingRows):
    database_url: str

    @abstractmethod
    def _deletion_session(self) -> AbstractContextManager[PostgresJobDeletion]: ...

    def _idle_connection(self) -> Any:
        from psycopg.pq import TransactionStatus

        # Check under the facade lock *before* installing a rollback handler.
        connection = self.connection
        if connection.autocommit or connection.info.transaction_status != TransactionStatus.IDLE:
            raise RuntimeError("job deletion requires an idle connection")
        return connection

    def _commit_deletion(self, connection: Any, job_id: str) -> bool:
        """Return whether to attempt inline cleanup; the outbox owns all retries."""
        import psycopg

        receipt = uuid4().hex
        self._audit("job-delete", job_id, {"id": job_id, "deletion_id": receipt})
        try:
            connection.commit()
        except Exception as exc:
            # A lost COMMIT reply is neither a rollback nor permission to issue
            # deletes from memory. Confirm only this transaction on a fresh session.
            try:
                connection.close()
                with psycopg.connect(
                    self.database_url, autocommit=True, connect_timeout=5
                ) as check:
                    confirmed = check.execute(
                        "SELECT 1 FROM audit_events WHERE kind='job-delete' AND object_id=%s "
                        "AND data->>'deletion_id'=%s AND NOT EXISTS (SELECT 1 FROM "
                        "controller_objects WHERE kind='job' AND id=%s) LIMIT 1",
                        (job_id, receipt, job_id),
                    ).fetchone()
            except Exception:
                logger.warning("Job deletion readback unavailable for %s", job_id)
                confirmed = None
            if confirmed is None:
                raise ExportQueueStorageError("Job deletion not confirmed") from exc
            return False
        return True

    def _upload_key_for_deletion(self, cursor: Any, job_id: str, job: dict[str, Any]) -> str | None:
        self._lock_posting_lifecycle_for_sources(cursor, "PCAP_UPLOAD", [job_id])
        cursor.execute(
            "SELECT object_key FROM pcap_capture_source_versions "
            "WHERE source_kind='PCAP_UPLOAD' AND source_id=%s",
            (job_id,),
        )
        row = cursor.fetchone()
        if row is not None:
            key = str(row[0])
            if key != self._capture_key(job_id):
                _check_key(job_id, key, f"captures/{job_id}/")
            return key
        # Legacy uploads predate generation keys. An unfulfilled upload or
        # an inherited source is not proof that this job retained any bytes.
        source = job.get("source")
        if (
            job.get("id") == job_id
            and not job.get("parent_job_id")
            and isinstance(source, dict)
            and source.get("packet_bytes_retained") is True
        ):
            return self._capture_key(job_id)
        return None

    @staticmethod
    def _delete_upload_indexes(cursor: Any, job_id: str) -> None:
        cursor.execute(
            "DELETE FROM pcap_posting_index_intents WHERE source_kind='PCAP_UPLOAD' "
            "AND source_id=%s",
            (job_id,),
        )
        cursor.execute(
            "DELETE FROM pcap_posting_index_generations WHERE source_kind='PCAP_UPLOAD' "
            "AND source_id=%s",
            (job_id,),
        )
        cursor.execute(
            "DELETE FROM pcap_offset_index_generations WHERE source_kind='PCAP_UPLOAD' "
            "AND source_id=%s",
            (job_id,),
        )
        cursor.execute(
            "DELETE FROM pcap_capture_source_versions WHERE source_kind='PCAP_UPLOAD' "
            "AND source_id=%s",
            (job_id,),
        )

    @staticmethod
    def _lock_job_exports(cursor: Any, job_id: str) -> dict[str, str]:
        # Match terminal retention's lock order: lifecycle before artifact.
        cursor.execute(
            "SELECT export_id,data->>'object_key' FROM pcap_export_jobs "
            "WHERE parent_job_id=%s ORDER BY completed_at,export_id FOR UPDATE",
            (job_id,),
        )
        terminal = cursor.fetchall()
        cursor.execute(
            "SELECT id,data->>'object_key' FROM controller_objects "
            "WHERE kind='export' AND data->>'job_id'=%s ORDER BY id FOR UPDATE",
            (job_id,),
        )
        exports = dict(cursor.fetchall())
        for key in exports.values():
            _check_key(job_id, key, "exports/")
        if any(key and key != exports.get(export_id) for export_id, key in terminal):
            _hold_deletion(job_id, "lifecycle and export disagree")
        return exports

    @staticmethod
    def _lock_live_segments(cursor: Any, job_id: str) -> list[tuple[str, str | None]]:
        # Admission and publication need the job lock we already hold. Failure,
        # completion and recovery instead own the task before marking its segment.
        cursor.execute(
            "SELECT task.source_id FROM pcap_offset_index_jobs AS task "
            "JOIN controller_objects AS segment ON segment.kind='sensor_pcap' "
            "AND segment.id=task.source_id WHERE task.source_kind='LIVE_SEGMENT' "
            "AND segment.data->>'analysis_job_id'=%s ORDER BY task.source_id FOR UPDATE OF task",
            (job_id,),
        )
        cursor.fetchall()
        cursor.execute(
            "SELECT id,data->>'object_key' FROM controller_objects "
            "WHERE kind='sensor_pcap' AND data->>'analysis_job_id'=%s "
            "ORDER BY data->>'uploaded_at',id FOR UPDATE",
            (job_id,),
        )
        segments = list(cursor.fetchall())
        for _, key in segments:
            if key is None:
                logger.warning(
                    "No stored object key for LIVE segment of %s; no key inferred", job_id
                )
            else:
                _check_key(job_id, key, "sensor-pcaps/")
        return segments

    def _deletion_objects(
        self, cursor: Any, job_id: str, job: dict[str, Any]
    ) -> tuple[list[tuple[str, str]], list[str]]:
        objects = [
            (f"publication:{export_id}", key)
            for export_id, key in self._lock_job_exports(cursor, job_id).items()
        ]
        segment_ids: list[str] = []
        if job.get("mode") == "LIVE":
            for segment_id, key in self._lock_live_segments(cursor, job_id):
                segment_ids.append(segment_id)
                if key is not None:
                    objects.append((f"job-delete:{job_id}:sensor-pcap:{segment_id}", key))
        elif job.get("mode") == "PCAP_UPLOAD":
            capture_key = self._upload_key_for_deletion(cursor, job_id, job)
            if capture_key is not None:
                objects.append((f"job-delete:{job_id}:capture", capture_key))
        return objects, segment_ids

    def _queue_job_cleanup(
        self, cursor: Any, job_id: str, objects: list[tuple[str, str]]
    ) -> list[tuple[str, str]]:
        by_key: dict[str, str] = {}
        scopes: dict[tuple[str, str], str] = {}
        for scope, key in objects:
            cleanup_id = self._pcap_cleanup_id(scope, key)
            by_key.setdefault(key, cleanup_id)
            scopes[cleanup_id, key] = scope
        # Sync copies can still own a STAGED publication intent. Reuse that
        # exact row even when multiple metadata rows alias the same object.
        staged_exports: dict[str, str] = {}
        if by_key:
            # A damaged payload can hide a hold by another producer (including
            # capture replacement). The key suffix can veto, but only an exact
            # (publication ID, key, export ID) in scopes can authorize takeover.
            cursor.execute(
                "SELECT id,data->>'object_key',data->>'state',data->'export_id' "
                "FROM controller_objects "
                "WHERE kind='pcap_export_cleanup' "
                "AND (data->>'object_key'=ANY(%s) OR right(id,17)=ANY(%s)) "
                "ORDER BY id FOR UPDATE",
                (list(by_key), [owner[-17:] for owner in by_key.values()]),
            )
            for owner, key, state, export_id in cursor.fetchall():
                if (
                    state != "STAGED"
                    or not isinstance(export_id, str)
                    or scopes.get((owner, key)) != f"publication:{export_id}"
                    or key in staged_exports
                ):
                    _hold_deletion(job_id, "conflicting cleanup intent")
                staged_exports[key] = export_id
                by_key[key] = owner
        for key, cleanup_id in by_key.items():
            cursor.execute(
                "INSERT INTO controller_objects(kind,id,data) "  # noqa: S608 -- fixed owner CAS
                "VALUES('pcap_export_cleanup',%s,%s::jsonb) " + self._TAKE_STAGED,
                (
                    cleanup_id,
                    self._json(
                        {
                            "object_key": key,
                            "created_at": datetime.now(UTC).isoformat(),
                            "state": "READY",
                        }
                    ),
                    staged_exports.get(key),
                ),
            )
            if cursor.rowcount != 1:
                _hold_deletion(job_id, "cleanup identity changed")
        return [(owner, key) for key, owner in by_key.items()]

    def delete_job(self, job_id: str) -> bool:
        # Another publisher may already have captured the facade's connection
        # for a later rollback. Never lend it the deletion, its audit or its ACKs.
        with self._deletion_session() as owner:
            with self._lock:
                self._idle_connection()
                cleanup = owner._delete_job_metadata(job_id)
            if cleanup is None:
                return False
            if cleanup:
                owner._cleanup_deleted_job(cleanup)
            return True

    def _delete_job_metadata(self, job_id: str) -> list[tuple[str, str]] | None:
        with (
            self._lock,
            _owned_transaction(self._idle_connection()) as connection,
            connection.cursor() as cursor,
        ):
            cursor.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                ("pcap-export-admission",),
            )
            cursor.execute(
                "SELECT 1 FROM pcap_export_jobs WHERE (parent_job_id=%s "
                "OR source_job_id=%s OR data->'provenance_job_ids' ? %s) "
                "AND status IN ('QUEUED','RUNNING') FOR UPDATE",
                (job_id, job_id, job_id),
            )
            if cursor.fetchone() is not None:
                connection.commit()
                return None
            cursor.execute(
                "SELECT data FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
                (job_id,),
            )
            row = cursor.fetchone()
            if row is None:
                connection.commit()
                return None
            cursor.execute(
                "SELECT data->>'status' FROM ai_analysis_runs WHERE analysis_job_id=%s FOR UPDATE",
                (job_id,),
            )
            if any(str(item[0]) not in _AI_TERMINAL_STATUSES for item in cursor.fetchall()):
                connection.commit()
                return None
            job_data = row[0] if isinstance(row[0], dict) else json.loads(row[0])
            cleanup_objects, segment_ids = self._deletion_objects(cursor, job_id, job_data)
            cleanup = self._queue_job_cleanup(cursor, job_id, cleanup_objects)
            cursor.execute(
                "DELETE FROM ai_feedback WHERE assessment_id IN "
                "(SELECT assessment_id FROM ai_candidate_assessments "
                "WHERE ai_run_id IN "
                "(SELECT run_id FROM ai_analysis_runs WHERE analysis_job_id=%s))",
                (job_id,),
            )
            cursor.execute(
                "DELETE FROM ai_generated_artifacts WHERE assessment_id IN "
                "(SELECT assessment_id FROM ai_candidate_assessments "
                "WHERE ai_run_id IN "
                "(SELECT run_id FROM ai_analysis_runs WHERE analysis_job_id=%s))",
                (job_id,),
            )
            cursor.execute(
                "DELETE FROM ai_candidate_assessments WHERE ai_run_id IN "
                "(SELECT run_id FROM ai_analysis_runs WHERE analysis_job_id=%s)",
                (job_id,),
            )
            cursor.execute("DELETE FROM ai_analysis_runs WHERE analysis_job_id=%s", (job_id,))
            cursor.execute(
                "DELETE FROM controller_objects WHERE kind='export' AND data->>'job_id'=%s",
                (job_id,),
            )
            cursor.execute(
                "DELETE FROM pcap_export_jobs WHERE parent_job_id=%s",
                (job_id,),
            )
            cursor.execute("DELETE FROM job_candidates WHERE job_id=%s", (job_id,))
            cursor.execute("DELETE FROM candidate_records WHERE job_id=%s", (job_id,))
            cursor.execute("DELETE FROM job_flow_record_chunks WHERE job_id=%s", (job_id,))
            cursor.execute("DELETE FROM job_flow_records WHERE job_id=%s", (job_id,))
            cursor.execute("DELETE FROM job_payload_signatures WHERE job_id=%s", (job_id,))
            if job_data.get("mode") == "PCAP_UPLOAD":
                self._delete_upload_indexes(cursor, job_id)
            if segment_ids:
                self._lock_posting_lifecycle_for_sources(cursor, "LIVE_SEGMENT", segment_ids)
                cursor.execute(
                    "DELETE FROM pcap_posting_index_intents WHERE source_kind='LIVE_SEGMENT' "
                    "AND source_id=ANY(%s)",
                    (segment_ids,),
                )
                cursor.execute(
                    "DELETE FROM pcap_posting_index_generations "
                    "WHERE source_kind='LIVE_SEGMENT' AND source_id=ANY(%s)",
                    (segment_ids,),
                )
                cursor.execute(
                    "DELETE FROM pcap_offset_index_jobs WHERE source_kind='LIVE_SEGMENT' "
                    "AND source_id=ANY(%s)",
                    (segment_ids,),
                )
                cursor.execute(
                    "DELETE FROM pcap_offset_index_owners WHERE source_kind='LIVE_SEGMENT' "
                    "AND source_id=ANY(%s)",
                    (segment_ids,),
                )
                cursor.execute(
                    "DELETE FROM pcap_offset_index_generations WHERE source_kind='LIVE_SEGMENT' "
                    "AND source_id=ANY(%s)",
                    (segment_ids,),
                )
                cursor.execute(
                    "DELETE FROM pcap_capture_source_versions WHERE source_kind='LIVE_SEGMENT' "
                    "AND source_id=ANY(%s)",
                    (segment_ids,),
                )
                cursor.execute(
                    "DELETE FROM controller_objects WHERE kind='sensor_pcap' AND id=ANY(%s)",
                    (segment_ids,),
                )
            _require_unreferenced(cursor, job_id, [key for _, key in cleanup])
            cursor.execute("DELETE FROM job_idempotency WHERE job_id=%s", (job_id,))
            cursor.execute("DELETE FROM controller_objects WHERE kind=%s", (delivery_kind(job_id),))
            cursor.execute(
                "DELETE FROM controller_objects WHERE kind='c2-manual-review-v1' AND id=%s",
                (job_id,),
            )
            cursor.execute("DELETE FROM controller_objects WHERE kind='job' AND id=%s", (job_id,))
            return cleanup if self._commit_deletion(connection, job_id) else []

    def _claim_job_cleanup(self, cleanup_id: str, object_key: str) -> bool:
        # This private session is idle after the metadata commit. Commit the
        # conditional claim as a single statement, never across object I/O.
        with self._lock:
            connection = self._idle_connection()
            connection.autocommit = True
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        "UPDATE controller_objects "
                        "SET data=jsonb_set(data,'{state}','\"DELETING\"'::jsonb) "
                        "WHERE kind='pcap_export_cleanup' AND id=%s "
                        "AND data->>'object_key'=%s AND data->>'state'='READY' "
                        + self._CLEANUP_UNREFERENCED,
                        (cleanup_id, object_key),
                    )
                    if cursor.rowcount != 1:
                        self._report_cleanup_holds(cursor, cleanup_id)
                        return False
            finally:
                connection.autocommit = False
        return self._cleanup_claim_current(cleanup_id, object_key)

    def _cleanup_deleted_job(self, cleanup: list[tuple[str, str]]) -> None:
        for cleanup_id, object_key in cleanup:
            try:
                if not self._claim_job_cleanup(cleanup_id, object_key):
                    continue
                self.blob_store.delete(object_key)
            except Exception:
                logger.warning(
                    "Failed to delete blob %s after job deletion; cleanup remains queued",
                    object_key,
                )
                continue
            self._ack_job_cleanup(cleanup_id, object_key)

    def _ack_job_cleanup(self, cleanup_id: str, object_key: str) -> None:
        try:
            with (
                self._lock,
                _owned_transaction(self._idle_connection()) as connection,
                connection.cursor() as cursor,
            ):
                cursor.execute(
                    "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s "
                    "AND data->>'object_key'=%s AND data->>'state'='DELETING' "
                    "AND NOT (data ? 'cleanup_claim')",
                    (cleanup_id, object_key),
                )
                connection.commit()
        except Exception:
            logger.warning(
                "Failed to acknowledge blob cleanup %s after job deletion",
                object_key,
                exc_info=True,
            )

    def delete_retained_source(self, job_id: str) -> bool:
        return self.delete_job(job_id)
