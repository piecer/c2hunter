"""Job deletion, derived-data fences and post-commit object cleanup."""

from __future__ import annotations

import json
from contextlib import AbstractContextManager
from datetime import UTC, datetime

from ._capture_delivery_rows import delivery_kind
from ._postgres_posting_rows import PostgresPostingRows
from ._postgres_session import _AI_TERMINAL_STATUSES, PostgresBlobKeys, PostgresSession, logger


class PostgresJobDeletion(PostgresSession, PostgresBlobKeys, PostgresPostingRows):
    def _deletion_guard(self) -> AbstractContextManager[None]:
        from psycopg.pq import TransactionStatus

        # Check under the facade lock *before* installing a rollback handler.
        connection = self.connection
        info = getattr(connection, "info", None)
        if connection.autocommit or (
            info is not None and info.transaction_status != TransactionStatus.IDLE
        ):
            raise RuntimeError("job deletion requires an idle connection")
        return self._rollback_on_error()

    def delete_job(self, job_id: str) -> bool:
        with self._lock, self._deletion_guard(), self.connection.cursor() as cursor:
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
                self.connection.commit()
                return False
            cursor.execute(
                "SELECT data FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
                (job_id,),
            )
            row = cursor.fetchone()
            if row is None:
                self.connection.commit()
                return False
            cursor.execute(
                "SELECT data->>'status' FROM ai_analysis_runs WHERE analysis_job_id=%s FOR UPDATE",
                (job_id,),
            )
            if any(str(item[0]) not in _AI_TERMINAL_STATUSES for item in cursor.fetchall()):
                self.connection.commit()
                return False
            cursor.execute(
                "SELECT id,data->>'object_key' FROM controller_objects "
                "WHERE kind='export' AND data->>'job_id'=%s",
                (job_id,),
            )
            export_objects = [(str(item[0]), str(item[1])) for item in cursor.fetchall() if item[1]]
            job_data = row[0] if isinstance(row[0], dict) else json.loads(row[0])
            live_segment_rows: list[tuple[str, str | None]] = []
            if job_data.get("mode") == "LIVE":
                cursor.execute(
                    "SELECT id,data->>'object_key' FROM controller_objects "
                    "WHERE kind='sensor_pcap' AND data->>'analysis_job_id'=%s "
                    "ORDER BY data->>'uploaded_at',id FOR UPDATE",
                    (job_id,),
                )
                live_segment_rows = [
                    (str(item[0]), str(item[1]) if item[1] else None) for item in cursor.fetchall()
                ]
                cleanup_objects = [
                    (f"job-delete:{job_id}:sensor-pcap:{segment_id}", object_key)
                    for segment_id, object_key in live_segment_rows
                    if object_key is not None
                ]
            else:
                cleanup_objects = [
                    (f"job-delete:{job_id}:{export_id}", object_key)
                    for export_id, object_key in export_objects
                ]
                cursor.execute(
                    "SELECT object_key FROM pcap_capture_source_versions "
                    "WHERE source_kind='PCAP_UPLOAD' AND source_id=%s",
                    (job_id,),
                )
                capture_row = cursor.fetchone()
                capture_key = (
                    str(capture_row[0]) if capture_row is not None else self._capture_key(job_id)
                )
                cleanup_objects.append((f"job-delete:{job_id}:capture", capture_key))
            unique_cleanup_objects: dict[str, str] = {}
            for cleanup_source, object_key in cleanup_objects:
                unique_cleanup_objects.setdefault(object_key, cleanup_source)
            cleanup_objects = [
                (cleanup_source, object_key)
                for object_key, cleanup_source in unique_cleanup_objects.items()
            ]
            cleanup: list[tuple[str, str]] = []
            for cleanup_source, object_key in cleanup_objects:
                cleanup_id = self._pcap_cleanup_id(cleanup_source, object_key)
                cleanup.append((cleanup_id, object_key))
                cursor.execute(
                    "INSERT INTO controller_objects(kind,id,data) "
                    "VALUES('pcap_export_cleanup',%s,%s::jsonb) "
                    "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
                    (
                        cleanup_id,
                        self._json(
                            {
                                "object_key": object_key,
                                "created_at": datetime.now(UTC).isoformat(),
                            }
                        ),
                    ),
                )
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
            self._lock_posting_lifecycle_for_sources(cursor, "PCAP_UPLOAD", [job_id])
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
            if live_segment_rows:
                segment_ids = [segment_id for segment_id, _object_key in live_segment_rows]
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
            cursor.execute("DELETE FROM job_idempotency WHERE job_id=%s", (job_id,))
            cursor.execute("DELETE FROM controller_objects WHERE kind=%s", (delivery_kind(job_id),))
            cursor.execute(
                "DELETE FROM controller_objects WHERE kind='c2-manual-review-v1' AND id=%s",
                (job_id,),
            )
            cursor.execute("DELETE FROM controller_objects WHERE kind='job' AND id=%s", (job_id,))
            self._audit("job-delete", job_id, {"id": job_id})
            self.connection.commit()
        self._cleanup_deleted_job(cleanup)
        return True

    def _cleanup_deleted_job(self, cleanup: list[tuple[str, str]]) -> None:
        for cleanup_id, object_key in cleanup:
            try:
                self.blob_store.delete(object_key)
            except Exception:
                logger.warning(
                    "Failed to delete blob %s after job deletion; cleanup remains queued",
                    object_key,
                )
                continue
            try:
                with self._lock, self._deletion_guard(), self.connection.cursor() as cursor:
                    cursor.execute(
                        "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s "
                        "AND data->>'object_key'=%s",
                        (cleanup_id, object_key),
                    )
                    self.connection.commit()
            except Exception:
                logger.warning(
                    "Failed to acknowledge blob cleanup %s after job deletion",
                    object_key,
                    exc_info=True,
                )

    def delete_retained_source(self, job_id: str) -> bool:
        return self.delete_job(job_id)
