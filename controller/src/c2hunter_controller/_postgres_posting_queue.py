"""PostgreSQL posting intents, task leases, recovery and reconciliation."""

from __future__ import annotations

import secrets
from typing import Any, cast

from c2hunter_analysis.pcap_index import (
    PCAP_OFFSET_INDEX_PARSER_CONTRACT_VERSION,
    PCAP_OFFSET_INDEX_SCHEMA_VERSION,
)
from c2hunter_analysis.pcap_postings import (
    PCAP_FILTER_CONTRACT_VERSION,
    PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION,
    PCAP_POSTING_INDEX_SCHEMA_VERSION,
)

from c2hunter_controller.pcap_offset_index import (
    CaptureSourceVersion,
    StructuralIndexSnapshot,
    validate_structural_index,
)
from c2hunter_controller.pcap_posting_index_queue import (
    PostingIndexAdmission,
    PostingIndexIntent,
    PostingIndexIntentStatus,
    PostingIndexTask,
    PostingIndexTaskSpec,
    PostingIndexTaskStatus,
    PostingSourceKind,
    sanitize_error_code,
)

from ._postgres_posting_rows import PostgresPostingRows
from ._postgres_session import PostgresSession, _serialize_shared_connection


class PostgresPostingQueue(PostgresSession, PostgresPostingRows):
    @_serialize_shared_connection
    def request_posting_index_backfill(self, *, limit: int) -> int:
        if limit <= 0:
            raise ValueError("posting backfill limit must be positive")
        query = f"""
WITH eligible_posting_parents AS (
  SELECT source.source_kind,
         source.source_id,
         source.source_version_id,
         source.source_size_bytes,
         source.source_sha256,
         generation.capture_format,
         owner.build_id AS parent_structural_build_id,
         generation.index_sha256 AS parent_structural_index_sha256,
         generation.schema_version AS structural_schema_version,
         generation.parser_contract_version AS structural_parser_contract_version
  FROM pcap_offset_index_owners AS owner
  JOIN pcap_offset_index_generations AS generation
    ON generation.build_id=owner.build_id
  JOIN pcap_capture_source_versions AS source
    ON source.source_kind=owner.source_kind
   AND source.source_id=owner.source_id
  WHERE generation.state='READY'
    AND generation.source_kind=source.source_kind
    AND generation.source_id=source.source_id
    AND generation.source_version_id=source.source_version_id
    AND generation.source_size_bytes=source.source_size_bytes
    AND generation.source_sha256=source.source_sha256
    AND generation.schema_version=%s
    AND generation.parser_contract_version=%s
    AND (
      (
        source.source_kind='PCAP_UPLOAD'
        AND EXISTS (
          SELECT 1 FROM controller_objects AS job
          WHERE job.kind='job'
            AND job.id=source.source_id
            AND job.data->>'mode'='PCAP_UPLOAD'
        )
      )
      OR
      (
        source.source_kind='LIVE_SEGMENT'
        AND EXISTS (
          SELECT 1
          FROM controller_objects AS segment
          JOIN controller_objects AS job
            ON job.kind='job'
           AND job.id=segment.data->>'analysis_job_id'
          WHERE segment.kind='sensor_pcap'
            AND segment.id=source.source_id
            AND job.data->>'mode'='LIVE'
            AND segment.data->>'sha256'=source.source_sha256
            AND (segment.data->>'size_bytes')::bigint=source.source_size_bytes
        )
        AND EXISTS (
          SELECT 1 FROM pcap_offset_index_jobs AS live_task
          WHERE live_task.source_kind='LIVE_SEGMENT'
            AND live_task.source_id=source.source_id
            AND live_task.status='COMPLETED'
            AND live_task.source_size_bytes=source.source_size_bytes
            AND live_task.source_sha256=source.source_sha256
            AND live_task.published_source_version_id=source.source_version_id
        )
      )
    )
    AND NOT EXISTS (
      SELECT 1 FROM pcap_posting_index_intents AS intent
      WHERE intent.source_kind=source.source_kind
        AND intent.source_id=source.source_id
        AND intent.source_version_id=source.source_version_id
        AND intent.parent_structural_build_id=owner.build_id
        AND intent.posting_schema_version=%s
        AND intent.posting_parser_contract_version=%s
        AND intent.filter_contract_version=%s
    )
    AND NOT EXISTS (
      SELECT 1
      FROM pcap_posting_index_jobs AS task
      JOIN pcap_posting_index_intents AS task_intent USING(source_kind,source_id)
      WHERE task.source_kind=source.source_kind
        AND task.source_id=source.source_id
        AND task.parent_structural_build_id=owner.build_id
        AND task_intent.source_version_id=source.source_version_id
        AND task_intent.posting_schema_version=%s
        AND task_intent.posting_parser_contract_version=%s
        AND task_intent.filter_contract_version=%s
    )
    AND NOT EXISTS (
      SELECT 1
      FROM pcap_posting_index_owners AS posting_owner
      JOIN pcap_posting_index_generations AS posting_generation
        ON posting_generation.build_id=posting_owner.build_id
      WHERE posting_owner.source_kind=source.source_kind
        AND posting_owner.source_id=source.source_id
        AND posting_owner.parent_structural_build_id=owner.build_id
        AND posting_generation.state='READY'
        AND posting_generation.source_version_id=source.source_version_id
        AND posting_generation.posting_schema_version={PCAP_POSTING_INDEX_SCHEMA_VERSION}
        AND posting_generation.posting_parser_contract_version=
            {PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION}
        AND posting_generation.filter_contract_version={PCAP_FILTER_CONTRACT_VERSION}
    )
  ORDER BY source.source_kind,source.source_id
  LIMIT %s
  FOR UPDATE OF owner SKIP LOCKED
), inserted_posting_intents AS (
  INSERT INTO pcap_posting_index_intents(
    {self._POSTING_SPEC_COLUMNS},status,requested_at,updated_at,
    published_build_id,error_code
  )
  SELECT source_kind,source_id,source_version_id,source_size_bytes,source_sha256,
         capture_format,parent_structural_build_id,parent_structural_index_sha256,
         structural_schema_version,structural_parser_contract_version,
         {PCAP_POSTING_INDEX_SCHEMA_VERSION},
         {PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION},
         {PCAP_FILTER_CONTRACT_VERSION},
         'PENDING',clock_timestamp(),clock_timestamp(),NULL,NULL
  FROM eligible_posting_parents
  ON CONFLICT(source_kind,source_id) DO NOTHING
  RETURNING source_kind,source_id
)
SELECT source_kind,source_id
FROM inserted_posting_intents
ORDER BY source_kind,source_id
"""  # noqa: S608 -- interpolation uses fixed internal columns/contracts only
        connection = self.connection
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    query,
                    (
                        PCAP_OFFSET_INDEX_SCHEMA_VERSION,
                        PCAP_OFFSET_INDEX_PARSER_CONTRACT_VERSION,
                        PCAP_POSTING_INDEX_SCHEMA_VERSION,
                        PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION,
                        PCAP_FILTER_CONTRACT_VERSION,
                        PCAP_POSTING_INDEX_SCHEMA_VERSION,
                        PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION,
                        PCAP_FILTER_CONTRACT_VERSION,
                        limit,
                    ),
                )
                inserted = cursor.fetchall()
            connection.commit()
            return len(inserted)
        except Exception:
            connection.rollback()
            raise

    @_serialize_shared_connection
    def request_posting_index(
        self, source_version: CaptureSourceVersion, parent: StructuralIndexSnapshot
    ) -> PostingIndexIntent | None:
        if (
            source_version.source_kind not in {"PCAP_UPLOAD", "LIVE_SEGMENT"}
            or not validate_structural_index(parent)
            or parent.binding.source_kind != source_version.source_kind
            or parent.binding.source_id != source_version.source_id
            or parent.binding.source_version_id != source_version.source_version_id
            or parent.binding.source_size_bytes != source_version.source_size_bytes
            or parent.binding.source_sha256 != source_version.source_sha256
        ):
            return None
        spec = PostingIndexTaskSpec.from_binding(source_version, parent)
        connection = self.connection
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT source_kind,source_id,object_key,source_version_id,"
                    "source_size_bytes,source_sha256 FROM pcap_capture_source_versions "
                    "WHERE source_kind=%s AND source_id=%s FOR UPDATE",
                    (spec.source_kind, spec.source_id),
                )
                source_row = cursor.fetchone()
                if source_row != (
                    source_version.source_kind,
                    source_version.source_id,
                    source_version.object_key,
                    source_version.source_version_id,
                    source_version.source_size_bytes,
                    source_version.source_sha256,
                ):
                    connection.rollback()
                    return None
                cursor.execute(
                    "SELECT owner.build_id,generation.index_sha256,generation.state "
                    "FROM pcap_offset_index_owners AS owner JOIN "
                    "pcap_offset_index_generations AS generation "
                    "ON generation.build_id=owner.build_id WHERE owner.source_kind=%s "
                    "AND owner.source_id=%s AND owner.build_id=%s AND generation.state='READY' "
                    "FOR UPDATE OF owner,generation",
                    (spec.source_kind, spec.source_id, spec.parent_structural_build_id),
                )
                if cursor.fetchone() != (
                    parent.build_id,
                    parent.index_sha256,
                    "READY",
                ):
                    connection.rollback()
                    return None
                cursor.execute(
                    f"SELECT {self._POSTING_INTENT_COLUMNS} "  # noqa: S608 -- fixed internal columns
                    "FROM pcap_posting_index_intents WHERE source_kind=%s AND source_id=%s "
                    "FOR UPDATE",
                    (spec.source_kind, spec.source_id),
                )
                row = cursor.fetchone()
                if row is not None:
                    current = self._posting_intent(row)
                    if current.spec.identity == spec.identity:
                        connection.commit()
                        return current
                values = self._posting_spec_values(spec)
                cursor.execute(
                    "INSERT INTO pcap_posting_index_intents("
                    + self._POSTING_SPEC_COLUMNS
                    + ",status,requested_at,updated_at,published_build_id,error_code) "
                    "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'PENDING',"
                    "clock_timestamp(),clock_timestamp(),NULL,NULL) "
                    "ON CONFLICT(source_kind,source_id) DO UPDATE SET "
                    "source_version_id=excluded.source_version_id,"
                    "source_size_bytes=excluded.source_size_bytes,"
                    "source_sha256=excluded.source_sha256,capture_format=excluded.capture_format,"
                    "parent_structural_build_id=excluded.parent_structural_build_id,"
                    "parent_structural_index_sha256=excluded.parent_structural_index_sha256,"
                    "structural_schema_version=excluded.structural_schema_version,"
                    "structural_parser_contract_version=excluded.structural_parser_contract_version,"
                    "posting_schema_version=excluded.posting_schema_version,"
                    "posting_parser_contract_version=excluded.posting_parser_contract_version,"
                    "filter_contract_version=excluded.filter_contract_version,status='PENDING',"
                    "requested_at=clock_timestamp(),updated_at=clock_timestamp(),"
                    "published_build_id=NULL,error_code=NULL RETURNING "
                    + self._POSTING_INTENT_COLUMNS,
                    values,
                )
                stored = cursor.fetchone()
                if stored is None or cursor.rowcount != 1:
                    connection.rollback()
                    return None
            connection.commit()
            return self._posting_intent(stored)
        except Exception:
            connection.rollback()
            raise

    @_serialize_shared_connection
    def get_posting_index_intent(
        self, source_kind: PostingSourceKind, source_id: str
    ) -> PostingIndexIntent | None:
        with self._shared_cursor() as cursor:
            cursor.execute(
                f"SELECT {self._POSTING_INTENT_COLUMNS} FROM pcap_posting_index_intents "  # noqa: S608 -- fixed internal columns
                "WHERE source_kind=%s AND source_id=%s",
                (source_kind, source_id),
            )
            row = cursor.fetchone()
            return self._posting_intent(row) if row is not None else None

    @_serialize_shared_connection
    def admit_posting_index(
        self,
        source_kind: PostingSourceKind,
        source_id: str,
        *,
        capacity: int,
        max_attempts: int,
    ) -> PostingIndexAdmission:
        if capacity <= 0 or max_attempts <= 0:
            raise ValueError("posting queue bounds must be positive")
        connection = self.connection
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT {self._POSTING_INTENT_COLUMNS} FROM pcap_posting_index_intents "  # noqa: S608 -- fixed internal columns
                    "WHERE source_kind=%s AND source_id=%s FOR UPDATE",
                    (source_kind, source_id),
                )
                intent_row = cursor.fetchone()
                if intent_row is None:
                    connection.commit()
                    return PostingIndexAdmission.INELIGIBLE
                intent = self._posting_intent(intent_row)
                cursor.execute(
                    "SELECT status FROM pcap_posting_index_jobs WHERE source_kind=%s "
                    "AND source_id=%s FOR UPDATE",
                    (source_kind, source_id),
                )
                if cursor.fetchone() is not None or intent.status in {
                    PostingIndexIntentStatus.COMPLETED,
                    PostingIndexIntentStatus.FAILED,
                }:
                    connection.commit()
                    return PostingIndexAdmission.COALESCED
                if intent.status not in {
                    PostingIndexIntentStatus.PENDING,
                    PostingIndexIntentStatus.DEFERRED,
                }:
                    connection.commit()
                    return PostingIndexAdmission.INELIGIBLE
                cursor.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                    ("pcap-posting-index-admission",),
                )
                cursor.execute(
                    "SELECT COUNT(*) FROM pcap_posting_index_jobs "
                    "WHERE status IN ('QUEUED','RUNNING')"
                )
                active_row = cursor.fetchone()
                active = int(active_row[0]) if active_row else 0
                if active >= capacity:
                    cursor.execute(
                        "UPDATE pcap_posting_index_intents SET status='DEFERRED',"
                        "updated_at=clock_timestamp() WHERE source_kind=%s AND source_id=%s "
                        "AND status IN ('PENDING','DEFERRED')",
                        (source_kind, source_id),
                    )
                    if cursor.rowcount != 1:
                        connection.rollback()
                        return PostingIndexAdmission.INELIGIBLE
                    connection.commit()
                    return PostingIndexAdmission.DEFERRED
                cursor.execute(
                    "INSERT INTO pcap_posting_index_jobs(source_kind,source_id,"
                    "parent_structural_build_id,status,attempt,max_attempts,lease_token,"
                    "lease_expires_at,next_attempt_at,queued_at,updated_at,error_code) "
                    "VALUES(%s,%s,%s,'QUEUED',0,%s,NULL,NULL,clock_timestamp(),"
                    "clock_timestamp(),clock_timestamp(),NULL) ON CONFLICT DO NOTHING",
                    (source_kind, source_id, intent.spec.parent_structural_build_id, max_attempts),
                )
                if cursor.rowcount != 1:
                    connection.rollback()
                    return PostingIndexAdmission.COALESCED
            connection.commit()
            return PostingIndexAdmission.QUEUED
        except Exception:
            connection.rollback()
            raise

    @_serialize_shared_connection
    def get_posting_index_task(
        self, source_kind: PostingSourceKind, source_id: str
    ) -> PostingIndexTask | None:
        with self._shared_cursor() as cursor:
            cursor.execute(
                f"SELECT {self._POSTING_TASK_PROJECTION} "  # noqa: S608 -- fixed internal projection
                "FROM pcap_posting_index_jobs AS task "
                "JOIN pcap_posting_index_intents AS intent USING(source_kind,source_id) "
                "WHERE task.source_kind=%s AND task.source_id=%s",
                (source_kind, source_id),
            )
            row = cursor.fetchone()
            return self._posting_task(row) if row is not None else None

    @_serialize_shared_connection
    def claim_posting_index(self, *, lease_seconds: int) -> PostingIndexTask | None:
        if lease_seconds <= 0:
            raise ValueError("posting lease must be positive")
        token = secrets.token_hex(16)
        connection = self.connection
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "WITH selected AS (SELECT task.source_kind,task.source_id FROM "  # noqa: S608 -- fixed internal projection appended below
                    "pcap_posting_index_jobs AS task WHERE task.status='QUEUED' "
                    "AND task.next_attempt_at<=clock_timestamp() AND EXISTS (SELECT 1 FROM "
                    "pcap_posting_index_intents AS intent WHERE "
                    "intent.source_kind=task.source_kind AND intent.source_id=task.source_id "
                    "AND intent.parent_structural_build_id=task.parent_structural_build_id "
                    "AND intent.status IN ('PENDING','DEFERRED')) "
                    "ORDER BY task.next_attempt_at,task.queued_at,task.source_kind,task.source_id "
                    "FOR UPDATE SKIP LOCKED LIMIT 1) UPDATE pcap_posting_index_jobs AS task "
                    "SET status='RUNNING',attempt=task.attempt+1,lease_token=%s,"
                    "lease_expires_at=clock_timestamp()+make_interval(secs=>%s),"
                    "updated_at=clock_timestamp(),error_code=NULL FROM selected,"
                    "pcap_posting_index_intents AS intent WHERE "
                    "task.source_kind=selected.source_kind "
                    "AND task.source_id=selected.source_id AND intent.source_kind=task.source_kind "
                    "AND intent.source_id=task.source_id RETURNING "
                    + self._POSTING_TASK_PROJECTION,
                    (token, lease_seconds),
                )
                row = cursor.fetchone()
                if row is not None and cursor.rowcount != 1:
                    connection.rollback()
                    return None
            connection.commit()
            return self._posting_task(row) if row is not None else None
        except Exception:
            connection.rollback()
            raise

    @_serialize_shared_connection
    def heartbeat_posting_index(
        self,
        source_kind: PostingSourceKind,
        source_id: str,
        *,
        attempt: int,
        lease_token: str,
        lease_seconds: int,
    ) -> bool:
        if lease_seconds <= 0 or attempt <= 0 or not lease_token:
            return False
        connection = self.connection
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE pcap_posting_index_jobs SET "
                    "lease_expires_at=clock_timestamp()+make_interval(secs=>%s),"
                    "updated_at=clock_timestamp() WHERE source_kind=%s AND source_id=%s "
                    "AND status='RUNNING' AND attempt=%s AND lease_token=%s "
                    "AND lease_expires_at>clock_timestamp()",
                    (lease_seconds, source_kind, source_id, attempt, lease_token),
                )
                updated = bool(cursor.rowcount == 1)
                if not updated:
                    connection.rollback()
                    return False
            connection.commit()
            return True
        except Exception:
            connection.rollback()
            raise

    @_serialize_shared_connection
    def fail_posting_index(
        self,
        source_kind: PostingSourceKind,
        source_id: str,
        *,
        attempt: int,
        lease_token: str,
        transient: bool,
        error_code: str,
        retry_base_seconds: int,
    ) -> bool:
        if attempt <= 0 or not lease_token or retry_base_seconds <= 0:
            return False
        code = sanitize_error_code(error_code)
        connection = self.connection
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT parent_structural_build_id FROM pcap_posting_index_intents "
                    "WHERE source_kind=%s AND source_id=%s "
                    "AND status IN ('PENDING','DEFERRED') FOR UPDATE",
                    (source_kind, source_id),
                )
                intent_row = cursor.fetchone()
                if intent_row is None:
                    connection.rollback()
                    return False
                parent_id = str(intent_row[0])
                cursor.execute(
                    "SELECT task.max_attempts FROM pcap_posting_index_jobs AS task "
                    "WHERE task.source_kind=%s AND task.source_id=%s "
                    "AND task.parent_structural_build_id=%s AND task.status='RUNNING' "
                    "AND task.attempt=%s AND task.lease_token=%s "
                    "AND task.lease_expires_at>clock_timestamp() FOR UPDATE",
                    (source_kind, source_id, parent_id, attempt, lease_token),
                )
                task_row = cursor.fetchone()
                if task_row is None:
                    connection.rollback()
                    return False
                max_attempts = int(task_row[0])
                retry = transient and attempt < max_attempts
                task_status = "QUEUED" if retry else "FAILED"
                intent_status = "PENDING" if retry else "FAILED"
                cursor.execute(
                    "UPDATE pcap_posting_index_jobs SET status=%s,lease_token=NULL,"
                    "lease_expires_at=NULL,next_attempt_at=CASE WHEN %s THEN "
                    "clock_timestamp()+make_interval(secs=>LEAST(%s::bigint*"
                    "(1::bigint << LEAST(attempt-1,20)),2147483647)::integer) "
                    "ELSE next_attempt_at END,updated_at=clock_timestamp(),error_code=%s "
                    "WHERE source_kind=%s AND source_id=%s AND parent_structural_build_id=%s "
                    "AND status='RUNNING' AND attempt=%s AND lease_token=%s "
                    "AND lease_expires_at>clock_timestamp()",
                    (
                        task_status,
                        retry,
                        retry_base_seconds,
                        code,
                        source_kind,
                        source_id,
                        parent_id,
                        attempt,
                        lease_token,
                    ),
                )
                task_count = cursor.rowcount
                cursor.execute(
                    "UPDATE pcap_posting_index_intents SET status=%s,"
                    "updated_at=clock_timestamp(),error_code=%s,terminal_attempt=%s,"
                    "terminal_max_attempts=%s WHERE source_kind=%s AND source_id=%s "
                    "AND parent_structural_build_id=%s AND status IN ('PENDING','DEFERRED')",
                    (
                        intent_status,
                        code,
                        attempt,
                        max_attempts,
                        source_kind,
                        source_id,
                        parent_id,
                    ),
                )
                if task_count != 1 or cursor.rowcount != 1:
                    connection.rollback()
                    return False
            connection.commit()
            return True
        except Exception:
            connection.rollback()
            raise

    @_serialize_shared_connection
    def recover_posting_indexes(self) -> int:
        connection = self.connection
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT intent.source_kind,intent.source_id,"
                    "intent.parent_structural_build_id FROM pcap_posting_index_intents AS intent "
                    "WHERE intent.status IN ('PENDING','DEFERRED') AND EXISTS (SELECT 1 FROM "
                    "pcap_posting_index_jobs AS task WHERE task.source_kind=intent.source_kind "
                    "AND task.source_id=intent.source_id AND task.parent_structural_build_id="
                    "intent.parent_structural_build_id AND task.status='RUNNING' "
                    "AND task.lease_expires_at<=clock_timestamp()) "
                    "ORDER BY intent.updated_at,intent.source_kind,intent.source_id "
                    "FOR UPDATE OF intent SKIP LOCKED LIMIT %s",
                    (100,),
                )
                intents = cursor.fetchall()
                recovered = 0
                for kind, selected_id, parent_id in intents:
                    cursor.execute(
                        "SELECT task.max_attempts,task.attempt FROM "
                        "pcap_posting_index_jobs AS task WHERE task.source_kind=%s "
                        "AND task.source_id=%s AND task.parent_structural_build_id=%s "
                        "AND task.status='RUNNING' AND "
                        "task.lease_expires_at<=clock_timestamp() FOR UPDATE SKIP LOCKED",
                        (kind, selected_id, parent_id),
                    )
                    task_row = cursor.fetchone()
                    if task_row is None:
                        continue
                    maximum, task_attempt = int(task_row[0]), int(task_row[1])
                    retry = task_attempt < maximum
                    status = "QUEUED" if retry else "FAILED"
                    code = None if retry else "POSTING_LEASE_EXPIRED"
                    cursor.execute(
                        "UPDATE pcap_posting_index_jobs SET status=%s,lease_token=NULL,"
                        "lease_expires_at=NULL,next_attempt_at=clock_timestamp(),"
                        "updated_at=clock_timestamp(),error_code=%s WHERE source_kind=%s "
                        "AND source_id=%s AND parent_structural_build_id=%s "
                        "AND status='RUNNING' AND attempt=%s "
                        "AND lease_expires_at<=clock_timestamp()",
                        (status, code, kind, selected_id, parent_id, task_attempt),
                    )
                    task_count = cursor.rowcount
                    cursor.execute(
                        "UPDATE pcap_posting_index_intents SET status=%s,"
                        "updated_at=clock_timestamp(),error_code=%s,terminal_attempt=%s,"
                        "terminal_max_attempts=%s WHERE source_kind=%s AND source_id=%s "
                        "AND parent_structural_build_id=%s AND status IN ('PENDING','DEFERRED')",
                        (
                            "PENDING" if status == "QUEUED" else "FAILED",
                            code,
                            task_attempt,
                            maximum,
                            kind,
                            selected_id,
                            parent_id,
                        ),
                    )
                    if task_count != 1 or cursor.rowcount != 1:
                        connection.rollback()
                        return 0
                    recovered += 1
            connection.commit()
            return recovered
        except Exception:
            connection.rollback()
            raise

    def reconcile_posting_indexes(
        self,
        *,
        capacity: int,
        max_attempts: int,
        limit: int,
    ) -> int:
        if limit <= 0:
            raise ValueError("posting reconciliation limit must be positive")
        with self._lock, self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT intent.source_kind,intent.source_id FROM "
                "pcap_posting_index_intents AS intent WHERE "
                "intent.status IN ('PENDING','DEFERRED') AND NOT EXISTS (SELECT 1 FROM "
                "pcap_posting_index_jobs AS task WHERE task.source_kind=intent.source_kind "
                "AND task.source_id=intent.source_id) ORDER BY intent.requested_at,"
                "intent.source_kind,intent.source_id LIMIT %s",
                (limit,),
            )
            rows = [
                (cast(PostingSourceKind, str(row[0])), str(row[1])) for row in cursor.fetchall()
            ]
            self.connection.commit()
        admitted = 0
        for kind, selected_id in rows:
            if (
                self.admit_posting_index(
                    kind,
                    selected_id,
                    capacity=capacity,
                    max_attempts=max_attempts,
                )
                is PostingIndexAdmission.QUEUED
            ):
                admitted += 1
        return admitted

    @_serialize_shared_connection
    def get_posting_index_queue_depth(self) -> dict[str, int]:
        with self._shared_cursor() as cursor:
            cursor.execute("SELECT status,COUNT(*) FROM pcap_posting_index_jobs GROUP BY status")
            rows = cursor.fetchall()
            counts = {str(status): int(count) for status, count in rows}
            return {status.value: counts.get(status.value, 0) for status in PostingIndexTaskStatus}

    @_serialize_shared_connection
    def cleanup_terminal_posting_indexes(self, *, max_age_seconds: int, limit: int) -> int:
        if max_age_seconds <= 0 or limit <= 0:
            raise ValueError("posting terminal cleanup bounds must be positive")
        connection = self.connection
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT source_kind,source_id FROM pcap_posting_index_jobs "
                    "WHERE status IN ('COMPLETED','FAILED') "
                    "AND updated_at<=clock_timestamp()-make_interval(secs=>%s) "
                    "ORDER BY updated_at,source_kind,source_id LIMIT %s",
                    (max_age_seconds, limit),
                )
                selected = [
                    (cast(PostingSourceKind, str(row[0])), str(row[1])) for row in cursor.fetchall()
                ]
                grouped: dict[PostingSourceKind, list[str]] = {}
                for source_kind, source_id in selected:
                    grouped.setdefault(source_kind, []).append(source_id)
                deleted = 0
                for source_kind in sorted(grouped):
                    source_ids = grouped[source_kind]
                    self._lock_posting_lifecycle_for_sources(cursor, source_kind, source_ids)
                    cursor.execute(
                        "DELETE FROM pcap_posting_index_jobs WHERE source_kind=%s "
                        "AND source_id=ANY(%s) AND status IN ('COMPLETED','FAILED') "
                        "AND updated_at<=clock_timestamp()-make_interval(secs=>%s) "
                        "RETURNING source_id",
                        (source_kind, source_ids, max_age_seconds),
                    )
                    deleted += len(cursor.fetchall())
            connection.commit()
            return deleted
        except Exception:
            connection.rollback()
            raise

    @_serialize_shared_connection
    def cleanup_stale_posting_indexes(self, *, max_age_seconds: int, limit: int) -> int:
        if max_age_seconds <= 0 or limit <= 0:
            raise ValueError("posting staging cleanup bounds must be positive")
        connection = self.connection
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT generation.source_kind,generation.source_id,generation.build_id FROM "
                    "pcap_posting_index_generations AS generation WHERE "
                    "generation.state='STAGING' AND generation.created_at<"
                    "clock_timestamp()-make_interval(secs=>%s) AND NOT EXISTS (SELECT 1 "
                    "FROM pcap_posting_index_owners AS owner WHERE "
                    "owner.build_id=generation.build_id) AND NOT EXISTS (SELECT 1 FROM "
                    "pcap_posting_index_jobs AS task WHERE "
                    "task.source_kind=generation.source_kind AND "
                    "task.source_id=generation.source_id AND task.parent_structural_build_id="
                    "generation.parent_structural_build_id AND task.status='RUNNING' "
                    "AND task.attempt=generation.builder_attempt AND "
                    "task.lease_token=generation.lease_token AND "
                    "task.lease_expires_at>clock_timestamp()) ORDER BY generation.created_at,"
                    "generation.build_id LIMIT %s",
                    (max_age_seconds, limit),
                )
                selected = [
                    (cast(PostingSourceKind, str(row[0])), str(row[1]), str(row[2]))
                    for row in cursor.fetchall()
                ]
                grouped: dict[PostingSourceKind, list[str]] = {}
                for source_kind, source_id, _build_id in selected:
                    grouped.setdefault(source_kind, []).append(source_id)
                for source_kind in sorted(grouped):
                    self._lock_posting_lifecycle_for_sources(
                        cursor, source_kind, grouped[source_kind]
                    )
                build_ids = [build_id for _kind, _source_id, build_id in selected]
                rows: list[tuple[Any, ...]] = []
                if build_ids:
                    cursor.execute(
                        "DELETE FROM pcap_posting_index_generations AS generation WHERE "
                        "generation.build_id=ANY(%s) AND generation.state='STAGING' AND "
                        "generation.created_at<clock_timestamp()-make_interval(secs=>%s) "
                        "AND NOT EXISTS (SELECT 1 FROM pcap_posting_index_owners AS owner "
                        "WHERE owner.build_id=generation.build_id) AND NOT EXISTS (SELECT 1 "
                        "FROM pcap_posting_index_jobs AS task WHERE task.source_kind="
                        "generation.source_kind AND task.source_id=generation.source_id AND "
                        "task.parent_structural_build_id=generation.parent_structural_build_id "
                        "AND task.status='RUNNING' AND task.attempt=generation.builder_attempt "
                        "AND task.lease_token=generation.lease_token AND "
                        "task.lease_expires_at>clock_timestamp()) RETURNING generation.build_id",
                        (build_ids, max_age_seconds),
                    )
                    rows = cursor.fetchall()
            connection.commit()
            return len(rows)
        except Exception:
            connection.rollback()
            raise
