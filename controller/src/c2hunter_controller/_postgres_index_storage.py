"""LIVE segment queue and structural index staging, publication and lookup."""

from __future__ import annotations

import json
import secrets
from dataclasses import replace
from datetime import datetime
from typing import TYPE_CHECKING, Any, TypeGuard, cast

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
)

from c2hunter_controller.pcap_offset_index import (
    CaptureSourceVersion,
    IndexAvailability,
    SourceIndexBinding,
    StructuralIndexIdentity,
    StructuralIndexIdentityLookup,
    StructuralIndexLookup,
    StructuralIndexSnapshot,
    structural_index_digest,
    structural_index_identity_availability,
    validate_structural_index,
)
from c2hunter_controller.pcap_offset_index_queue import (
    IndexAdmission,
    LiveIndexTask,
    LiveIndexTaskSpec,
    eligible_live_segment,
    live_index_task_status,
)
from c2hunter_controller.pcap_posting_index_queue import PostingIndexTaskSpec, PostingSourceKind
from c2hunter_controller.repositories import _job_matches_structural_binding

from ._postgres_posting_rows import PostgresPostingRows
from ._postgres_session import PostgresSession, deepcopy

if TYPE_CHECKING:
    from psycopg import Cursor


class PostgresIndexStorage(PostgresSession, PostgresPostingRows):
    _LIVE_TASK_COLUMNS = (
        "source_kind,source_id,sensor_id,analysis_job_id,object_key,source_size_bytes,"
        "source_sha256,capture_format,schema_version,parser_contract_version,status,attempt,"
        "max_attempts,lease_token,lease_expires_at,next_attempt_at,queued_at,updated_at,error_code"
    )
    _LIVE_TASK_RETURNING_COLUMNS = "task." + _LIVE_TASK_COLUMNS.replace(",", ",task.")

    @classmethod
    def _live_task_from_row(cls, row: tuple[Any, ...] | None) -> LiveIndexTask | None:
        if row is None:
            return None
        spec = LiveIndexTaskSpec(
            source_kind="LIVE_SEGMENT",
            source_id=str(row[1]),
            sensor_id=str(row[2]),
            analysis_job_id=str(row[3]),
            object_key=str(row[4]),
            source_size_bytes=int(row[5]),
            source_sha256=str(row[6]),
            capture_format="PCAP",
            schema_version=int(row[8]),
            parser_contract_version=int(row[9]),
        )
        return LiveIndexTask(
            spec=spec,
            status=live_index_task_status(row[10]),
            attempt=int(row[11]),
            max_attempts=int(row[12]),
            lease_token=str(row[13]) if row[13] is not None else None,
            lease_expires_at=row[14],
            next_attempt_at=row[15],
            queued_at=row[16],
            updated_at=row[17],
            error_code=str(row[18]) if row[18] is not None else None,
        )

    def _mark_live_index_intent(self, cursor: Any, source_id: str, state: str) -> None:
        cursor.execute(
            "UPDATE controller_objects SET data=data || %s::jsonb "
            "WHERE kind='sensor_pcap' AND id=%s",
            (
                self._json(
                    {
                        "index_intent_state": state,
                        "index_intent_schema_version": PCAP_OFFSET_INDEX_SCHEMA_VERSION,
                        "index_intent_parser_contract_version": (
                            PCAP_OFFSET_INDEX_PARSER_CONTRACT_VERSION
                        ),
                    }
                ),
                source_id,
            ),
        )

    def get_live_segment_index_metadata(self, source_id: str) -> dict[str, Any] | None:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT data FROM controller_objects WHERE kind='sensor_pcap' AND id=%s",
                (source_id,),
            )
            row = cursor.fetchone()
            if row is None:
                self.connection.commit()
                return None
            segment = row[0] if isinstance(row[0], dict) else json.loads(row[0])
            cursor.execute(
                "SELECT data FROM controller_objects WHERE kind='job' AND id=%s",
                (str(segment.get("analysis_job_id", "")),),
            )
            job_row = cursor.fetchone()
            job = (
                job_row[0]
                if job_row is not None and isinstance(job_row[0], dict)
                else json.loads(job_row[0])
                if job_row is not None
                else None
            )
            self.connection.commit()
        return (
            deepcopy(segment)
            if segment.get("index_requested_at") and eligible_live_segment(job, segment)
            else None
        )

    def admit_live_segment_index(
        self, source_id: str, *, capacity: int, max_attempts: int
    ) -> IndexAdmission:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                ("live-offset-index-admission",),
            )
            cursor.execute(
                "SELECT data FROM controller_objects WHERE kind='sensor' AND id=("
                "SELECT data->>'sensor_id' FROM controller_objects "
                "WHERE kind='sensor_pcap' AND id=%s) FOR UPDATE",
                (source_id,),
            )
            sensor_row = cursor.fetchone()
            cursor.execute(
                "SELECT data FROM controller_objects WHERE kind='job' AND id=("
                "SELECT data->>'analysis_job_id' FROM controller_objects "
                "WHERE kind='sensor_pcap' AND id=%s) FOR UPDATE",
                (source_id,),
            )
            job_row = cursor.fetchone()
            cursor.execute(
                "SELECT data FROM controller_objects WHERE kind='sensor_pcap' AND id=%s FOR UPDATE",
                (source_id,),
            )
            segment_row = cursor.fetchone()
            if sensor_row is None or job_row is None or segment_row is None:
                self.connection.commit()
                return IndexAdmission.DEFERRED
            segment = (
                segment_row[0] if isinstance(segment_row[0], dict) else json.loads(segment_row[0])
            )
            job = job_row[0] if isinstance(job_row[0], dict) else json.loads(job_row[0])
            cursor.execute(
                f"SELECT {self._LIVE_TASK_COLUMNS} FROM pcap_offset_index_jobs "  # noqa: S608 -- fixed internal column list
                "WHERE source_kind='LIVE_SEGMENT' AND source_id=%s FOR UPDATE",
                (source_id,),
            )
            if cursor.fetchone() is not None:
                self.connection.commit()
                return IndexAdmission.COALESCED
            if not segment.get("index_requested_at") or not eligible_live_segment(job, segment):
                self.connection.commit()
                return IndexAdmission.DEFERRED
            if segment.get("index_intent_state") in {"COMPLETED", "FAILED"}:
                self.connection.commit()
                return IndexAdmission.COALESCED
            cursor.execute(
                "SELECT COUNT(*) FROM pcap_offset_index_jobs WHERE status IN ('QUEUED','RUNNING')"
            )
            count_row = cursor.fetchone()
            if int(count_row[0] if count_row else 0) >= capacity:
                self._mark_live_index_intent(cursor, source_id, "DEFERRED")
                self.connection.commit()
                return IndexAdmission.DEFERRED
            spec = LiveIndexTaskSpec.from_segment(segment)
            cursor.execute(
                "INSERT INTO pcap_offset_index_jobs("
                "source_kind,source_id,sensor_id,analysis_job_id,object_key,source_size_bytes,"
                "source_sha256,capture_format,schema_version,parser_contract_version,status,attempt,"
                "max_attempts,next_attempt_at,queued_at,updated_at) "
                "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'QUEUED',0,%s,"
                "clock_timestamp(),clock_timestamp(),clock_timestamp()) "
                "ON CONFLICT(source_kind,source_id) DO NOTHING",
                (
                    spec.source_kind,
                    spec.source_id,
                    spec.sensor_id,
                    spec.analysis_job_id,
                    spec.object_key,
                    spec.source_size_bytes,
                    spec.source_sha256,
                    spec.capture_format,
                    spec.schema_version,
                    spec.parser_contract_version,
                    max_attempts,
                ),
            )
            queued = cursor.rowcount == 1
            if queued:
                self._mark_live_index_intent(cursor, source_id, "PENDING")
            self.connection.commit()
            return IndexAdmission.QUEUED if queued else IndexAdmission.COALESCED

    def get_live_segment_index_task(self, source_id: str) -> LiveIndexTask | None:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                f"SELECT {self._LIVE_TASK_COLUMNS} FROM pcap_offset_index_jobs "  # noqa: S608 -- fixed internal column list
                "WHERE source_kind='LIVE_SEGMENT' AND source_id=%s",
                (source_id,),
            )
            task = self._live_task_from_row(cursor.fetchone())
            self.connection.commit()
            return task

    def claim_live_segment_index(
        self, *, now: datetime | None = None, lease_seconds: int
    ) -> LiveIndexTask | None:
        token = secrets.token_hex(16)
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "WITH selected AS (SELECT source_kind,source_id FROM pcap_offset_index_jobs "  # noqa: S608 -- fixed internal RETURNING columns
                "WHERE status='QUEUED' AND next_attempt_at<=clock_timestamp() "
                "ORDER BY next_attempt_at,queued_at,source_id FOR UPDATE SKIP LOCKED LIMIT 1) "
                "UPDATE pcap_offset_index_jobs AS task SET status='RUNNING',attempt=task.attempt+1,"
                "lease_token=%s,lease_expires_at=clock_timestamp()+make_interval(secs => %s),"
                "updated_at=clock_timestamp() FROM selected "
                "WHERE task.source_kind=selected.source_kind AND task.source_id=selected.source_id "
                f"RETURNING {self._LIVE_TASK_RETURNING_COLUMNS}",
                (token, lease_seconds),
            )
            task = self._live_task_from_row(cursor.fetchone())
            self.connection.commit()
            return task

    def heartbeat_live_segment_index(
        self,
        source_id: str,
        *,
        attempt: int,
        lease_token: str,
        now: datetime | None = None,
        lease_seconds: int,
    ) -> bool:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE pcap_offset_index_jobs SET "
                "lease_expires_at=clock_timestamp()+make_interval(secs => %s),"
                "updated_at=clock_timestamp() "
                "WHERE source_kind='LIVE_SEGMENT' AND source_id=%s AND status='RUNNING' "
                "AND attempt=%s AND lease_token=%s AND lease_expires_at>clock_timestamp()",
                (lease_seconds, source_id, attempt, lease_token),
            )
            updated = bool(cursor.rowcount == 1)
            self.connection.commit()
            return updated

    def complete_live_segment_index(
        self, source_id: str, *, attempt: int, lease_token: str
    ) -> bool:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE pcap_offset_index_jobs SET status='COMPLETED',lease_token=NULL,"
                "lease_expires_at=NULL,completed_at=clock_timestamp(),updated_at=clock_timestamp() "
                "WHERE source_kind='LIVE_SEGMENT' AND source_id=%s AND status='RUNNING' "
                "AND attempt=%s AND lease_token=%s AND lease_expires_at>clock_timestamp()",
                (source_id, attempt, lease_token),
            )
            updated = bool(cursor.rowcount == 1)
            if updated:
                self._mark_live_index_intent(cursor, source_id, "COMPLETED")
            self.connection.commit()
            return updated

    def fail_live_segment_index(
        self,
        source_id: str,
        *,
        attempt: int,
        lease_token: str,
        transient: bool,
        error_code: str,
        now: datetime | None = None,
        retry_base_seconds: int,
    ) -> bool:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                f"SELECT {self._LIVE_TASK_COLUMNS} FROM pcap_offset_index_jobs "  # noqa: S608 -- fixed internal column list
                "WHERE source_kind='LIVE_SEGMENT' AND source_id=%s AND status='RUNNING' "
                "AND attempt=%s AND lease_token=%s "
                "AND lease_expires_at>clock_timestamp() FOR UPDATE",
                (source_id, attempt, lease_token),
            )
            task = self._live_task_from_row(cursor.fetchone())
            if task is None:
                self.connection.commit()
                return False
            retry = transient and task.attempt < task.max_attempts
            retry_delay = retry_base_seconds * 2 ** max(task.attempt - 1, 0)
            cursor.execute(
                "UPDATE pcap_offset_index_jobs SET "
                "status=%s,lease_token=NULL,lease_expires_at=NULL,"
                "next_attempt_at=CASE WHEN %s THEN "
                "clock_timestamp()+make_interval(secs => %s) ELSE next_attempt_at END,"
                "updated_at=clock_timestamp(),error_code=%s WHERE source_kind='LIVE_SEGMENT' "
                "AND source_id=%s AND status='RUNNING' AND attempt=%s AND lease_token=%s",
                (
                    "QUEUED" if retry else "FAILED",
                    retry,
                    retry_delay,
                    error_code[:64],
                    source_id,
                    attempt,
                    lease_token,
                ),
            )
            updated = bool(cursor.rowcount == 1)
            if updated:
                self._mark_live_index_intent(cursor, source_id, "PENDING" if retry else "FAILED")
            self.connection.commit()
            return updated

    def recover_live_segment_indexes(self, *, now: datetime | None = None) -> int:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "WITH selected AS (SELECT source_kind,source_id FROM pcap_offset_index_jobs "
                "WHERE status='RUNNING' AND lease_expires_at<=clock_timestamp() "
                "ORDER BY lease_expires_at,source_id "
                "FOR UPDATE SKIP LOCKED) UPDATE pcap_offset_index_jobs AS task SET "
                "status=CASE WHEN task.attempt<task.max_attempts THEN 'QUEUED' ELSE 'FAILED' END,"
                "lease_token=NULL,lease_expires_at=NULL,next_attempt_at=clock_timestamp(),"
                "updated_at=clock_timestamp(),"
                "error_code=CASE WHEN task.attempt<task.max_attempts "
                "THEN NULL ELSE 'LEASE_EXPIRED' END "
                "FROM selected WHERE task.source_kind=selected.source_kind "
                "AND task.source_id=selected.source_id "
                "RETURNING task.source_id,task.status"
            )
            recovered_rows = cursor.fetchall()
            for source_id, status in recovered_rows:
                self._mark_live_index_intent(
                    cursor, str(source_id), "PENDING" if status == "QUEUED" else "FAILED"
                )
            recovered = len(recovered_rows)
            self.connection.commit()
            return recovered

    def get_live_segment_index_queue_depth(self) -> dict[str, int]:
        depths = {status: 0 for status in ("QUEUED", "RUNNING", "COMPLETED", "FAILED")}
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT status,COUNT(*) FROM pcap_offset_index_jobs "
                "WHERE source_kind='LIVE_SEGMENT' GROUP BY status"
            )
            for status, count in cursor.fetchall():
                depths[str(status)] = int(count)
            self.connection.commit()
        return depths

    def cleanup_terminal_live_segment_indexes(self, *, before: datetime, limit: int) -> int:
        if limit <= 0:
            raise ValueError("terminal cleanup limit must be positive")
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "WITH selected AS (SELECT source_kind,source_id FROM pcap_offset_index_jobs "
                "WHERE source_kind='LIVE_SEGMENT' AND status IN ('COMPLETED','FAILED') "
                "AND updated_at<=%s ORDER BY updated_at,source_id "
                "FOR UPDATE SKIP LOCKED LIMIT %s) "
                "DELETE FROM pcap_offset_index_jobs AS task USING selected "
                "WHERE task.source_kind=selected.source_kind "
                "AND task.source_id=selected.source_id RETURNING task.source_id",
                (before, limit),
            )
            deleted = len(cursor.fetchall())
            self.connection.commit()
            return deleted

    def reconcile_live_segment_indexes(
        self, *, capacity: int, max_attempts: int, limit: int
    ) -> int:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT source.id FROM controller_objects AS source "
                "WHERE source.kind='sensor_pcap' "
                "AND source.data ? 'index_requested_at' "
                "AND source.data->>'index_requested_at'<>'' "
                "AND COALESCE(source.data->>'index_intent_state','PENDING') "
                "IN ('PENDING','DEFERRED') "
                "AND NOT EXISTS (SELECT 1 FROM pcap_offset_index_jobs AS task "
                "WHERE task.source_kind='LIVE_SEGMENT' AND task.source_id=source.id) "
                "ORDER BY source.data->>'index_requested_at',source.id LIMIT %s",
                (limit,),
            )
            source_ids = [str(row[0]) for row in cursor.fetchall()]
            self.connection.commit()
        admitted = 0
        for source_id in source_ids:
            if (
                self.admit_live_segment_index(
                    source_id, capacity=capacity, max_attempts=max_attempts
                )
                is IndexAdmission.QUEUED
            ):
                admitted += 1
        return admitted

    def get_live_capture_source_version(self, source_id: str) -> CaptureSourceVersion | None:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT source_kind,source_id,object_key,source_version_id,source_size_bytes,"
                "source_sha256 FROM pcap_capture_source_versions "
                "WHERE source_kind='LIVE_SEGMENT' AND source_id=%s",
                (source_id,),
            )
            row = cursor.fetchone()
            self.connection.commit()
        return CaptureSourceVersion(*row) if row is not None else None

    def begin_structural_index(
        self, build_id: str, binding: SourceIndexBinding, created_at: datetime
    ) -> None:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO pcap_offset_index_generations("
                "build_id,source_kind,source_id,source_version_id,source_size_bytes,"
                "source_sha256,capture_format,schema_version,parser_contract_version,"
                "state,created_at) "
                "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,'STAGING',%s)",
                (
                    build_id,
                    binding.source_kind,
                    binding.source_id,
                    binding.source_version_id,
                    binding.source_size_bytes,
                    binding.source_sha256,
                    binding.capture_format,
                    binding.schema_version,
                    binding.parser_contract_version,
                    created_at,
                ),
            )
            self.connection.commit()

    def stage_structural_index_packets(
        self, build_id: str, packets: tuple[StructuralPacketEntry, ...]
    ) -> None:
        if not packets:
            return
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT build_id FROM pcap_offset_index_generations "
                "WHERE build_id=%s AND state='STAGING' FOR UPDATE",
                (build_id,),
            )
            generation = cursor.fetchone()
            if generation is None or str(generation[0]) != build_id:
                raise ValueError("structural index build is not staging")
            cursor.execute(
                "SELECT COALESCE(MAX(packet_index)+1,0) FROM pcap_offset_index_packets "
                "WHERE build_id=%s",
                (build_id,),
            )
            row = cursor.fetchone()
            if row is None or int(row[0]) != packets[0].packet_index:
                raise ValueError("structural packet rows are not contiguous")
            cursor.executemany(
                "INSERT INTO pcap_offset_index_packets("
                "build_id,packet_index,record_offset,data_offset,captured_length,original_length,"
                "framed_length,section_index,interface_id,interface_ordinal,raw_timestamp_ticks) "
                "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                [
                    (
                        build_id,
                        packet.packet_index,
                        packet.record_offset,
                        packet.data_offset,
                        packet.captured_length,
                        packet.original_length,
                        packet.framed_length,
                        packet.section_index,
                        packet.interface_id,
                        packet.interface_ordinal,
                        packet.raw_timestamp_ticks,
                    )
                    for packet in packets
                ],
            )
            self.connection.commit()

    @staticmethod
    def _structural_binding_from_row(row: tuple[Any, ...]) -> SourceIndexBinding:
        return SourceIndexBinding(
            source_kind=row[0],
            source_id=str(row[1]),
            source_version_id=str(row[2]),
            source_size_bytes=int(row[3]),
            source_sha256=str(row[4]),
            capture_format=row[5],
            schema_version=int(row[6]),
            parser_contract_version=int(row[7]),
        )

    @classmethod
    def _load_structural_snapshot(
        cls, cursor: Any, build_id: str
    ) -> StructuralIndexSnapshot | None:
        cursor.execute(
            "SELECT source_kind,source_id,source_version_id,source_size_bytes,source_sha256,"
            "capture_format,schema_version,parser_contract_version,created_at,index_sha256,"
            "packet_count,interface_count "
            "FROM pcap_offset_index_generations WHERE build_id=%s AND state='READY'",
            (build_id,),
        )
        generation = cursor.fetchone()
        if generation is None or generation[9] is None:
            return None
        cursor.execute(
            "SELECT section_index,interface_id,interface_ordinal,link_type,snaplen,"
            "timestamp_resolution_numerator,timestamp_resolution_denominator,"
            "timestamp_offset_seconds FROM pcap_offset_index_interfaces "
            "WHERE build_id=%s ORDER BY interface_ordinal",
            (build_id,),
        )
        interfaces = tuple(StructuralInterfaceEntry(*row) for row in cursor.fetchall())
        cursor.execute(
            "SELECT packet_index,record_offset,data_offset,captured_length,original_length,"
            "framed_length,section_index,interface_id,interface_ordinal,raw_timestamp_ticks "
            "FROM pcap_offset_index_packets WHERE build_id=%s ORDER BY packet_index",
            (build_id,),
        )
        packets = tuple(
            StructuralPacketEntry(
                int(row[0]),
                int(row[1]),
                int(row[2]),
                int(row[3]),
                int(row[4]),
                int(row[5]),
                int(row[6]),
                int(row[7]),
                int(row[8]),
                int(row[9]),
            )
            for row in cursor.fetchall()
        )
        if generation[10] is None or generation[11] is None:
            raise ValueError("ready structural index counts are missing")
        if int(generation[10]) != len(packets) or int(generation[11]) != len(interfaces):
            raise ValueError("ready structural index counts do not match child rows")
        return StructuralIndexSnapshot(
            build_id,
            cls._structural_binding_from_row(generation[:8]),
            generation[8],
            str(generation[9]),
            interfaces,
            packets,
        )

    @classmethod
    def _capture_source_row_matches(
        cls,
        row: tuple[Any, ...] | None,
        binding: SourceIndexBinding,
        *,
        object_key: str | None = None,
    ) -> TypeGuard[tuple[Any, ...]]:
        if row is None or not str(row[2]):
            return False
        expected = (
            binding.source_kind,
            binding.source_id,
            binding.source_version_id,
            binding.source_size_bytes,
            binding.source_sha256,
        )
        actual = (
            str(row[0]),
            str(row[1]),
            str(row[3]),
            int(row[4]),
            str(row[5]),
        )
        return actual == expected and (object_key is None or str(row[2]) == object_key)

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
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT data FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
                (binding.source_id,),
            )
            job_row = cursor.fetchone()
            job = None
            if job_row is not None:
                job = job_row[0] if isinstance(job_row[0], dict) else json.loads(job_row[0])
            cursor.execute(
                "SELECT source_kind,source_id,object_key,source_version_id,"
                "source_size_bytes,source_sha256 FROM pcap_capture_source_versions "
                "WHERE source_kind=%s AND source_id=%s FOR UPDATE",
                (binding.source_kind, binding.source_id),
            )
            source_version_row = cursor.fetchone()
            if not _job_matches_structural_binding(
                job, binding
            ) or not self._capture_source_row_matches(source_version_row, binding):
                self.connection.rollback()
                return False
            self._lock_posting_lifecycle_for_sources(
                cursor, binding.source_kind, [binding.source_id]
            )
            cursor.execute(
                "SELECT source_kind,source_id,source_version_id,source_size_bytes,source_sha256,"
                "capture_format,schema_version,parser_contract_version,created_at "
                "FROM pcap_offset_index_generations "
                "WHERE build_id=%s AND state='STAGING'",
                (build_id,),
            )
            generation = cursor.fetchone()
            cursor.execute(
                "SELECT COUNT(*) FROM pcap_offset_index_packets WHERE build_id=%s", (build_id,)
            )
            count_row = cursor.fetchone()
            if (
                generation is None
                or self._structural_binding_from_row(generation[:8]) != binding
                or count_row is None
                or int(count_row[0]) != packet_count
                or not _job_matches_structural_binding(job, binding)
            ):
                self.connection.rollback()
                return False
            cursor.execute(
                "SELECT packet_index,record_offset,data_offset,captured_length,original_length,"
                "framed_length,section_index,interface_id,interface_ordinal,raw_timestamp_ticks "
                "FROM pcap_offset_index_packets WHERE build_id=%s ORDER BY packet_index",
                (build_id,),
            )
            packets = tuple(StructuralPacketEntry(*row) for row in cursor.fetchall())
            snapshot = StructuralIndexSnapshot(
                build_id,
                binding,
                generation[8],
                structural_index_digest(binding, interfaces, packets),
                interfaces,
                packets,
            )
            if not validate_structural_index(snapshot):
                self.connection.rollback()
                return False
            cursor.executemany(
                "INSERT INTO pcap_offset_index_interfaces("
                "build_id,interface_ordinal,section_index,interface_id,link_type,snaplen,"
                "timestamp_resolution_numerator,timestamp_resolution_denominator,"
                "timestamp_offset_seconds) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                [
                    (
                        build_id,
                        interface.interface_ordinal,
                        interface.section_index,
                        interface.interface_id,
                        interface.link_type,
                        interface.snaplen,
                        interface.timestamp_resolution_numerator,
                        interface.timestamp_resolution_denominator,
                        interface.timestamp_offset_seconds,
                    )
                    for interface in interfaces
                ],
            )
            cursor.execute(
                "SELECT build_id FROM pcap_offset_index_owners "
                "WHERE source_kind=%s AND source_id=%s",
                (binding.source_kind, binding.source_id),
            )
            owner = cursor.fetchone()
            if owner is not None and str(owner[0]) != build_id:
                cursor.execute(
                    "SELECT 1 FROM pcap_posting_index_jobs WHERE source_kind=%s "
                    "AND source_id=%s AND parent_structural_build_id=%s "
                    "AND status IN ('QUEUED','RUNNING')",
                    (binding.source_kind, binding.source_id, str(owner[0])),
                )
                if cursor.fetchone() is not None:
                    self.connection.rollback()
                    return False
            cursor.execute(
                "UPDATE pcap_offset_index_generations SET state='READY',packet_count=%s,"
                "interface_count=%s,index_sha256=%s WHERE build_id=%s AND state='STAGING'",
                (packet_count, len(interfaces), snapshot.index_sha256, build_id),
            )
            cursor.execute(
                "INSERT INTO pcap_offset_index_owners(source_kind,source_id,build_id) "
                "VALUES(%s,%s,%s) ON CONFLICT(source_kind,source_id) "
                "DO UPDATE SET build_id=excluded.build_id",
                (binding.source_kind, binding.source_id, build_id),
            )
            if owner is not None and str(owner[0]) != build_id:
                cursor.execute(
                    "DELETE FROM pcap_offset_index_generations WHERE build_id=%s", (owner[0],)
                )
            if request_postings:
                source_version = CaptureSourceVersion(*source_version_row)
                spec = replace(
                    PostingIndexTaskSpec.from_binding(source_version, snapshot),
                    posting_schema_version=posting_schema_version,
                    posting_parser_contract_version=posting_parser_contract_version,
                    filter_contract_version=filter_contract_version,
                )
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
                    "structural_parser_contract_version="
                    "excluded.structural_parser_contract_version,"
                    "posting_schema_version=excluded.posting_schema_version,"
                    "posting_parser_contract_version=excluded.posting_parser_contract_version,"
                    "filter_contract_version=excluded.filter_contract_version,status='PENDING',"
                    "requested_at=clock_timestamp(),updated_at=clock_timestamp(),"
                    "published_build_id=NULL,error_code=NULL "
                    "WHERE (pcap_posting_index_intents.source_version_id,"
                    "pcap_posting_index_intents.parent_structural_build_id,"
                    "pcap_posting_index_intents.parent_structural_index_sha256,"
                    "pcap_posting_index_intents.posting_schema_version,"
                    "pcap_posting_index_intents.posting_parser_contract_version,"
                    "pcap_posting_index_intents.filter_contract_version) IS DISTINCT FROM "
                    "(excluded.source_version_id,excluded.parent_structural_build_id,"
                    "excluded.parent_structural_index_sha256,excluded.posting_schema_version,"
                    "excluded.posting_parser_contract_version,excluded.filter_contract_version)",
                    self._posting_spec_values(spec),
                )
                if cursor.rowcount != 1:
                    cursor.execute(
                        "SELECT " + self._POSTING_INTENT_COLUMNS + " "
                        "FROM pcap_posting_index_intents "
                        "WHERE source_kind=%s AND source_id=%s FOR UPDATE",
                        (spec.source_kind, spec.source_id),
                    )
                    marker = cursor.fetchone()
                    if (
                        marker is None
                        or self._posting_intent(marker).spec.identity != spec.identity
                    ):
                        self.connection.rollback()
                        return False
            self.connection.commit()
            return True

    @staticmethod
    def _owns_live_attempt(
        task: LiveIndexTask | None, segment: dict[str, Any], attempt: int, lease_token: str
    ) -> bool:
        return not (
            task is None
            or task.spec != LiveIndexTaskSpec.from_segment(segment)
            or task.status != "RUNNING"
            or task.attempt != attempt
            or task.lease_token != lease_token
            or task.lease_expires_at is None
        )

    def _lock_live_publication(
        self,
        cursor: Cursor[tuple[Any, ...]],
        binding: SourceIndexBinding,
        source_version: CaptureSourceVersion,
        attempt: int,
        lease_token: str,
    ) -> bool:
        # Lock the canonical ownership chain before any derived row can become visible.
        cursor.execute(
            "SELECT data FROM controller_objects WHERE kind='sensor' AND id=("
            "SELECT data->>'sensor_id' FROM controller_objects "
            "WHERE kind='sensor_pcap' AND id=%s) FOR UPDATE",
            (binding.source_id,),
        )
        sensor_row = cursor.fetchone()
        cursor.execute(
            "SELECT data FROM controller_objects WHERE kind='job' AND id=("
            "SELECT data->>'analysis_job_id' FROM controller_objects "
            "WHERE kind='sensor_pcap' AND id=%s) FOR UPDATE",
            (binding.source_id,),
        )
        job_row = cursor.fetchone()
        cursor.execute(
            "SELECT data FROM controller_objects WHERE kind='sensor_pcap' AND id=%s FOR UPDATE",
            (binding.source_id,),
        )
        segment_row = cursor.fetchone()
        if sensor_row is None or job_row is None or segment_row is None:
            return False
        sensor = sensor_row[0] if isinstance(sensor_row[0], dict) else json.loads(sensor_row[0])
        job = job_row[0] if isinstance(job_row[0], dict) else json.loads(job_row[0])
        segment = segment_row[0] if isinstance(segment_row[0], dict) else json.loads(segment_row[0])
        expected_key = str(
            segment.get("object_key")
            or f"sensor-pcaps/{segment.get('sensor_id')}/{binding.source_id}.pcap"
        )
        cursor.execute(
            f"SELECT {self._LIVE_TASK_COLUMNS} FROM pcap_offset_index_jobs "  # noqa: S608 -- fixed internal column list
            "WHERE source_kind='LIVE_SEGMENT' AND source_id=%s FOR UPDATE",
            (binding.source_id,),
        )
        task = self._live_task_from_row(cursor.fetchone())
        expected_version = CaptureSourceVersion(
            "LIVE_SEGMENT",
            binding.source_id,
            expected_key,
            binding.source_version_id,
            binding.source_size_bytes,
            binding.source_sha256,
        )
        return not (
            str(sensor.get("sensor_id", "")) != str(segment.get("sensor_id", ""))
            or not segment.get("index_requested_at")
            or not eligible_live_segment(job, segment)
            or int(segment.get("size_bytes", -1)) != binding.source_size_bytes
            or str(segment.get("sha256", "")) != binding.source_sha256
            or source_version != expected_version
            or not self._owns_live_attempt(task, segment, attempt, lease_token)
        )

    def _stage_live_publication(
        self,
        cursor: Cursor[tuple[Any, ...]],
        build_id: str,
        binding: SourceIndexBinding,
        interfaces: tuple[StructuralInterfaceEntry, ...],
        packet_count: int,
        source_version: CaptureSourceVersion,
    ) -> StructuralIndexSnapshot | None:
        """Fence the durable source version before checking the locked staging generation."""
        cursor.execute(
            "INSERT INTO pcap_capture_source_versions("
            "source_kind,source_id,object_key,source_version_id,"
            "source_size_bytes,source_sha256,updated_at) "
            "VALUES(%s,%s,%s,%s,%s,%s,clock_timestamp()) "
            "ON CONFLICT(source_kind,source_id) DO NOTHING",
            (
                source_version.source_kind,
                source_version.source_id,
                source_version.object_key,
                source_version.source_version_id,
                source_version.source_size_bytes,
                source_version.source_sha256,
            ),
        )
        cursor.execute(
            "SELECT source_kind,source_id,object_key,source_version_id,source_size_bytes,"
            "source_sha256 FROM pcap_capture_source_versions "
            "WHERE source_kind='LIVE_SEGMENT' AND source_id=%s FOR UPDATE",
            (binding.source_id,),
        )
        persisted = cursor.fetchone()
        if persisted is None or CaptureSourceVersion(*persisted) != source_version:
            return None
        self._lock_posting_lifecycle_for_sources(cursor, "LIVE_SEGMENT", [binding.source_id])
        cursor.execute(
            "SELECT source_kind,source_id,source_version_id,source_size_bytes,source_sha256,"
            "capture_format,schema_version,parser_contract_version,created_at "
            "FROM pcap_offset_index_generations "
            "WHERE build_id=%s AND state='STAGING'",
            (build_id,),
        )
        generation = cursor.fetchone()
        if generation is None or self._structural_binding_from_row(generation[:8]) != binding:
            return None
        cursor.execute(
            "SELECT COUNT(*) FROM pcap_offset_index_packets WHERE build_id=%s",
            (build_id,),
        )
        count_row = cursor.fetchone()
        cursor.execute(
            "SELECT packet_index,record_offset,data_offset,captured_length,original_length,"
            "framed_length,section_index,interface_id,interface_ordinal,raw_timestamp_ticks "
            "FROM pcap_offset_index_packets WHERE build_id=%s ORDER BY packet_index",
            (build_id,),
        )
        packets = tuple(
            StructuralPacketEntry(*(int(value) for value in row)) for row in cursor.fetchall()
        )
        snapshot = StructuralIndexSnapshot(
            build_id,
            binding,
            generation[8],
            structural_index_digest(binding, interfaces, packets),
            interfaces,
            packets,
        )
        if (
            count_row is None
            or int(count_row[0]) != packet_count
            or len(packets) != packet_count
            or not validate_structural_index(snapshot)
        ):
            return None
        return snapshot

    def _publish_live_posting_intent(
        self, cursor: Cursor[tuple[Any, ...]], spec: PostingIndexTaskSpec
    ) -> bool:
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
            "structural_parser_contract_version="
            "excluded.structural_parser_contract_version,"
            "posting_schema_version=excluded.posting_schema_version,"
            "posting_parser_contract_version=excluded.posting_parser_contract_version,"
            "filter_contract_version=excluded.filter_contract_version,status='PENDING',"
            "requested_at=clock_timestamp(),updated_at=clock_timestamp(),"
            "published_build_id=NULL,error_code=NULL "
            "WHERE (pcap_posting_index_intents.source_version_id,"
            "pcap_posting_index_intents.parent_structural_build_id,"
            "pcap_posting_index_intents.parent_structural_index_sha256,"
            "pcap_posting_index_intents.posting_schema_version,"
            "pcap_posting_index_intents.posting_parser_contract_version,"
            "pcap_posting_index_intents.filter_contract_version) IS DISTINCT FROM "
            "(excluded.source_version_id,excluded.parent_structural_build_id,"
            "excluded.parent_structural_index_sha256,excluded.posting_schema_version,"
            "excluded.posting_parser_contract_version,excluded.filter_contract_version)",
            self._posting_spec_values(spec),
        )
        if cursor.rowcount != 1:
            cursor.execute(
                "SELECT " + self._POSTING_INTENT_COLUMNS + " "
                "FROM pcap_posting_index_intents "
                "WHERE source_kind=%s AND source_id=%s FOR UPDATE",
                (spec.source_kind, spec.source_id),
            )
            marker = cursor.fetchone()
            if marker is None or self._posting_intent(marker).spec.identity != spec.identity:
                return False
        return True

    def publish_live_structural_index(
        self,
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
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            if not self._lock_live_publication(
                cursor, binding, source_version, attempt, lease_token
            ):
                self.connection.rollback()
                return False
            snapshot = self._stage_live_publication(
                cursor, build_id, binding, interfaces, packet_count, source_version
            )
            if snapshot is None:
                self.connection.rollback()
                return False
            cursor.execute(
                "SELECT build_id FROM pcap_offset_index_owners "
                "WHERE source_kind='LIVE_SEGMENT' AND source_id=%s",
                (binding.source_id,),
            )
            previous = cursor.fetchone()
            if previous is not None and str(previous[0]) != build_id:
                cursor.execute(
                    "SELECT 1 FROM pcap_posting_index_jobs WHERE source_kind='LIVE_SEGMENT' "
                    "AND source_id=%s AND parent_structural_build_id=%s "
                    "AND status IN ('QUEUED','RUNNING')",
                    (binding.source_id, str(previous[0])),
                )
                if cursor.fetchone() is not None:
                    self.connection.rollback()
                    return False
            cursor.executemany(
                "INSERT INTO pcap_offset_index_interfaces("
                "build_id,interface_ordinal,section_index,interface_id,link_type,snaplen,"
                "timestamp_resolution_numerator,timestamp_resolution_denominator,"
                "timestamp_offset_seconds) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                [
                    (
                        build_id,
                        item.interface_ordinal,
                        item.section_index,
                        item.interface_id,
                        item.link_type,
                        item.snaplen,
                        item.timestamp_resolution_numerator,
                        item.timestamp_resolution_denominator,
                        item.timestamp_offset_seconds,
                    )
                    for item in interfaces
                ],
            )
            cursor.execute(
                "UPDATE pcap_offset_index_generations SET state='READY',packet_count=%s,"
                "interface_count=%s,index_sha256=%s WHERE build_id=%s AND state='STAGING'",
                (packet_count, len(interfaces), snapshot.index_sha256, build_id),
            )
            if cursor.rowcount != 1:
                self.connection.rollback()
                return False
            cursor.execute(
                "INSERT INTO pcap_offset_index_owners(source_kind,source_id,build_id) "
                "VALUES('LIVE_SEGMENT',%s,%s) ON CONFLICT(source_kind,source_id) "
                "DO UPDATE SET build_id=excluded.build_id",
                (binding.source_id, build_id),
            )
            if previous is not None and str(previous[0]) != build_id:
                cursor.execute(
                    "DELETE FROM pcap_offset_index_generations WHERE build_id=%s", (previous[0],)
                )
            if request_postings:
                spec = replace(
                    PostingIndexTaskSpec.from_binding(source_version, snapshot),
                    posting_schema_version=posting_schema_version,
                    posting_parser_contract_version=posting_parser_contract_version,
                    filter_contract_version=filter_contract_version,
                )
                if not self._publish_live_posting_intent(cursor, spec):
                    self.connection.rollback()
                    return False
            cursor.execute(
                "UPDATE pcap_offset_index_jobs SET status='COMPLETED',lease_token=NULL,"
                "lease_expires_at=NULL,completed_at=clock_timestamp(),"
                "updated_at=clock_timestamp(),published_build_id=%s,"
                "published_source_version_id=%s WHERE source_kind='LIVE_SEGMENT' AND source_id=%s "
                "AND status='RUNNING' AND attempt=%s AND lease_token=%s "
                "AND lease_expires_at>clock_timestamp()",
                (
                    build_id,
                    binding.source_version_id,
                    binding.source_id,
                    attempt,
                    lease_token,
                ),
            )
            if cursor.rowcount != 1:
                self.connection.rollback()
                return False
            self._mark_live_index_intent(cursor, binding.source_id, "COMPLETED")
            self.connection.commit()
            return True

    def abort_structural_index(self, build_id: str) -> None:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM pcap_offset_index_generations WHERE build_id=%s AND state='STAGING'",
                (build_id,),
            )
            self.connection.commit()

    def get_structural_index(self, binding: SourceIndexBinding) -> StructuralIndexLookup:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT build_id FROM pcap_offset_index_owners "
                "WHERE source_kind=%s AND source_id=%s",
                (binding.source_kind, binding.source_id),
            )
            owner = cursor.fetchone()
            if owner is None:
                self.connection.commit()
                return StructuralIndexLookup(IndexAvailability.MISSING)
            try:
                snapshot = self._load_structural_snapshot(cursor, str(owner[0]))
            except (TypeError, ValueError, KeyError):
                self.connection.rollback()
                return StructuralIndexLookup(IndexAvailability.CORRUPT)
            canonical_matches = False
            canonical_object_key: str | None = None
            if binding.source_kind == "LIVE_SEGMENT":
                cursor.execute(
                    "SELECT data FROM controller_objects WHERE kind='sensor_pcap' AND id=%s",
                    (binding.source_id,),
                )
                segment_row = cursor.fetchone()
                segment = None
                if segment_row is not None:
                    segment = (
                        segment_row[0]
                        if isinstance(segment_row[0], dict)
                        else json.loads(segment_row[0])
                    )
                job = None
                if segment is not None and segment.get("analysis_job_id"):
                    cursor.execute(
                        "SELECT data FROM controller_objects WHERE kind='job' AND id=%s",
                        (str(segment["analysis_job_id"]),),
                    )
                    parent_row = cursor.fetchone()
                    if parent_row is not None:
                        job = (
                            parent_row[0]
                            if isinstance(parent_row[0], dict)
                            else json.loads(parent_row[0])
                        )
                canonical_matches = bool(
                    segment is not None
                    and segment.get("id") == binding.source_id
                    and segment.get("index_requested_at")
                    and segment.get("size_bytes") == binding.source_size_bytes
                    and segment.get("sha256") == binding.source_sha256
                    and eligible_live_segment(job, segment)
                )
                if segment is not None:
                    canonical_object_key = str(
                        segment.get("object_key")
                        or f"sensor-pcaps/{segment.get('sensor_id')}/{binding.source_id}.pcap"
                    )
            else:
                cursor.execute(
                    "SELECT data FROM controller_objects WHERE kind='job' AND id=%s",
                    (binding.source_id,),
                )
                job_row = cursor.fetchone()
                job = None
                if job_row is not None:
                    job = job_row[0] if isinstance(job_row[0], dict) else json.loads(job_row[0])
                canonical_matches = _job_matches_structural_binding(job, binding)
            cursor.execute(
                "SELECT source_kind,source_id,object_key,source_version_id,"
                "source_size_bytes,source_sha256 FROM pcap_capture_source_versions "
                "WHERE source_kind=%s AND source_id=%s",
                (binding.source_kind, binding.source_id),
            )
            source_version_row = cursor.fetchone()
            self.connection.commit()
        if snapshot is None:
            return StructuralIndexLookup(IndexAvailability.CORRUPT)
        if (
            snapshot.binding.schema_version != binding.schema_version
            or snapshot.binding.parser_contract_version != binding.parser_contract_version
        ):
            return StructuralIndexLookup(IndexAvailability.UNSUPPORTED_SCHEMA)
        if snapshot.binding != binding:
            return StructuralIndexLookup(IndexAvailability.STALE)
        if not canonical_matches or not self._capture_source_row_matches(
            source_version_row, binding, object_key=canonical_object_key
        ):
            return StructuralIndexLookup(IndexAvailability.STALE)
        if not validate_structural_index(snapshot):
            return StructuralIndexLookup(IndexAvailability.CORRUPT)
        return StructuralIndexLookup(IndexAvailability.READY, snapshot)

    def get_structural_index_identity(
        self, source: CaptureSourceVersion
    ) -> StructuralIndexIdentityLookup:
        """Read exact READY ownership metadata without loading structural child rows."""

        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "/* compact_structural_identity */ SELECT owner.build_id,"
                "generation.source_kind,generation.source_id,generation.source_version_id,"
                "generation.source_size_bytes,generation.source_sha256,"
                "generation.capture_format,generation.schema_version,"
                "generation.parser_contract_version,generation.created_at,"
                "generation.index_sha256,generation.state,generation.packet_count,"
                "generation.interface_count,source.source_kind,source.source_id,"
                "source.object_key,source.source_version_id,source.source_size_bytes,"
                "source.source_sha256,canonical.data,parent_job.data,task.status,"
                "task.published_build_id,task.published_source_version_id FROM "
                "pcap_offset_index_owners AS owner LEFT JOIN "
                "pcap_offset_index_generations AS generation ON "
                "generation.build_id=owner.build_id LEFT JOIN "
                "pcap_capture_source_versions AS source ON "
                "source.source_kind=owner.source_kind AND source.source_id=owner.source_id "
                "LEFT JOIN controller_objects AS canonical ON canonical.kind=CASE WHEN "
                "owner.source_kind='LIVE_SEGMENT' THEN 'sensor_pcap' ELSE 'job' END AND "
                "canonical.id=owner.source_id LEFT JOIN controller_objects AS parent_job ON "
                "owner.source_kind='LIVE_SEGMENT' AND parent_job.kind='job' AND "
                "parent_job.id=canonical.data->>'analysis_job_id' LEFT JOIN "
                "pcap_offset_index_jobs AS task ON task.source_kind=owner.source_kind AND "
                "task.source_id=owner.source_id WHERE owner.source_kind=%s AND "
                "owner.source_id=%s LIMIT 1",
                (source.source_kind, source.source_id),
            )
            row = cursor.fetchone()
            self.connection.commit()
        if row is None:
            return StructuralIndexIdentityLookup(IndexAvailability.MISSING)
        if (
            row[1] is None
            or row[11] != "READY"
            or any(type(row[index]) is not int for index in (4, 7, 8, 12, 13))
            or row[12] < 0
            or row[13] < 0
            or not isinstance(row[9], datetime)
        ):
            return StructuralIndexIdentityLookup(IndexAvailability.CORRUPT)
        if all(row[index] is None for index in range(14, 20)):
            return StructuralIndexIdentityLookup(IndexAvailability.STALE)
        try:
            identity = StructuralIndexIdentity(
                str(row[0]),
                SourceIndexBinding(
                    cast(Any, row[1]),
                    str(row[2]),
                    str(row[3]),
                    row[4],
                    str(row[5]),
                    cast(Any, row[6]),
                    row[7],
                    row[8],
                ),
                row[9],
                str(row[10]),
            )
            source_row = CaptureSourceVersion(
                cast(Any, row[14]),
                str(row[15]),
                str(row[16]),
                str(row[17]),
                row[18],
                str(row[19]),
            )
            canonical = row[20] if isinstance(row[20], dict) else json.loads(row[20])
            parent_job = (
                row[21] if isinstance(row[21], dict) or row[21] is None else json.loads(row[21])
            )
        except (KeyError, TypeError, ValueError, json.JSONDecodeError):
            return StructuralIndexIdentityLookup(IndexAvailability.CORRUPT)
        availability = structural_index_identity_availability(identity, source)
        if availability is IndexAvailability.READY:
            binding = identity.binding
            canonical_matches = source_row == source
            if binding.source_kind == "LIVE_SEGMENT":
                expected_key = str(
                    canonical.get("object_key")
                    or f"sensor-pcaps/{canonical.get('sensor_id')}/{binding.source_id}.pcap"
                )
                canonical_matches = bool(
                    canonical_matches
                    and canonical.get("id") == binding.source_id
                    and canonical.get("index_requested_at")
                    and canonical.get("size_bytes") == binding.source_size_bytes
                    and canonical.get("sha256") == binding.source_sha256
                    and source.object_key == expected_key
                    and eligible_live_segment(parent_job, canonical)
                    and row[22] == "COMPLETED"
                    and row[23] == identity.build_id
                    and row[24] == source.source_version_id
                )
            else:
                canonical_matches = canonical_matches and _job_matches_structural_binding(
                    canonical, binding
                )
            if not canonical_matches:
                availability = IndexAvailability.STALE
        return StructuralIndexIdentityLookup(
            availability,
            identity if availability is IndexAvailability.READY else None,
        )

    def delete_structural_indexes_for_source(
        self, source_id: str, *, source_kind: str = "PCAP_UPLOAD"
    ) -> None:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            self._lock_posting_lifecycle_for_sources(
                cursor, cast(PostingSourceKind, source_kind), [source_id]
            )
            cursor.execute(
                "DELETE FROM pcap_offset_index_generations WHERE source_kind=%s AND source_id=%s",
                (source_kind, source_id),
            )
            self.connection.commit()

    def cleanup_stale_structural_indexes(self, *, before: datetime, limit: int) -> int:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT source_kind,source_id,build_id FROM pcap_offset_index_generations "
                "WHERE state='STAGING' AND created_at<=%s ORDER BY created_at,build_id LIMIT %s",
                (before, limit),
            )
            selected = [
                (cast(PostingSourceKind, str(row[0])), str(row[1]), str(row[2]))
                for row in cursor.fetchall()
            ]
            grouped: dict[PostingSourceKind, list[str]] = {}
            for source_kind, source_id, _build_id in selected:
                grouped.setdefault(source_kind, []).append(source_id)
            for source_kind in sorted(grouped):
                self._lock_posting_lifecycle_for_sources(cursor, source_kind, grouped[source_kind])
            build_ids = [build_id for _kind, _source_id, build_id in selected]
            deleted = 0
            if build_ids:
                cursor.execute(
                    "DELETE FROM pcap_offset_index_generations WHERE build_id=ANY(%s) "
                    "AND state='STAGING' AND created_at<=%s RETURNING build_id",
                    (build_ids, before),
                )
                deleted = len(cursor.fetchall())
            self.connection.commit()
            return deleted
