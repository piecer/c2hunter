"""Job idempotency, metadata, payload signatures and chunked flow records."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from . import job_history
from ._postgres_session import PostgresSession, deepcopy
from .pcap_attack_guidance_schema import project_job_guidance, validate_job_guidance


class PostgresJobParts(PostgresSession):
    _FLOW_RECORD_CHUNK_TARGET_BYTES = 8 * 1024 * 1024

    @classmethod
    def _json_array_chunks(cls, values: list[Any]) -> list[str]:
        """Serialize a JSON array into independently storable bounded chunks."""
        target = cls._FLOW_RECORD_CHUNK_TARGET_BYTES
        chunks: list[str] = []
        current: list[str] = []
        current_size = 2  # opening and closing brackets

        for value in values:
            serialized = cls._json(value)
            serialized_size = len(serialized.encode("utf-8"))
            separator_size = 1 if current else 0
            if current and current_size + separator_size + serialized_size > target:
                chunks.append(",".join(current))
                current = []
                current_size = 2
                separator_size = 0
            current.append(serialized)
            current_size += separator_size + serialized_size

        if current:
            chunks.append(",".join(current))
        return chunks

    @classmethod
    def _replace_job_flow_records(cls, cursor: Any, job_id: str, records: list[Any] | None) -> None:
        # The enclosing operation owns finishing; this helper only borrows its cursor.
        cursor.execute("DELETE FROM job_flow_record_chunks WHERE job_id=%s", (job_id,))
        cursor.execute("DELETE FROM job_flow_records WHERE job_id=%s", (job_id,))
        # Omission still clears replacement callers' parts, but is not an
        # observed empty array. Only explicit input earns an empty chunk.
        chunks = [] if records is None else cls._json_array_chunks(records) or [""]
        for chunk_no, chunk in enumerate(chunks):
            cursor.execute(
                "INSERT INTO job_flow_record_chunks(job_id,chunk_no,data) "
                "VALUES(%s,%s,('[' || %s || ']')::jsonb)",
                (job_id, chunk_no, chunk),
            )

    @staticmethod
    def _load_job_flow_records(cursor: Any, job_id: str) -> list[Any]:
        cursor.execute(
            "SELECT data FROM job_flow_record_chunks WHERE job_id=%s ORDER BY chunk_no",
            (job_id,),
        )
        rows = cursor.fetchall()
        if rows:
            records: list[Any] = []
            for row in rows:
                value = row[0]
                chunk = value if isinstance(value, list) else json.loads(value)
                if not isinstance(chunk, list):
                    raise RuntimeError("stored flow-record chunk is not a JSON array")
                records.extend(chunk)
            return records

        # Compatibility fallback for a database that has not yet been migrated.
        cursor.execute("SELECT data FROM job_flow_records WHERE job_id=%s", (job_id,))
        row = cursor.fetchone()
        if row is None:
            return []
        value = row[0]
        records = value if isinstance(value, list) else json.loads(value)
        if not isinstance(records, list):
            raise RuntimeError("stored flow records are not a JSON array")
        return records


class PostgresJobStorage(PostgresJobParts):
    def create_job(
        self, job: dict[str, Any], *, before_create: Callable[[], object] | None = None
    ) -> tuple[dict[str, Any], bool]:
        validate_job_guidance(job)
        metadata = {
            key: value
            for key, value in job.items()
            if key not in {"flow_records", "payload_signatures"}
        }
        with self._shared_cursor() as cursor:
            cursor.execute(
                "INSERT INTO job_idempotency(idempotency_key,job_id) VALUES(%s,%s) "
                "ON CONFLICT(idempotency_key) DO NOTHING RETURNING job_id",
                (job["idempotency_key"], job["id"]),
            )
            created = cursor.fetchone() is not None
            if not created:
                cursor.execute(
                    "SELECT job_id FROM job_idempotency WHERE idempotency_key=%s",
                    (job["idempotency_key"],),
                )
                row = cursor.fetchone()
                if row is None:
                    raise RuntimeError("idempotency ledger row disappeared")
                existing = self.get_job(str(row[0]))
                if existing is None:
                    raise RuntimeError("idempotency ledger references missing job")
                return existing, False
            if before_create is not None:
                before_create()
            cursor.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES('job',%s,%s::jsonb)",
                (job["id"], self._json(metadata)),
            )
            self._replace_job_flow_records(
                cursor, job["id"], list(job["flow_records"]) if "flow_records" in job else None
            )
            cursor.execute(
                "INSERT INTO job_payload_signatures(job_id,data) VALUES(%s,%s::jsonb)",
                (job["id"], self._json(job.get("payload_signatures", []))),
            )
            self._audit("job", job["id"], metadata)
            return deepcopy(job), True

    def save_job(self, job: dict[str, Any]) -> dict[str, Any]:
        validate_job_guidance(job)
        metadata = {
            key: value
            for key, value in job.items()
            if key not in {"flow_records", "payload_signatures"}
        }
        with self._shared_cursor() as cursor:
            cursor.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES('job',%s,%s::jsonb) "
                "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
                (job["id"], self._json(metadata)),
            )
            if "flow_records" in job:
                self._replace_job_flow_records(cursor, job["id"], list(job["flow_records"]))
            if "payload_signatures" in job:
                cursor.execute(
                    "INSERT INTO job_payload_signatures(job_id,data) VALUES(%s,%s::jsonb) "
                    "ON CONFLICT(job_id) DO UPDATE SET data=excluded.data",
                    (job["id"], self._json(job["payload_signatures"])),
                )
            self._audit("job", job["id"], metadata)
            return deepcopy(job)

    def save_job_metadata(self, job: dict[str, Any]) -> dict[str, Any]:
        validate_job_guidance(job)
        metadata = {
            key: value
            for key, value in job.items()
            if key not in {"flow_records", "payload_signatures"}
        }
        with self._shared_cursor() as cursor:
            cursor.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES('job',%s,%s::jsonb) "
                "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
                (job["id"], self._json(metadata)),
            )
            self._audit("job", job["id"], metadata)
            return deepcopy(metadata)

    def read_ddos_reference(self, job_id: str, dataset_id: str) -> dict[str, Any]:
        from psycopg.pq import TransactionStatus

        from .ddos_reference import ReferenceError, postgres_read

        with self._lock:
            connection = self.connection
            if (
                connection.info.transaction_status != TransactionStatus.IDLE
                or connection.autocommit
            ):
                raise ReferenceError("DDOS_REFERENCE_BUSY")
            with self._shared_cursor() as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                cursor.execute("SET LOCAL statement_timeout='5s'")
                return postgres_read(cursor, job_id, dataset_id)

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self.get_job_summary(job_id)
            if job is None:
                return None
            with self._shared_cursor() as cursor:
                job["flow_records"] = self._load_job_flow_records(cursor, job_id)
                cursor.execute("SELECT data FROM job_payload_signatures WHERE job_id=%s", (job_id,))
                row = cursor.fetchone()
                if row is None:
                    job["payload_signatures"] = []
                else:
                    value = row[0]
                    job["payload_signatures"] = (
                        value if isinstance(value, list) else json.loads(value)
                    )
                return job

    def get_job_by_idempotency(self, key: str) -> dict[str, Any] | None:
        with self._shared_cursor() as cursor:
            cursor.execute(
                "SELECT o.data FROM job_idempotency i JOIN controller_objects o ON o.id=i.job_id "
                "AND o.kind='job' WHERE i.idempotency_key=%s",
                (key,),
            )
            row = cursor.fetchone()
            if row is None:
                return None
            return row[0] if isinstance(row[0], dict) else json.loads(row[0])

    def get_job_summary(self, job_id: str) -> dict[str, Any] | None:
        job = self._get("job", job_id)
        return project_job_guidance(job) if job is not None else None

    def get_job_summaries(self, job_ids: list[str]) -> dict[str, dict[str, Any]]:
        selected = list(dict.fromkeys(job_ids))
        if not selected:
            return {}
        with self._shared_cursor() as cursor:
            cursor.execute(
                "SELECT id,data FROM controller_objects WHERE kind='job' AND id=ANY(%s)",
                (selected,),
            )
            rows = cursor.fetchall()
            return {
                str(row[0]): project_job_guidance(
                    row[1] if isinstance(row[1], dict) else json.loads(row[1]), compact=True
                )
                for row in rows
            }

    def query_job_page(self, query: job_history.HistoryQuery) -> dict[str, Any]:
        with self._lock, self._shared_cursor() as cursor:
            return job_history.postgres_page(cursor, query)

    def list_jobs(self) -> list[dict[str, Any]]:
        return [project_job_guidance(job, compact=True) for job in self._list("job")]

    def list_active_live_jobs(self) -> list[dict[str, Any]]:
        with self._shared_cursor() as cursor:
            cursor.execute(
                "SELECT data FROM controller_objects "
                "WHERE kind='job' AND data->>'mode'='LIVE' "
                "AND data->>'status' IN ('CAPTURING','UPLOADING') ORDER BY id"
            )
            rows = cursor.fetchall()
            return [row[0] if isinstance(row[0], dict) else json.loads(row[0]) for row in rows]
