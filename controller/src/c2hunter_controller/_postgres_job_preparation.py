"""PCAP preparation leases and publication of prepared job parts."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any

from c2hunter_controller.repositories import (
    _claim_pcap_preparation_metadata,
    _exhaust_pcap_preparation_metadata,
    _owns_pcap_preparation,
)

from ._postgres_job_storage import PostgresJobParts


class PostgresJobPreparation(PostgresJobParts):
    def claim_pcap_preparation(
        self, *, now: datetime, lease_seconds: int, max_attempts: int = 3
    ) -> dict[str, Any] | None:
        del now
        with self._lock, self.connection.cursor() as cursor:
            try:
                cursor.execute(
                    "SELECT id,data FROM controller_objects "
                    "WHERE kind='job' AND data->>'mode'='PCAP_UPLOAD' "
                    "AND data->'processing'->>'phase' IN "
                    "('UPLOAD_STORED','PARSING','ANALYSIS_ENQUEUE_PENDING') "
                    "AND data->>'status' NOT IN "
                    "('COMPLETED','PARTIALLY_COMPLETED','FAILED','CANCELLED') "
                    "AND (data->'processing'->>'phase'='UPLOAD_STORED' "
                    "OR (data->'processing'->>'lease_expires_at')::timestamptz "
                    "<= clock_timestamp()) "
                    "ORDER BY data->>'created_at',id LIMIT 1 FOR UPDATE SKIP LOCKED"
                )
                row = cursor.fetchone()
                if row is None:
                    self.connection.commit()
                    return None
                cursor.execute("SELECT clock_timestamp()")
                clock_row = cursor.fetchone()
                if clock_row is None or not isinstance(clock_row[0], datetime):
                    raise RuntimeError("database clock unavailable")
                authoritative_now = clock_row[0]
                raw = row[1]
                job = dict(raw) if isinstance(raw, dict) else json.loads(raw)
                exhausted = _exhaust_pcap_preparation_metadata(
                    job, now=authoritative_now, max_attempts=max_attempts
                )
                if exhausted is not None:
                    cursor.execute(
                        "UPDATE controller_objects SET data=%s::jsonb WHERE kind='job' AND id=%s",
                        (self._json(exhausted), str(row[0])),
                    )
                    self._audit("job", str(row[0]), exhausted)
                    self.connection.commit()
                    return None
                claimed = _claim_pcap_preparation_metadata(
                    job,
                    now=authoritative_now,
                    lease_seconds=lease_seconds,
                    max_attempts=max_attempts,
                )
                if claimed is None:
                    self.connection.commit()
                    return None
                cursor.execute(
                    "UPDATE controller_objects SET data=%s::jsonb WHERE kind='job' AND id=%s",
                    (self._json(claimed), str(row[0])),
                )
                self.connection.commit()
                return claimed
            except Exception:
                self.connection.rollback()
                raise

    def renew_pcap_preparation(
        self, job_id: str, *, attempt: int, lease_token: str, lease_seconds: int
    ) -> bool:
        with self._lock, self.connection.cursor() as cursor:
            try:
                cursor.execute(
                    "SELECT data FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
                    (job_id,),
                )
                row = cursor.fetchone()
                cursor.execute("SELECT clock_timestamp()")
                clock_row = cursor.fetchone()
                current = (
                    row[0]
                    if row is not None and isinstance(row[0], dict)
                    else json.loads(row[0])
                    if row is not None
                    else None
                )
                if (
                    clock_row is None
                    or not isinstance(clock_row[0], datetime)
                    or current is None
                    or not _owns_pcap_preparation(
                        current,
                        attempt=attempt,
                        lease_token=lease_token,
                        now=clock_row[0],
                        phases=frozenset({"PARSING", "ANALYSIS_ENQUEUE_PENDING"}),
                    )
                ):
                    self.connection.rollback()
                    return False
                processing = dict(current["processing"])
                processing["lease_expires_at"] = (
                    clock_row[0] + timedelta(seconds=lease_seconds)
                ).isoformat()
                processing["updated_at"] = clock_row[0].isoformat()
                current["processing"] = processing
                cursor.execute(
                    "UPDATE controller_objects SET data=%s::jsonb WHERE kind='job' AND id=%s",
                    (self._json(current), job_id),
                )
                changed = cursor.rowcount == 1
                self.connection.commit()
                return changed
            except Exception:
                self.connection.rollback()
                raise

    def publish_pcap_preparation(
        self,
        job: dict[str, Any],
        *,
        attempt: int,
        lease_token: str,
    ) -> bool:
        with self._lock, self.connection.cursor() as cursor:
            try:
                cursor.execute(
                    "SELECT data FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
                    (str(job["id"]),),
                )
                row = cursor.fetchone()
                cursor.execute("SELECT clock_timestamp()")
                clock_row = cursor.fetchone()
                current = (
                    row[0]
                    if row is not None and isinstance(row[0], dict)
                    else json.loads(row[0])
                    if row is not None
                    else None
                )
                if (
                    clock_row is None
                    or not isinstance(clock_row[0], datetime)
                    or current is None
                    or not _owns_pcap_preparation(
                        current,
                        attempt=attempt,
                        lease_token=lease_token,
                        now=clock_row[0],
                    )
                ):
                    self.connection.rollback()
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
                cursor.execute(
                    "UPDATE controller_objects SET data=%s::jsonb WHERE kind='job' AND id=%s",
                    (self._json(metadata), str(job["id"])),
                )
                if cursor.rowcount != 1:
                    raise RuntimeError("preparation publication metadata rowcount mismatch")
                self._replace_job_flow_records(
                    cursor,
                    str(job["id"]),
                    list(job["flow_records"]) if "flow_records" in job else None,
                )
                self.connection.commit()
                return True
            except Exception:
                self.connection.rollback()
                raise

    def complete_pcap_preparation(
        self, job: dict[str, Any], *, attempt: int, lease_token: str
    ) -> bool:
        with self._lock, self.connection.cursor() as cursor:
            try:
                cursor.execute(
                    "SELECT data FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
                    (str(job["id"]),),
                )
                row = cursor.fetchone()
                cursor.execute("SELECT clock_timestamp()")
                clock_row = cursor.fetchone()
                current = (
                    row[0]
                    if row is not None and isinstance(row[0], dict)
                    else json.loads(row[0])
                    if row is not None
                    else None
                )
                if (
                    clock_row is None
                    or not isinstance(clock_row[0], datetime)
                    or current is None
                    or not _owns_pcap_preparation(
                        current,
                        attempt=attempt,
                        lease_token=lease_token,
                        now=clock_row[0],
                        phases=frozenset({"ANALYSIS_ENQUEUE_PENDING"}),
                    )
                ):
                    self.connection.rollback()
                    return False
                metadata = {
                    key: value
                    for key, value in job.items()
                    if key not in {"flow_records", "payload_signatures"}
                }
                cursor.execute(
                    "UPDATE controller_objects SET data=%s::jsonb WHERE kind='job' AND id=%s",
                    (self._json(metadata), str(job["id"])),
                )
                changed = cursor.rowcount == 1
                if changed:
                    self._audit("job", str(job["id"]), metadata)
                self.connection.commit()
                return changed
            except Exception:
                self.connection.rollback()
                raise

    def fail_pcap_preparation(self, job: dict[str, Any], *, attempt: int, lease_token: str) -> bool:
        with self._lock, self.connection.cursor() as cursor:
            try:
                cursor.execute(
                    "SELECT data FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
                    (str(job["id"]),),
                )
                row = cursor.fetchone()
                cursor.execute("SELECT clock_timestamp()")
                clock_row = cursor.fetchone()
                current = (
                    row[0]
                    if row is not None and isinstance(row[0], dict)
                    else json.loads(row[0])
                    if row is not None
                    else None
                )
                if (
                    clock_row is None
                    or not isinstance(clock_row[0], datetime)
                    or current is None
                    or not _owns_pcap_preparation(
                        current,
                        attempt=attempt,
                        lease_token=lease_token,
                        now=clock_row[0],
                    )
                ):
                    self.connection.rollback()
                    return False
                metadata = {
                    key: value
                    for key, value in job.items()
                    if key not in {"flow_records", "payload_signatures"}
                }
                cursor.execute(
                    "UPDATE controller_objects SET data=%s::jsonb WHERE kind='job' AND id=%s",
                    (self._json(metadata), str(job["id"])),
                )
                if cursor.rowcount != 1:
                    raise RuntimeError("preparation failure metadata rowcount mismatch")
                self.connection.commit()
                return True
            except Exception:
                self.connection.rollback()
                raise
