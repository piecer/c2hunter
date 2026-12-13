"""Analysis start and terminal compare-and-set, including atomic candidate publication."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from ._postgres_session import _JOB_TERMINAL_STATUSES, PostgresSession
from .pcap_attack_guidance_schema import validate_job_guidance


class PostgresJobPublication(PostgresSession):
    def transition_job_terminal(self, job: dict[str, Any]) -> bool:
        validate_job_guidance(job)
        if job.get("status") not in _JOB_TERMINAL_STATUSES:
            raise ValueError("terminal transition requires a terminal target status")
        metadata = {
            key: value
            for key, value in job.items()
            if key not in {"flow_records", "payload_signatures"}
        }
        with self._lock, self.connection.cursor() as cursor:
            try:
                cursor.execute(
                    "UPDATE controller_objects SET data=%s::jsonb WHERE kind='job' AND id=%s "
                    "AND data->>'status' NOT IN "
                    "('COMPLETED','PARTIALLY_COMPLETED','FAILED','CANCELLED')",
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

    def complete_job_with_candidates(
        self, job: dict[str, Any], candidates: list[dict[str, Any]]
    ) -> bool:
        validate_job_guidance(job)
        if job.get("status") not in {"COMPLETED", "PARTIALLY_COMPLETED"}:
            raise ValueError("successful publication requires a successful terminal status")
        if type(job.get("candidate_count")) is not int or job["candidate_count"] != len(candidates):
            raise ValueError("candidate_count must match candidates")
        metadata = {
            key: value
            for key, value in job.items()
            if key not in {"flow_records", "payload_signatures"}
        }
        connection = self.connection
        with self._lock:
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT data FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
                        (str(job["id"]),),
                    )
                    row = cursor.fetchone()
                    if row is None or row[0].get("status") in _JOB_TERMINAL_STATUSES:
                        connection.commit()
                        return False
                    cursor.execute("DELETE FROM candidate_records WHERE job_id=%s", (job["id"],))
                    cursor.executemany(
                        "INSERT INTO candidate_records("
                        "candidate_id,job_id,position,score,severity,excluded,data"
                        ") VALUES(%s,%s,%s,%s,%s,%s,%s::jsonb)",
                        [
                            (
                                str(candidate["id"]),
                                str(job["id"]),
                                position,
                                int(candidate.get("score", 0)),
                                str(candidate.get("severity", "")),
                                bool(candidate.get("excluded", False)),
                                self._json(candidate),
                            )
                            for position, candidate in enumerate(candidates)
                        ],
                    )
                    cursor.execute(
                        "UPDATE controller_objects SET data=%s::jsonb WHERE kind='job' AND id=%s",
                        (self._json(metadata), str(job["id"])),
                    )
                    for kind, value in (("job", metadata), ("candidates", candidates)):
                        cursor.execute(
                            "INSERT INTO audit_events(kind,object_id,occurred_at,data) "
                            "VALUES(%s,%s,%s,%s::jsonb)",
                            (kind, str(job["id"]), datetime.now(UTC), self._json(value)),
                        )
                connection.commit()
                return True
            except Exception:
                connection.rollback()
                raise

    def mark_analysis_started(
        self,
        job_id: str,
        occurred_at: str,
        *,
        attempt: int | None = None,
        lease_token: str | None = None,
    ) -> bool:
        with self._lock, self.connection.cursor() as cursor:
            try:
                cursor.execute(
                    "SELECT data FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
                    (job_id,),
                )
                row = cursor.fetchone()
                current = (
                    row[0]
                    if row is not None and isinstance(row[0], dict)
                    else json.loads(row[0])
                    if row is not None
                    else None
                )
                processing = current.get("processing") if current is not None else None
                if (
                    current is None
                    or current.get("status") != "ANALYZING"
                    or not isinstance(processing, dict)
                ):
                    self.connection.commit()
                    return False
                phase = processing.get("phase")
                if phase == "ANALYSIS_CLAIMED" and (
                    int(processing.get("attempt", -1)) != attempt
                    or processing.get("lease_token") != lease_token
                ):
                    self.connection.commit()
                    return False
                if phase not in {"ANALYSIS_QUEUED", "ANALYSIS_CLAIMED"}:
                    self.connection.commit()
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
