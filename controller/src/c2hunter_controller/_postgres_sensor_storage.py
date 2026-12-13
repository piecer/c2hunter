"""Sensor telemetry, configuration, enrollments and immutable PCAP segments."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from c2hunter_analysis.pcap_index import (
    PCAP_OFFSET_INDEX_PARSER_CONTRACT_VERSION,
    PCAP_OFFSET_INDEX_SCHEMA_VERSION,
)

from c2hunter_controller.pcap_offset_index_queue import eligible_live_segment
from c2hunter_controller.repositories import CaptureSource

from ._postgres_session import _JOB_TERMINAL_STATUSES, PostgresSession, deepcopy, logger
from .minio_blob_store import _is_missing_object_error


class PostgresSensorStorage(PostgresSession):
    def upsert_sensor(self, sensor: dict[str, Any]) -> dict[str, Any]:
        return self._put("sensor", sensor["sensor_id"], sensor)

    def update_sensor_heartbeat(
        self,
        sensor_id: str,
        fields: dict[str, Any],
        *,
        clock_skew_threshold_seconds: float | None = None,
        heartbeat_timeout_seconds: float | None = None,
    ) -> dict[str, Any] | None:
        from .heartbeat_audit import routine_telemetry

        with self._shared_cursor() as cursor:
            cursor.execute(
                "SELECT data FROM controller_objects WHERE kind='sensor' AND id=%s FOR UPDATE",
                (sensor_id,),
            )
            row = cursor.fetchone()
            if row is None:
                return None
            value = row[0]
            before = value if isinstance(value, dict) else json.loads(value)
            sensor = {**before, **fields}
            routine = routine_telemetry(
                before,
                sensor,
                clock_skew_threshold_seconds=clock_skew_threshold_seconds,
                heartbeat_timeout_seconds=heartbeat_timeout_seconds,
            )
            cursor.execute(
                "UPDATE controller_objects SET data=%s::jsonb WHERE kind='sensor' AND id=%s",
                (self._json(sensor), sensor_id),
            )
            if not routine:
                self._audit("sensor-heartbeat", sensor_id, fields)
            return deepcopy(sensor)

    def get_sensor(self, sensor_id: str) -> dict[str, Any] | None:
        return self._get("sensor", sensor_id)

    def list_sensors(self) -> list[dict[str, Any]]:
        return self._list("sensor")

    def create_group(self, group: dict[str, Any]) -> dict[str, Any]:
        return self._put("group", group["id"], group)

    def list_groups(self) -> list[dict[str, Any]]:
        return self._list("group")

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
        """Publish a sensor capture without retaining DB locks across object I/O."""
        connection = self.connection
        analysis_job_id = segment.get("analysis_job_id")
        source_id = str(segment["id"])
        lock_key = f"sensor-pcap:{analysis_job_id or source_id}"

        # Cheap duplicate/conflict check avoids an unnecessary upload in the common replay case.
        with self._lock, self._rollback_on_error(), connection.cursor() as cursor:
            cursor.execute(
                "SELECT data FROM controller_objects WHERE kind='sensor_pcap' AND id=%s",
                (source_id,),
            )
            row = cursor.fetchone()
            if row is not None:
                value = row[0]
                existing = value if isinstance(value, dict) else json.loads(value)
                matches = all(
                    existing.get(field) == segment.get(field)
                    for field in ("sensor_id", "analysis_job_id", "sha256")
                )
                connection.commit()
                return (deepcopy(existing), "EXISTS") if matches else (None, "CONFLICT")
            connection.commit()

        # Every accepted attempt owns a non-reused key, so compensation can never delete a winner.
        object_key = f"sensor-pcaps/{segment['sensor_id']}/{source_id}/{uuid4().hex}.pcap"
        self.blob_store.put(object_key, content)
        stored: dict[str, Any] | None = None
        status = "ERROR"
        try:
            with self._lock, self._rollback_on_error(), connection.cursor() as cursor:
                cursor.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                    (lock_key,),
                )
                locked_job: dict[str, Any] | None = None
                if analysis_job_id is not None:
                    cursor.execute(
                        "SELECT data FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
                        (analysis_job_id,),
                    )
                    job_row = cursor.fetchone()
                    value = job_row[0] if job_row is not None else None
                    locked_job = (
                        value if isinstance(value, dict) else json.loads(value) if value else None
                    )
                    if require_open_job and (
                        locked_job is None or locked_job.get("status") in _JOB_TERMINAL_STATUSES
                    ):
                        connection.commit()
                        status = "JOB_CLOSED"
                    else:
                        status = "CONTINUE"
                else:
                    status = "CONTINUE"
                if status == "CONTINUE":
                    cursor.execute(
                        "SELECT data FROM controller_objects "
                        "WHERE kind='sensor_pcap' AND id=%s FOR UPDATE",
                        (source_id,),
                    )
                    row = cursor.fetchone()
                    if row is not None:
                        value = row[0]
                        existing = value if isinstance(value, dict) else json.loads(value)
                        matches = all(
                            existing.get(field) == segment.get(field)
                            for field in ("sensor_id", "analysis_job_id", "sha256")
                        )
                        connection.commit()
                        stored = deepcopy(existing) if matches else None
                        status = "EXISTS" if matches else "CONFLICT"
                    else:
                        if max_total_bytes is not None and analysis_job_id is not None:
                            cursor.execute(
                                "SELECT COALESCE(SUM((data->>'size_bytes')::bigint),0) "
                                "FROM controller_objects WHERE kind='sensor_pcap' "
                                "AND data->>'analysis_job_id'=%s",
                                (analysis_job_id,),
                            )
                            used_row = cursor.fetchone()
                            used = int(used_row[0] if used_row else 0)
                            if used + len(content) > max_total_bytes:
                                connection.commit()
                                status = "LIMIT"
                        if status == "CONTINUE":
                            stored = {**segment, "object_key": object_key}
                            if eligible_live_segment(locked_job, stored):
                                stored.update(
                                    index_requested_at=datetime.now(UTC).isoformat(),
                                    index_intent_state="PENDING",
                                    index_intent_schema_version=PCAP_OFFSET_INDEX_SCHEMA_VERSION,
                                    index_intent_parser_contract_version=(
                                        PCAP_OFFSET_INDEX_PARSER_CONTRACT_VERSION
                                    ),
                                )
                            cursor.execute(
                                "INSERT INTO controller_objects(kind,id,data) "
                                "VALUES('sensor_pcap',%s,%s::jsonb)",
                                (source_id, self._json(stored)),
                            )
                            cursor.execute(
                                "INSERT INTO audit_events(kind,object_id,occurred_at,data) "
                                "VALUES('sensor_pcap',%s,%s,%s::jsonb)",
                                (source_id, datetime.now(UTC), self._json(stored)),
                            )
                            connection.commit()
                            status = "OK"
        except Exception:
            connection.rollback()
            # A commit can fail ambiguously. Retain the candidate if metadata names it;
            # otherwise it is provably unowned and safe to compensate by exact key.
            authoritative: dict[str, Any] | None = None
            try:
                authoritative = self._get("sensor_pcap", source_id)
            except Exception:
                logger.warning("Could not resolve ambiguous sensor PCAP commit", exc_info=True)
            if authoritative is None or authoritative.get("object_key") != object_key:
                try:
                    self.blob_store.delete(object_key)
                except Exception:
                    logger.warning("Failed to delete unowned sensor PCAP %s", object_key)
            raise

        if status != "OK":
            try:
                self.blob_store.delete(object_key)
            except Exception:
                logger.warning("Failed to delete race-losing sensor PCAP %s", object_key)
        return deepcopy(stored) if stored is not None else None, status

    def get_sensor_pcap(self, segment_id: str) -> tuple[dict[str, Any], bytes] | None:
        opened = self.open_sensor_pcap(segment_id)
        if opened is None:
            return None
        metadata, source = opened
        with source:
            return metadata, b"".join(source.iter_chunks())

    def open_sensor_pcap(self, segment_id: str) -> tuple[dict[str, Any], CaptureSource] | None:
        metadata = self._get("sensor_pcap", segment_id)
        if metadata is None:
            return None
        try:
            source = self.blob_store.open(str(metadata["object_key"]))
        except Exception as exc:
            if _is_missing_object_error(exc):
                return None
            raise
        return deepcopy(metadata), source

    def list_sensor_pcaps(self) -> list[dict[str, Any]]:
        return self._list("sensor_pcap")

    def list_sensor_pcaps_for_job(self, job_id: str) -> list[dict[str, Any]]:
        with self._shared_cursor() as cursor:
            cursor.execute(
                "SELECT data FROM controller_objects WHERE kind='sensor_pcap' "
                "AND data->>'analysis_job_id'=%s ORDER BY data->>'uploaded_at',id",
                (job_id,),
            )
            rows = cursor.fetchall()
            return [row[0] if isinstance(row[0], dict) else json.loads(row[0]) for row in rows]

    def create_enrollment(self, enrollment: dict[str, Any]) -> dict[str, Any]:
        return self._put("enrollment", enrollment["enrollment_id"], enrollment)

    def get_enrollment(self, enrollment_id: str) -> dict[str, Any] | None:
        return self._get("enrollment", enrollment_id)

    def list_enrollments(self) -> list[dict[str, Any]]:
        return self._list("enrollment")

    def save_enrollment(self, enrollment: dict[str, Any]) -> dict[str, Any]:
        return self.create_enrollment(enrollment)

    def claim_enrollment(self, token_hash: str, now: datetime) -> tuple[dict[str, Any] | None, str]:
        """Claim inside one row lock/transaction so a token can succeed only once."""
        with self._shared_cursor() as cursor:
            cursor.execute(
                "SELECT id,data FROM controller_objects "
                "WHERE kind='enrollment' AND data->>'token_hash'=%s FOR UPDATE",
                (token_hash,),
            )
            row = cursor.fetchone()
            if row is None:
                return None, "NOT_FOUND"
            value = row[1]
            enrollment = value if isinstance(value, dict) else json.loads(value)
            if enrollment.get("revoked_at") is not None:
                return enrollment, "REVOKED"
            if enrollment.get("claimed_at") is not None:
                return enrollment, "CLAIMED"
            if datetime.fromisoformat(enrollment["expires_at"]) <= now:
                return enrollment, "EXPIRED"
            enrollment["claimed_at"] = now.isoformat()
            cursor.execute(
                "UPDATE controller_objects SET data=%s::jsonb WHERE kind='enrollment' AND id=%s",
                (self._json(enrollment), row[0]),
            )
            self._audit("enrollment-claim", str(row[0]), {"claimed_at": now.isoformat()})
            return deepcopy(enrollment), "OK"

    def save_sensor_credential(self, credential: dict[str, Any]) -> dict[str, Any]:
        return self._put("sensor_credential", credential["sensor_id"], credential)

    def get_sensor_credential(self, sensor_id: str) -> dict[str, Any] | None:
        return self._get("sensor_credential", sensor_id)

    def update_sensor_configuration(
        self, sensor_id: str, expected_version: int, configuration: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, str]:
        with self._shared_cursor() as cursor:
            cursor.execute(
                "SELECT data FROM controller_objects WHERE kind='sensor' AND id=%s FOR UPDATE",
                (sensor_id,),
            )
            row = cursor.fetchone()
            if row is None:
                return None, "NOT_FOUND"
            value = row[0]
            sensor = value if isinstance(value, dict) else json.loads(value)
            if sensor.get("config_version") != expected_version:
                return sensor, "CONFLICT"
            sensor.update(configuration)
            sensor["config_version"] = expected_version + 1
            cursor.execute(
                "UPDATE controller_objects SET data=%s::jsonb WHERE kind='sensor' AND id=%s",
                (self._json(sensor), sensor_id),
            )
            self._audit("sensor-configuration", sensor_id, configuration)
            return deepcopy(sensor), "OK"
