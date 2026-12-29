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
from c2hunter_controller.repositories import ArtifactStorageError, CaptureSource

from ._postgres_session import (
    _JOB_TERMINAL_STATUSES,
    PostgresBlobKeys,
    PostgresSession,
    deepcopy,
    logger,
)
from .minio_blob_store import _is_missing_object_error


class PostgresSensorStorage(PostgresSession, PostgresBlobKeys):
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

    def _reserve_sensor_upload(
        self, segment: dict[str, Any], cleanup_id: str, intent: dict[str, str]
    ) -> tuple[dict[str, Any] | None, str] | None:
        segment_path = intent["segment_path"]
        with self._owned_export_cursor() as cursor:
            cursor.execute(
                "SELECT data FROM controller_objects WHERE kind='sensor_pcap' AND id=%s",
                (str(segment["id"]),),
            )
            row = cursor.fetchone()
            if row is not None:
                value = row[0]
                existing = value if isinstance(value, dict) else json.loads(value)
                matches = all(
                    existing.get(field) == segment.get(field)
                    for field in ("sensor_id", "analysis_job_id", "sha256")
                )
                return (deepcopy(existing), "EXISTS") if matches else (None, "CONFLICT")
            if segment_path.count("/") != 1 or {"", ".", ".."}.intersection(
                segment_path.split("/")
            ):
                raise ArtifactStorageError("invalid sensor capture owner")
            cursor.execute(
                "INSERT INTO controller_objects(kind,id,data) "
                "VALUES('pcap_export_cleanup',%s,%s::jsonb) ON CONFLICT(kind,id) DO NOTHING",
                (cleanup_id, self._json(intent)),
            )
            if cursor.rowcount != 1:
                raise ArtifactStorageError("sensor upload ID already reserved")
            self._check_capture_reservation(cursor, cleanup_id, intent, consume=False)
        return None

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

        # Commit the candidate's cleanup owner before the provider sees the
        # request. A failure before publication may also prevent DB readback.
        segment_path = f"{segment['sensor_id']}/{source_id}"
        object_key = f"sensor-pcaps/{segment_path}/{uuid4().hex}.pcap"
        cleanup_id = self._pcap_cleanup_id(f"sensor-upload:{segment_path}", object_key)
        intent = {
            "object_key": object_key,
            "segment_path": segment_path,
            "created_at": datetime.now(UTC).isoformat(),
            "state": "UPLOADING",
        }
        replay = self._reserve_sensor_upload(segment, cleanup_id, intent)
        if replay is not None:
            return replay
        try:
            self.blob_store.put(object_key, content)
        except Exception:
            self._cleanup_failed_capture_upload(cleanup_id, intent, confirmed=False)
            raise
        stored: dict[str, Any] | None = None
        status = "ERROR"
        publishing = False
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
                            self._check_capture_reservation(
                                cursor, cleanup_id, intent, consume=True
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
                            publishing = True
                            connection.commit()
                            status = "OK"
        except Exception:
            # _rollback_on_error already rolled back under the facade lock.
            # The shared connection may now belong to an export transaction.
            self._resolve_failed_sensor_upload(source_id, cleanup_id, intent, publishing)
            raise

        if status != "OK":
            self._cleanup_failed_capture_upload(cleanup_id, intent)
        return deepcopy(stored) if stored is not None else None, status

    def _resolve_failed_sensor_upload(
        self, source_id: str, cleanup_id: str, intent: dict[str, str], publishing: bool
    ) -> None:
        try:
            authoritative = self._get("sensor_pcap", source_id)
            if (
                authoritative is not None
                and authoritative.get("object_key") == intent["object_key"]
            ):
                return
        except Exception:
            if publishing:
                logger.warning("Sensor PCAP cleanup held for %s: readback unavailable", source_id)
                return
        # A committed sensor publication consumed this exact reservation.
        # Missing segment metadata cannot take ownership back from deletion.
        self._cleanup_failed_capture_upload(cleanup_id, intent)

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
