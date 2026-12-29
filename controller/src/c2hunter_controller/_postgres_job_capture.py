"""Capture upload, version binding, compensation and range reads."""

from __future__ import annotations

import hashlib
import json
from abc import abstractmethod
from datetime import UTC, datetime
from typing import Any, LiteralString
from uuid import uuid4

from c2hunter_controller.pcap_indexed_export import (
    CaptureByteRange,
    CaptureRangeMissing,
    CaptureRangeShortRead,
    CaptureRangeUnavailable,
    CaptureRangeVersionDrift,
)
from c2hunter_controller.pcap_offset_index import CaptureSourceVersion
from c2hunter_controller.repositories import ArtifactStorageError, CaptureSource

from ._postgres_session import PostgresBlobKeys, PostgresSession, deepcopy, logger
from .minio_blob_store import _is_missing_object_error


class _CapturePublishRejected(Exception):
    pass


class PostgresJobCapture(PostgresSession, PostgresBlobKeys):
    @staticmethod
    def _capture_generation_key(job_id: str) -> str:
        return f"captures/{job_id}/{uuid4().hex}.pcap"

    @staticmethod
    def _may_have_legacy_capture(cursor: Any, job_id: str) -> bool:
        # Only a hint for an unlocked STAT. Publication rechecks the locked
        # job and version; a concurrent writer may have installed a generation.
        cursor.execute(
            "SELECT data->'parent_job_id',data->'source'->'packet_bytes_retained' "
            "FROM controller_objects AS job WHERE kind='job' AND id=%s "
            "AND data->>'id'=job.id AND data->>'mode'='PCAP_UPLOAD' "
            "AND NOT EXISTS (SELECT 1 FROM pcap_capture_source_versions "
            "WHERE source_kind='PCAP_UPLOAD' AND source_id=job.id)",
            (job_id,),
        )
        row = cursor.fetchone()
        return row is not None and not row[0] and row[1] is True

    def _legacy_capture_exists(self, job_id: str) -> bool:
        # One-shot uploads already say retained before their first PUT. Do
        # not invent cleanup work for them, or treat a failed STAT as absence.
        try:
            self.blob_store.client.stat_object(self.blob_store.bucket, self._capture_key(job_id))
        except Exception as exc:
            if _is_missing_object_error(exc):
                return False
            logger.warning("PCAP cleanup held for job %s: legacy capture check failed", job_id)
            raise
        return True

    @staticmethod
    def _pending_capture(job: dict[str, Any]) -> bool:
        processing = job.get("processing")
        source = job.get("source")
        return (
            isinstance(processing, dict)
            and (job.get("status"), processing.get("phase"))
            in {("CREATED", "UPLOAD_PENDING"), ("UPLOADING", "UPLOADING")}
            and isinstance(source, dict)
            and source.get("packet_bytes_retained") is not True
        )

    def _prior_capture_key(
        self, cursor: Any, job: dict[str, Any], *, publishing: bool, legacy_present: bool | None
    ) -> str | None:
        # Recheck under the job lock. An installed version always takes
        # precedence over the result of the earlier, unlocked legacy probe.
        job_id = job["id"]
        cursor.execute(
            "SELECT object_key FROM pcap_capture_source_versions "
            "WHERE source_kind='PCAP_UPLOAD' AND source_id=%s FOR UPDATE",
            (job_id,),
        )
        prior = cursor.fetchone()
        if prior is not None:
            return str(prior[0])
        if publishing or job.get("parent_job_id"):
            return None
        # The retained source is the stored pre-image, not proposed metadata.
        # None means the pre-image did not qualify at the start of the upload.
        if legacy_present is None:
            logger.warning("PCAP cleanup held for job %s: legacy owner changed", job_id)
            raise ArtifactStorageError("legacy capture ownership changed")
        return self._capture_key(job_id) if legacy_present else None

    def _check_capture_reservation(
        self, cursor: Any, cleanup_id: str, intent: dict[str, str], *, consume: bool
    ) -> None:
        # Even a retryable cleanup or a late-write watch precludes assigning
        # this key to a new owner. Only publication consumes the original row.
        query: LiteralString = (
            "DELETE FROM controller_objects " if consume else "SELECT 1 FROM controller_objects "
        )
        query += (
            "WHERE kind='pcap_export_cleanup' AND id=%s AND data=%s::jsonb "
            "AND NOT EXISTS (SELECT 1 FROM controller_objects AS other "
            "WHERE (other.kind='pcap_export_expiry' OR "
            "(other.kind='pcap_export_cleanup' AND other.id<>controller_objects.id)) "
            "AND (other.data->>'object_key'=controller_objects.data->>'object_key' "
            "OR right(other.id,17)=right(controller_objects.id,17))) "
        )
        query += self._CLEANUP_UNREFERENCED
        cursor.execute(query, (cleanup_id, self._json(intent)))
        if cursor.rowcount != 1:
            logger.warning(
                "PCAP cleanup held for %s: capture reservation or owner changed", cleanup_id
            )
            raise ArtifactStorageError("capture object is not exclusively owned")

    def _reserve_capture_cleanup(
        self, cursor: Any, job_id: str, object_key: str, *, uploading: bool
    ) -> tuple[str, dict[str, str]]:
        if job_id in {"", ".", ".."} or "/" in job_id:
            raise ArtifactStorageError("invalid capture owner")
        if uploading or object_key != self._capture_key(job_id):
            folder, _, name = object_key.rpartition("/")
            if folder != f"captures/{job_id}" or not name.endswith(".pcap") or name == ".pcap":
                logger.warning("PCAP cleanup held for job %s: invalid capture key", job_id)
                raise ArtifactStorageError("invalid capture generation key")
        scope = "capture-upload" if uploading else "capture-replacement"
        cleanup_id = self._pcap_cleanup_id(f"{scope}:{job_id}", object_key)
        intent = {
            "object_key": object_key,
            "created_at": datetime.now(UTC).isoformat(),
            "state": "UPLOADING" if uploading else "READY",
        }
        if uploading:
            intent["capture_id"] = job_id
        cursor.execute(
            "INSERT INTO controller_objects(kind,id,data) "
            "VALUES('pcap_export_cleanup',%s,%s::jsonb) "
            "ON CONFLICT(kind,id) DO NOTHING",
            (cleanup_id, self._json(intent)),
        )
        if cursor.rowcount != 1:
            logger.warning("PCAP cleanup held for %s: existing capture reservation", cleanup_id)
            raise ArtifactStorageError("capture cleanup ID already reserved")
        # For replacements, inspect the post-image after switching the version.
        # Any remaining reference vetoes both the switch and the cleanup.
        self._check_capture_reservation(cursor, cleanup_id, intent, consume=False)
        return cleanup_id, intent

    @abstractmethod
    def _cleanup_retained_export(self, cleanup_id: str, object_key: str) -> None: ...

    def _perform_capture_cleanup(self, cleanup_id: str, object_key: str) -> None:
        try:
            self._cleanup_retained_export(cleanup_id, object_key)
        except Exception:
            logger.warning(
                "Failed to delete obsolete capture object %s; cleanup remains queued",
                object_key,
                exc_info=True,
            )

    def _cleanup_failed_capture_upload(
        self, cleanup_id: str, intent: dict[str, str], *, confirmed: bool = True
    ) -> None:
        # Only the original, unconsumed reservation authorizes compensation.
        # A committed winner may already have been handed off to job deletion.
        try:
            with self._owned_export_cursor() as cursor:
                ready = {**intent, "state": "READY", "expired_upload": not confirmed}
                cursor.execute(
                    "UPDATE controller_objects SET data=%s::jsonb "
                    "WHERE kind='pcap_export_cleanup' AND id=%s AND data=%s::jsonb",
                    (self._json(ready), cleanup_id, self._json(intent)),
                )
                if cursor.rowcount != 1:
                    return
        except Exception:
            logger.warning("Failed to ready capture cleanup %s", cleanup_id, exc_info=True)
            return
        # An unconfirmed PUT can still land after DELETE. Only the worker
        # records a late-write watch when acknowledging this obligation.
        if confirmed:
            self._perform_capture_cleanup(cleanup_id, intent["object_key"])

    def save_job_capture(self, job_id: str, content: bytes) -> None:
        self._save_job_capture(job_id, content, published_job=None)

    def publish_job_capture(self, job: dict[str, Any], content: bytes) -> dict[str, Any] | None:
        published = self._save_job_capture(str(job["id"]), content, published_job=job)
        return deepcopy(job) if published else None

    def _save_job_capture(
        self, job_id: str, content: bytes, *, published_job: dict[str, Any] | None
    ) -> bool:
        object_key = self._capture_generation_key(job_id)
        expected_size = len(content)
        expected_sha256 = hashlib.sha256(content).hexdigest()
        try:
            with self._owned_export_cursor() as cursor:
                cleanup_id, intent = self._reserve_capture_cleanup(
                    cursor, job_id, object_key, uploading=True
                )
                probe_legacy = published_job is None and self._may_have_legacy_capture(
                    cursor, job_id
                )
        except Exception as exc:
            raise ArtifactStorageError("capture cleanup intent unavailable") from exc
        confirmed = False
        try:
            self.blob_store.put(object_key, content)
            confirmed = True
            source = self.blob_store.open(object_key)
            with source:
                digest = hashlib.sha256()
                actual_size = 0
                for chunk in source.iter_chunks():
                    actual_size += len(chunk)
                    digest.update(chunk)
                source_version_id = source.version_id
        except Exception as exc:
            self._cleanup_failed_capture_upload(cleanup_id, intent, confirmed=confirmed)
            if isinstance(exc, ArtifactStorageError):
                raise
            raise ArtifactStorageError("MinIO capture upload verification failed") from exc
        if actual_size != expected_size or digest.hexdigest() != expected_sha256:
            self._cleanup_failed_capture_upload(cleanup_id, intent)
            raise ArtifactStorageError("MinIO capture upload verification mismatch")

        prior_cleanup: tuple[str, str] | None = None
        try:
            legacy_present = self._legacy_capture_exists(job_id) if probe_legacy else None
            with self._owned_export_cursor() as cursor:
                cursor.execute(
                    "SELECT data FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
                    (job_id,),
                )
                row = cursor.fetchone()
                job = None
                if row is not None:
                    job = row[0] if isinstance(row[0], dict) else json.loads(row[0])
                current_source = job.get("source") if isinstance(job, dict) else None
                source_metadata = (
                    published_job.get("source") if published_job is not None else current_source
                )
                if (
                    not isinstance(job, dict)
                    or job.get("id") != job_id
                    or job.get("mode") != "PCAP_UPLOAD"
                    or (published_job is not None and not self._pending_capture(job))
                    or not isinstance(source_metadata, dict)
                    or source_metadata.get("packet_bytes_retained") is not True
                    or int(source_metadata.get("size_bytes", -1)) != expected_size
                    or source_metadata.get("sha256") != expected_sha256
                ):
                    if published_job is not None:
                        raise _CapturePublishRejected
                    raise ArtifactStorageError("canonical capture metadata does not match upload")
                prior_key = self._prior_capture_key(
                    cursor, job, publishing=published_job is not None, legacy_present=legacy_present
                )
                self._check_capture_reservation(cursor, cleanup_id, intent, consume=True)
                cursor.execute(
                    "INSERT INTO pcap_capture_source_versions("
                    "source_kind,source_id,object_key,source_version_id,source_size_bytes,"
                    "source_sha256,updated_at) VALUES(%s,%s,%s,%s,%s,%s,%s) "
                    "ON CONFLICT(source_kind,source_id) DO UPDATE SET "
                    "object_key=excluded.object_key,source_version_id=excluded.source_version_id,"
                    "source_size_bytes=excluded.source_size_bytes,source_sha256=excluded.source_sha256,"
                    "updated_at=excluded.updated_at RETURNING object_key",
                    (
                        "PCAP_UPLOAD",
                        job_id,
                        object_key,
                        source_version_id,
                        expected_size,
                        expected_sha256,
                        datetime.now(UTC),
                    ),
                )
                stored = cursor.fetchone()
                if cursor.rowcount != 1 or stored != (object_key,):
                    raise ArtifactStorageError("capture version persistence rowcount mismatch")
                if prior_key is not None:
                    prior_id, _ = self._reserve_capture_cleanup(
                        cursor, job_id, prior_key, uploading=False
                    )
                    prior_cleanup = prior_id, prior_key
                if published_job is not None:
                    metadata = {
                        key: value
                        for key, value in published_job.items()
                        if key not in {"flow_records", "payload_signatures"}
                    }
                    cursor.execute(
                        "UPDATE controller_objects SET data=%s::jsonb WHERE kind='job' AND id=%s",
                        (self._json(metadata), job_id),
                    )
                    if cursor.rowcount != 1:
                        raise ArtifactStorageError("capture metadata publication rowcount mismatch")
        except _CapturePublishRejected:
            self._cleanup_failed_capture_upload(cleanup_id, intent)
            return False
        except Exception as exc:
            self._cleanup_failed_capture_upload(cleanup_id, intent)
            raise ArtifactStorageError("capture version persistence failed") from exc
        if prior_cleanup is not None:
            self._perform_capture_cleanup(*prior_cleanup)
        return True

    def get_job_capture(self, job_id: str) -> bytes | None:
        source = self.open_job_capture(job_id)
        if source is None:
            return None
        with source:
            return b"".join(source.iter_chunks())

    def open_job_capture(self, job_id: str) -> CaptureSource | None:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT object_key,source_version_id FROM pcap_capture_source_versions "
                "WHERE source_kind='PCAP_UPLOAD' AND source_id=%s",
                (job_id,),
            )
            row = cursor.fetchone()
            self.connection.commit()
        if row is None:
            return None
        object_key, expected_version_id = str(row[0]), str(row[1])
        try:
            source = self.blob_store.open(object_key)
        except Exception as exc:
            if _is_missing_object_error(exc):
                return None
            raise
        if source.version_id != expected_version_id:
            source.close()
            raise ArtifactStorageError(
                "capture object version does not match authoritative metadata"
            )
        return source

    def get_capture_source_version(self, job_id: str) -> CaptureSourceVersion | None:
        with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT source_kind,source_id,object_key,source_version_id,"
                "source_size_bytes,source_sha256 FROM pcap_capture_source_versions "
                "WHERE source_kind='PCAP_UPLOAD' AND source_id=%s",
                (job_id,),
            )
            row = cursor.fetchone()
            self.connection.commit()
        if row is None:
            return None
        return CaptureSourceVersion(
            source_kind=row[0],
            source_id=str(row[1]),
            object_key=str(row[2]),
            source_version_id=str(row[3]),
            source_size_bytes=int(row[4]),
            source_sha256=str(row[5]),
        )

    def read_capture_range(
        self, source: CaptureSourceVersion, byte_range: CaptureByteRange
    ) -> bytes:
        byte_range.validate_for_source(source)

        def authoritative() -> CaptureSourceVersion | None:
            try:
                with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT source_kind,source_id,object_key,source_version_id,"
                        "source_size_bytes,source_sha256 FROM pcap_capture_source_versions "
                        "WHERE source_kind=%s AND source_id=%s",
                        (source.source_kind, source.source_id),
                    )
                    row = cursor.fetchone()
                    self.connection.commit()
            except Exception as exc:
                raise CaptureRangeUnavailable("PostgreSQL capture source lookup failed") from exc
            return CaptureSourceVersion(*row) if row is not None else None

        current = authoritative()
        if current is None:
            raise CaptureRangeMissing("capture source row is missing")
        if current != source:
            raise CaptureRangeVersionDrift("capture source version changed")
        # The metadata transaction is committed and its cursor/lock released before network I/O.
        result = self.blob_store.read_range(
            current.object_key,
            expected_version_id=current.source_version_id,
            expected_size=current.source_size_bytes,
            offset=byte_range.offset,
            length=byte_range.length,
        )
        after = authoritative()
        if after is None:
            raise CaptureRangeMissing("capture source disappeared during range read")
        if after != source:
            raise CaptureRangeVersionDrift("capture source changed during range read")
        if type(result) is not bytes or len(result) != byte_range.length:
            raise CaptureRangeShortRead("capture range returned fewer bytes than requested")
        return result
