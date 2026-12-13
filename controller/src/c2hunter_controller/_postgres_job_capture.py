"""Capture upload, version binding, compensation and range reads."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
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

    def _queue_capture_cleanup(self, cursor: Any, scope: str, object_key: str) -> str:
        cleanup_id = self._pcap_cleanup_id(scope, object_key)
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
                        "state": "READY",
                    }
                ),
            ),
        )
        return cleanup_id

    def _perform_capture_cleanup(self, cleanup_id: str, object_key: str) -> None:
        try:
            self.blob_store.delete(object_key)
        except Exception:
            logger.warning(
                "Failed to delete obsolete capture object %s; cleanup remains queued",
                object_key,
                exc_info=True,
            )
            return
        try:
            with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
                cursor.execute(
                    "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s "
                    "AND data->>'object_key'=%s",
                    (cleanup_id, object_key),
                )
                self.connection.commit()
        except Exception:
            logger.warning(
                "Failed to acknowledge capture object cleanup %s",
                object_key,
                exc_info=True,
            )

    def _cleanup_failed_capture_upload(self, job_id: str, object_key: str) -> None:
        cleanup_id = self._pcap_cleanup_id(f"capture-upload:{job_id}", object_key)
        try:
            with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
                cursor.execute(
                    "SELECT object_key FROM pcap_capture_source_versions "
                    "WHERE source_kind='PCAP_UPLOAD' AND source_id=%s FOR UPDATE",
                    (job_id,),
                )
                current = cursor.fetchone()
                if current is not None and str(current[0]) == object_key:
                    cursor.execute(
                        "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' "
                        "AND data->>'object_key'=%s",
                        (object_key,),
                    )
                    self.connection.commit()
                    return
                self._queue_capture_cleanup(cursor, f"capture-upload:{job_id}", object_key)
                self.connection.commit()
        except Exception as exc:
            raise ArtifactStorageError("capture cleanup intent unavailable") from exc
        self._perform_capture_cleanup(cleanup_id, object_key)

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
        upload_attempted = False
        try:
            upload_attempted = True
            self.blob_store.put(object_key, content)
            source = self.blob_store.open(object_key)
            with source:
                digest = hashlib.sha256()
                actual_size = 0
                for chunk in source.iter_chunks():
                    actual_size += len(chunk)
                    digest.update(chunk)
                source_version_id = source.version_id
        except Exception as exc:
            if upload_attempted:
                self._cleanup_failed_capture_upload(job_id, object_key)
            if isinstance(exc, ArtifactStorageError):
                raise
            raise ArtifactStorageError("MinIO capture upload verification failed") from exc
        if actual_size != expected_size or digest.hexdigest() != expected_sha256:
            self._cleanup_failed_capture_upload(job_id, object_key)
            raise ArtifactStorageError("MinIO capture upload verification mismatch")

        prior_cleanup: tuple[str, str] | None = None
        try:
            with self._lock, self._rollback_on_error(), self.connection.cursor() as cursor:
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
                processing = job.get("processing") if isinstance(job, dict) else None
                current_matches_upload = (
                    published_job is not None
                    and isinstance(job, dict)
                    and isinstance(processing, dict)
                    and (
                        (job.get("status"), processing.get("phase"))
                        in {("CREATED", "UPLOAD_PENDING"), ("UPLOADING", "UPLOADING")}
                    )
                    and isinstance(current_source, dict)
                    and current_source.get("packet_bytes_retained") is not True
                )
                if (
                    not isinstance(job, dict)
                    or job.get("id") != job_id
                    or job.get("mode") != "PCAP_UPLOAD"
                    or (published_job is not None and not current_matches_upload)
                    or not isinstance(source_metadata, dict)
                    or source_metadata.get("packet_bytes_retained") is not True
                    or int(source_metadata.get("size_bytes", -1)) != expected_size
                    or source_metadata.get("sha256") != expected_sha256
                ):
                    self.connection.rollback()
                    if published_job is not None:
                        raise _CapturePublishRejected
                    raise ArtifactStorageError("canonical capture metadata does not match upload")
                cursor.execute(
                    "SELECT object_key FROM pcap_capture_source_versions "
                    "WHERE source_kind='PCAP_UPLOAD' AND source_id=%s FOR UPDATE",
                    (job_id,),
                )
                prior_row = cursor.fetchone()
                prior_key = str(prior_row[0]) if prior_row is not None else None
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
                    self.connection.rollback()
                    raise ArtifactStorageError("capture version persistence rowcount mismatch")
                if prior_key is not None and prior_key != object_key:
                    prior_cleanup = (
                        self._queue_capture_cleanup(
                            cursor, f"capture-replacement:{job_id}", prior_key
                        ),
                        prior_key,
                    )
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
                self.connection.commit()
        except _CapturePublishRejected:
            self._cleanup_failed_capture_upload(job_id, object_key)
            return False
        except Exception as exc:
            self._cleanup_failed_capture_upload(job_id, object_key)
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
