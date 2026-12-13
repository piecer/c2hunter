"""Export streaming, publication and compensation of staged objects."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from contextlib import AbstractContextManager
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from c2hunter_controller.repositories import ArtifactAlreadyExistsError, ArtifactStorageError

from ._postgres_session import PostgresBlobKeys, PostgresSession, deepcopy, logger


class PostgresExportArtifacts(PostgresSession, PostgresBlobKeys):
    def save_export(self, export: dict[str, Any], content: bytes) -> dict[str, Any] | None:
        return self.save_export_stream(export, iter((content,)), size_hint=len(content))

    def save_export_stream(
        self, export: dict[str, Any], chunks: Iterable[bytes], *, size_hint: int
    ) -> dict[str, Any] | None:
        extension = "pcapng" if export.get("capture_format") == "PCAPNG" else "pcap"
        key = f"exports/{export['id']}/{uuid4().hex}.{extension}"
        content_type = (
            "application/x-pcapng"
            if export.get("capture_format") == "PCAPNG"
            else "application/vnd.tcpdump.pcap"
        )
        cleanup_id = self._pcap_cleanup_id(f"publication:{export['id']}", key)
        connection = self.connection

        def rollback_quietly() -> None:
            try:
                connection.rollback()
            except Exception:
                logger.warning("Failed to roll back export publication for %s", export["id"])

        try:
            with self._lock, connection.cursor() as cursor:
                cursor.execute(
                    "SELECT data FROM controller_objects WHERE kind='export' AND id=%s FOR UPDATE",
                    (str(export["id"]),),
                )
                existing_row = cursor.fetchone()
                existing_value = existing_row[0] if existing_row is not None else None
                existing = (
                    existing_value
                    if isinstance(existing_value, dict)
                    else json.loads(existing_value)
                    if existing_value
                    else None
                )
                if existing is not None and existing.get("published") is not False:
                    raise ArtifactAlreadyExistsError(f"export already exists: {export['id']}")
                if existing is not None and existing.get("object_key"):
                    stale_key = str(existing["object_key"])
                    stale_cleanup_id = self._pcap_cleanup_id(
                        f"publication:{export['id']}", stale_key
                    )
                    cursor.execute(
                        "INSERT INTO controller_objects(kind,id,data) "
                        "VALUES('pcap_export_cleanup',%s,%s::jsonb) "
                        "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
                        (
                            stale_cleanup_id,
                            self._json(
                                {
                                    "object_key": stale_key,
                                    "created_at": datetime.now(UTC).isoformat(),
                                    "state": "READY",
                                }
                            ),
                        ),
                    )
                    cursor.execute(
                        "DELETE FROM controller_objects "
                        "WHERE kind='export' AND id=%s "
                        "AND data->>'published'='false' AND data->>'object_key'=%s",
                        (str(export["id"]), stale_key),
                    )
                cursor.execute(
                    "INSERT INTO controller_objects(kind,id,data) "
                    "VALUES('pcap_export_cleanup',%s,%s::jsonb) "
                    "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
                    (
                        cleanup_id,
                        self._json(
                            {
                                "object_key": key,
                                "created_at": datetime.now(UTC).isoformat(),
                                "state": "UPLOADING",
                                "export_id": str(export["id"]),
                                "attempt": int(export.get("attempt", -1)),
                                "lease_token": str(export.get("lease_token", "")),
                            }
                        ),
                    ),
                )
                connection.commit()
        except ArtifactAlreadyExistsError:
            rollback_quietly()
            raise
        except Exception as exc:
            rollback_quietly()
            raise ArtifactStorageError("PostgreSQL cleanup intent unavailable") from exc
        try:
            result = self.blob_store.put_stream(
                key, chunks, size_hint=size_hint, content_type=content_type
            )
        except Exception:
            try:
                with self._lock, connection.cursor() as cursor:
                    cursor.execute(
                        "UPDATE controller_objects "
                        "SET data=jsonb_set(data,'{state}','\"READY\"'::jsonb) "
                        "WHERE kind='pcap_export_cleanup' AND id=%s "
                        "AND data->>'object_key'=%s "
                        "AND data->>'state' IN ('UPLOADING','STAGED')",
                        (cleanup_id, key),
                    )
                    connection.commit()
            except Exception:
                rollback_quietly()
                logger.warning("Failed to ready cleanup intent after export upload failure")
            raise
        stored = {
            **export,
            "object_key": key,
            "size_bytes": result.size_bytes,
            "sha256": result.sha256,
        }
        primary: Exception | None = None
        parent_missing = False

        try:
            with self._lock, self.connection.cursor() as cursor:
                cursor.execute(
                    "SELECT 1 FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
                    (str(export["job_id"]),),
                )
                if cursor.fetchone() is None:
                    rollback_quietly()
                    parent_missing = True
                else:
                    cursor.execute(
                        "SELECT 1 FROM controller_objects WHERE kind='export' AND id=%s FOR UPDATE",
                        (str(export["id"]),),
                    )
                    if cursor.fetchone() is not None:
                        raise ArtifactAlreadyExistsError(f"export already exists: {export['id']}")
                    cursor.execute(
                        "INSERT INTO controller_objects(kind,id,data) "
                        "VALUES('export',%s,%s::jsonb)",
                        (export["id"], self._json(stored)),
                    )
                    cursor.execute(
                        "INSERT INTO audit_events(kind,object_id,occurred_at,data) "
                        "VALUES('export',%s,%s,%s::jsonb)",
                        (export["id"], datetime.now(UTC), self._json(stored)),
                    )
                    cursor.execute(
                        "UPDATE controller_objects "
                        "SET data=jsonb_set(data,'{state}','\"STAGED\"'::jsonb) "
                        "WHERE kind='pcap_export_cleanup' AND id=%s "
                        "AND data->>'object_key'=%s AND data->>'state'='UPLOADING'",
                        (cleanup_id, key),
                    )
                    if cursor.rowcount != 1:
                        raise ArtifactStorageError("PCAP export cleanup intent was lost")
                    connection.commit()
                    return deepcopy(stored)
        except ArtifactAlreadyExistsError as exc:
            rollback_quietly()
            primary = exc
        except Exception as exc:
            rollback_quietly()
            primary = ArtifactStorageError("PostgreSQL artifact publication failed")
            primary.__cause__ = exc

        try:
            with self._lock, connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE controller_objects "
                    "SET data=jsonb_set(data,'{state}','\"READY\"'::jsonb) "
                    "WHERE kind='pcap_export_cleanup' AND id=%s "
                    "AND data->>'object_key'=%s "
                    "AND data->>'state' IN ('UPLOADING','STAGED')",
                    (cleanup_id, key),
                )
                connection.commit()
        except Exception:
            rollback_quietly()
            logger.warning("Failed to ready cleanup intent after export publication failure")
        try:
            self.blob_store.delete(key)
        except Exception:
            logger.warning("Failed to delete orphaned export blob %s", key)
        else:
            try:
                with self._lock, connection.cursor() as cursor:
                    cursor.execute(
                        "DELETE FROM controller_objects "
                        "WHERE kind='pcap_export_cleanup' AND id=%s "
                        "AND data->>'object_key'=%s",
                        (cleanup_id, key),
                    )
                    connection.commit()
            except Exception:
                rollback_quietly()
                logger.warning("Failed to acknowledge orphaned export cleanup", exc_info=True)
        if primary is not None:
            raise primary
        if parent_missing:
            return None
        raise ArtifactStorageError("PostgreSQL artifact publication failed")

    def get_export_metadata(self, export_id: str) -> dict[str, Any] | None:
        try:
            metadata = self._get("export", export_id)
            return None if metadata is not None and metadata.get("published") is False else metadata
        except ArtifactStorageError:
            raise
        except Exception as exc:
            raise ArtifactStorageError("PostgreSQL export metadata lookup failed") from exc

    def open_export_stream(
        self, export_id: str
    ) -> tuple[dict[str, Any], AbstractContextManager[Iterator[bytes]]] | None:
        metadata = self.get_export_metadata(export_id)
        if metadata is None:
            return None
        return deepcopy(metadata), self.blob_store.open_stream(
            str(metadata["object_key"]), chunk_size=1024 * 1024
        )

    def get_export(self, export_id: str) -> tuple[dict[str, Any], bytes] | None:
        opened = self.open_export_stream(export_id)
        if opened is None:
            return None
        metadata, stream = opened
        with stream as chunks:
            return metadata, b"".join(chunks)
