"""Export streaming, publication and compensation of staged objects."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from contextlib import AbstractContextManager
from datetime import UTC, datetime
from typing import Any, LiteralString
from uuid import uuid4

from c2hunter_controller.repositories import ArtifactAlreadyExistsError, ArtifactStorageError

from ._postgres_session import PostgresBlobKeys, PostgresSession, deepcopy, logger


class PostgresExportArtifacts(PostgresSession, PostgresBlobKeys):
    @staticmethod
    def _lock_upload_lifecycle(cursor: Any, export: dict[str, Any]) -> bool:
        # Direct, standalone saves have no lifecycle. When one exists, only its
        # current attempt may replace a crashed predecessor or stage a result.
        cursor.execute(
            "SELECT status,parent_job_id,attempt,lease_token,data->>'object_key' "
            "FROM pcap_export_jobs WHERE export_id=%s FOR UPDATE",
            (export["id"],),
        )
        row = cursor.fetchone()
        if row is None:
            return False
        if (
            row[0] != "RUNNING"
            or row[1] != export["job_id"]
            or type(export.get("attempt")) is not int
            or row[2] != export["attempt"]
            or not row[3]
            or row[3] != export.get("lease_token")
            or row[4] is not None
            or export.get("published") is not False
        ):
            raise ArtifactAlreadyExistsError(f"export lifecycle already owns: {export['id']}")
        return True

    def _prepare_upload(self, cursor: Any, export: dict[str, Any]) -> bool:
        managed = self._lock_upload_lifecycle(cursor, export)
        cursor.execute(
            "SELECT data FROM controller_objects WHERE kind='export' AND id=%s FOR UPDATE",
            (str(export["id"]),),
        )
        row = cursor.fetchone()
        if row is not None:
            prior = row[0] if isinstance(row[0], dict) else json.loads(row[0])
            if prior.get("published") is not False or (
                managed
                and (type(prior.get("attempt")) is not int or prior["attempt"] >= export["attempt"])
            ):
                raise ArtifactAlreadyExistsError(f"export already exists: {export['id']}")
            self._reserve_replaced_export(cursor, export, prior)
        return managed

    def _reserve_replaced_export(
        self, cursor: Any, export: dict[str, Any], previous: dict[str, Any]
    ) -> None:
        export_id = str(export["id"])
        key = previous.get("object_key")
        if (
            not isinstance(key, str)
            or not key.startswith("exports/")
            or {"", ".", ".."}.intersection(key.split("/"))
            or previous.get("id") != export_id
            or previous.get("job_id") != export.get("job_id")
        ):
            raise ArtifactStorageError("Invalid prior PCAP export owner")
        ids = self._export_cleanup_ids(export_id, key, str(export["job_id"]))
        ready = {"object_key": key, "created_at": datetime.now(UTC).isoformat(), "state": "READY"}
        cursor.execute(
            "INSERT INTO controller_objects(kind,id,data) "  # noqa: S608 -- fixed owner CAS
            "SELECT 'pcap_export_cleanup',%s,%s::jsonb WHERE NOT EXISTS ("
            "SELECT 1 FROM controller_objects WHERE kind='pcap_export_cleanup' "
            "AND (data->>'object_key'=%s OR id=ANY(%s)) AND id<>%s) "
            "AND NOT EXISTS (SELECT 1 FROM pcap_export_jobs WHERE data->>'object_key'=%s) "
            + self._TAKE_STAGED,
            (ids[0], self._json(ready), key, ids, ids[0], key, export_id),
        )
        if cursor.rowcount != 1:
            logger.warning("PCAP cleanup held for %s: conflicting prior reservation", export_id)
            raise ArtifactStorageError("Conflicting prior PCAP cleanup intent")
        cursor.execute(
            "DELETE FROM controller_objects WHERE kind='export' AND id=%s "
            "AND data->>'published'='false' AND data->>'object_key'=%s",
            (export_id, key),
        )
        if cursor.rowcount != 1:
            raise ArtifactStorageError("Prior PCAP export changed")

    def _ready_failed_upload(
        self, cursor: Any, cleanup_id: str, intent: dict[str, Any], *, uncertain: bool = False
    ) -> bool:
        # An aged upload may already have been deleted, with or without an ACK.
        # Only rearm this PUT's original reservation or that exact expiry claim.
        expired = dict(intent, state="DELETING", expired_upload=True)
        ready = dict(intent, state="READY")
        if uncertain:
            # A client exception does not order a remote PUT before our DELETE.
            # Carry the watch through the next ACK, even without prior expiry.
            ready["expired_upload"] = True
        cursor.execute(
            "INSERT INTO controller_objects(kind,id,data) "
            "VALUES('pcap_export_cleanup',%s,%s::jsonb) "
            "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data "
            "WHERE controller_objects.data=%s::jsonb OR "
            "(controller_objects.data - 'cleanup_claim' - 'cleanup_attempted_at')=%s::jsonb",
            (cleanup_id, self._json(ready), self._json(intent), self._json(expired)),
        )
        if cursor.rowcount != 1:
            return False
        # A concurrent ACK may have committed while INSERT waited for the row.
        # Use a fresh statement snapshot before dismissing that exact watch.
        cursor.execute(
            "DELETE FROM controller_objects WHERE kind='pcap_export_expiry' AND id=%s "
            "AND data->'object_key'=to_jsonb(%s::text) AND data->'export_id'=to_jsonb(%s::text)",
            (cleanup_id, intent["object_key"], intent["export_id"]),
        )
        return True

    def _claim_failed_upload(self, cleanup_id: str, intent: dict[str, Any]) -> bool:
        # A lost publication reply can leave a committed export or an intent
        # handed off to deletion. Neither belongs to the uploading attempt now.
        with self._lock:
            connection = self.connection
            if connection.autocommit:
                raise ArtifactStorageError("Publication cleanup requires an idle session")
            connection.autocommit = True
            try:
                with connection.cursor() as cursor:
                    claim: LiteralString = (
                        "UPDATE controller_objects SET data=jsonb_set(data,'{state}',"
                        "'\"DELETING\"'::jsonb) WHERE kind='pcap_export_cleanup' AND id=%s "
                        "AND data @> %s::jsonb "
                    )
                    claim += self._CLEANUP_UNREFERENCED
                    params = (cleanup_id, self._json(intent))
                    cursor.execute(claim, params)
                    if cursor.rowcount == 1:
                        return True
                    if self._ready_failed_upload(cursor, cleanup_id, intent):
                        cursor.execute(claim, (cleanup_id, self._json(dict(intent, state="READY"))))
                        if cursor.rowcount == 1:
                            return True
            finally:
                connection.autocommit = False
        logger.warning("PCAP cleanup held for %s: upload no longer owns the copy", cleanup_id)
        return False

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
        try:
            with self._owned_export_cursor() as cursor:
                intent = {
                    "object_key": key,
                    "created_at": datetime.now(UTC).isoformat(),
                    "state": "UPLOADING",
                    "export_id": str(export["id"]),
                    "attempt": int(export.get("attempt", -1)),
                    "lease_token": str(export.get("lease_token", "")),
                }
                managed = self._prepare_upload(cursor, export)
                cursor.execute(
                    "INSERT INTO controller_objects(kind,id,data) "
                    "VALUES('pcap_export_cleanup',%s,%s::jsonb) "
                    "ON CONFLICT(kind,id) DO NOTHING",
                    (cleanup_id, self._json(intent)),
                )
                if cursor.rowcount != 1:
                    raise ArtifactStorageError("PCAP export cleanup ID already reserved")
        except ArtifactAlreadyExistsError:
            raise
        except Exception as exc:
            raise ArtifactStorageError("PostgreSQL cleanup intent unavailable") from exc
        try:
            result = self.blob_store.put_stream(
                key, chunks, size_hint=size_hint, content_type=content_type, defer_cleanup=True
            )
        except Exception:
            try:
                with self._owned_export_cursor() as cursor:
                    if not self._ready_failed_upload(cursor, cleanup_id, intent, uncertain=True):
                        logger.warning("PCAP cleanup held for %s: upload owner changed", cleanup_id)
            except Exception:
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
            with self._owned_export_cursor() as cursor:
                if self._lock_upload_lifecycle(cursor, export) != managed:
                    raise ArtifactStorageError("PCAP export lifecycle changed during upload")
                cursor.execute(
                    "SELECT 1 FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
                    (str(export["job_id"]),),
                )
                if cursor.fetchone() is None:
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
                        "AND data @> %s::jsonb",
                        (cleanup_id, self._json(intent)),
                    )
                    if cursor.rowcount != 1:
                        raise ArtifactStorageError("PCAP export cleanup intent was lost")
                    return deepcopy(stored)
        except ArtifactAlreadyExistsError as exc:
            primary = exc
        except Exception as exc:
            primary = ArtifactStorageError("PostgreSQL artifact publication failed")
            primary.__cause__ = exc

        try:
            if self._claim_failed_upload(cleanup_id, intent) and self._cleanup_claim_current(
                cleanup_id, key
            ):
                self.blob_store.delete(key)
                with self._owned_export_cursor() as cursor:
                    cursor.execute(
                        "DELETE FROM controller_objects "
                        "WHERE kind='pcap_export_cleanup' AND id=%s "
                        "AND data->>'object_key'=%s AND data->>'state'='DELETING' "
                        "AND NOT (data ? 'cleanup_claim')",
                        (cleanup_id, key),
                    )
        except Exception:
            logger.warning("Failed to clean up unpublished PCAP export %s", cleanup_id)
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
