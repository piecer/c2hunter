"""Session contract for storage mixins, with the concrete transaction owner in production."""

from __future__ import annotations

import hashlib
import logging
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from copy import deepcopy as _copy_record
from functools import wraps
from typing import TYPE_CHECKING, Any, Final, LiteralString, cast

if TYPE_CHECKING:
    from psycopg import Connection, Cursor

    from .minio_blob_store import MinioBlobStore

logger = logging.getLogger("c2hunter_controller.production")
_AI_TERMINAL_STATUSES = {"COMPLETED", "FAILED", "CANCELLED"}
_JOB_TERMINAL_STATUSES = {"COMPLETED", "PARTIALLY_COMPLETED", "FAILED", "CANCELLED"}

# The facade binds the copy operation, not the object currently named deepcopy.
copy_record: Callable[[dict[str, Any]], dict[str, Any]] = _copy_record


def deepcopy(value: dict[str, Any]) -> dict[str, Any]:
    return copy_record(value)


def can_project_json(cursor: Cursor[tuple[Any, ...]]) -> bool:
    """Don't hide conversion errors by skipping rows or fields on the wire."""
    # SET LOCAL can change the client encoding for one borrowed transaction.
    # Check the active session on every read without issuing extra SQL.
    status = cursor.connection.info.parameter_status
    return status("client_encoding") == "UTF8" and status("server_encoding") == "UTF8"


def _serialize_shared_connection[**P, R](method: Callable[P, R]) -> Callable[P, R]:
    """Keep commit/rollback inside one facade-wide shared-connection critical section."""

    @wraps(method)
    def wrapped(*args: P.args, **kwargs: P.kwargs) -> R:
        repository = cast(Any, args[0])
        with repository._lock:
            return method(*args, **kwargs)

    return wrapped


class PostgresSession(ABC):
    """Operations supplied by the facade. Storage domains never create sessions."""

    _lock: threading.RLock
    blob_store: MinioBlobStore

    @property
    @abstractmethod
    def connection(self) -> Connection[tuple[Any, ...]]: ...

    @abstractmethod
    def _shared_cursor(self) -> AbstractContextManager[Cursor[tuple[Any, ...]]]: ...

    @contextmanager
    def _owned_export_cursor(self) -> Iterator[Cursor[tuple[Any, ...]]]:
        """Each object-store phase must own its commit, never a caller's work."""
        from psycopg.pq import TransactionStatus

        with self._shared_cursor() as cursor:
            connection = cursor.connection
            if (
                connection.autocommit
                or connection.info.transaction_status != TransactionStatus.IDLE
            ):
                raise RuntimeError("PCAP export requires an idle connection")
            yield cursor

    @abstractmethod
    def _rollback_on_error(self) -> AbstractContextManager[None]: ...

    @abstractmethod
    def _check_capture_reservation(
        self, cursor: Any, cleanup_id: str, intent: dict[str, str], *, consume: bool
    ) -> None: ...

    @abstractmethod
    def _cleanup_failed_capture_upload(
        self, cleanup_id: str, intent: dict[str, str], *, confirmed: bool = True
    ) -> None: ...

    def _cleanup_claim_current(self, owner: str, key: str, claim: str | None = None) -> bool:
        # A sibling hold can commit after the conditional UPDATE took its
        # snapshot but before our claim committed. Read again after commit,
        # using the same generation as the ACK and no transaction over I/O.
        from psycopg.pq import TransactionStatus

        query: LiteralString = (
            "SELECT 1 FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s "
            "AND data->>'object_key'=%s AND data->>'state'='DELETING' "
        )
        params: tuple[str, ...] = (owner, key)
        if claim is None:
            query += "AND NOT (data ? 'cleanup_claim') "
        else:
            query += "AND data->>'cleanup_claim'=%s "
            params += (claim,)
        query += PostgresBlobKeys._CLEANUP_UNREFERENCED
        with self._lock:
            connection = self.connection
            if (
                connection.autocommit
                or connection.info.transaction_status != TransactionStatus.IDLE
            ):
                raise RuntimeError("Cleanup verification requires an idle connection")
            connection.autocommit = True
            try:
                with connection.cursor() as cursor:
                    cursor.execute(query, params)
                    if cursor.rowcount == 1:
                        return True
            finally:
                connection.autocommit = False
        logger.warning("PCAP cleanup held for %s: claim or reference changed after commit", owner)
        return False

    @staticmethod
    @abstractmethod
    def _json(value: Any) -> str: ...

    @abstractmethod
    def _audit(self, kind: str, object_id: str, value: Any) -> None: ...

    @abstractmethod
    def _put(self, kind: str, object_id: str, value: dict[str, Any]) -> dict[str, Any]: ...

    @abstractmethod
    def _get(self, kind: str, object_id: str) -> dict[str, Any] | None: ...

    @abstractmethod
    def _list(self, kind: str) -> list[dict[str, Any]]: ...


class PostgresBlobKeys:
    """Legacy capture and deferred cleanup identifiers shared by blob-owning domains."""

    # Standalone saves omit both fields on the artifact but write -1/"" on
    # the reservation. A managed upload must name a positive attempt and lease.
    # Compare JSON values, not casts that can conflate types or abort the batch.
    _STAGED_ATTEMPT: Final[LiteralString] = (
        "controller_objects.data->'attempt'=COALESCE(artifact.data->'attempt','-1'::jsonb) "
        "AND controller_objects.data->'lease_token'="
        "COALESCE(artifact.data->'lease_token','\"\"'::jsonb) "
        "AND ((NOT (artifact.data ? 'attempt') AND NOT (artifact.data ? 'lease_token')) OR ("
        "jsonb_typeof(artifact.data->'attempt')='number' "
        "AND artifact.data->>'attempt' ~ '^[1-9][0-9]*$' "
        "AND jsonb_typeof(artifact.data->'lease_token')='string' "
        "AND artifact.data->>'lease_token'<>'')) "
    )
    # At conflict time recheck against the exact locked artifact, including
    # the alias that owns this intent, before replacing the staged record.
    _TAKE_STAGED: Final[LiteralString] = (
        "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data "  # noqa: S608 -- fixed CAS only
        "WHERE controller_objects.data->'object_key'=excluded.data->'object_key' "
        "AND controller_objects.data->>'state'='STAGED' "
        "AND controller_objects.data->'export_id'=to_jsonb(%s::text) "
        "AND EXISTS (SELECT 1 FROM controller_objects AS artifact "
        "WHERE artifact.kind='export' AND artifact.id=controller_objects.data->>'export_id' "
        "AND artifact.data->'object_key'=controller_objects.data->'object_key' "
        "AND " + _STAGED_ATTEMPT + ")"
    )

    _CLEANUP_KEY_BOUND: Final[LiteralString] = (
        # Recheck _pcap_cleanup_id's key binding before LIMIT, even on restart.
        "AND jsonb_typeof(controller_objects.data->'object_key')='string' "
        "AND controller_objects.data->>'object_key'<>'' "
        "AND right(controller_objects.id,17)=':' || left(encode(sha256("
        "convert_to(controller_objects.data->>'object_key','UTF8')),'hex'),16) "
    )
    _CLEANUP_NO_OWNERS: Final[LiteralString] = (
        # FAILED no-match results can retain an unpublished copy too.
        "AND NOT EXISTS (SELECT 1 FROM pcap_export_jobs AS lifecycle "
        "WHERE lifecycle.data->>'object_key'=controller_objects.data->>'object_key') "
        "AND NOT EXISTS (SELECT 1 FROM pcap_capture_source_versions AS capture "
        "WHERE capture.object_key=controller_objects.data->>'object_key') "
        # A restored pre-version upload owns its deterministic key implicitly.
        # Match _capture_key exactly; an installed version supersedes this fallback.
        "AND NOT EXISTS (SELECT 1 FROM controller_objects AS legacy "
        "WHERE legacy.kind='job' AND legacy.id=substring("
        "controller_objects.data->>'object_key' FROM '^captures/(.+)[.]pcap$') "
        "AND legacy.data->'id'=to_jsonb(legacy.id) AND legacy.data->>'mode'='PCAP_UPLOAD' "
        "AND COALESCE(legacy.data->>'parent_job_id','')='' "
        "AND legacy.data->'source'->'packet_bytes_retained'='true'::jsonb "
        "AND NOT EXISTS (SELECT 1 FROM pcap_capture_source_versions AS current_version "
        "WHERE current_version.source_kind='PCAP_UPLOAD' AND current_version.source_id=legacy.id)) "
        "AND NOT EXISTS (SELECT 1 FROM pcap_offset_index_jobs AS task "
        "WHERE task.object_key=controller_objects.data->>'object_key') "
        # Even after parent/alias metadata is gone, every producer (including
        # legacy job-delete) binds the same key suffix. A matching suffix can
        # only veto a claim, never prove ownership. Do not parse colon-rich IDs.
        "AND NOT EXISTS (SELECT 1 FROM controller_objects AS sibling "
        "WHERE sibling.kind='pcap_export_cleanup' AND sibling.id<>controller_objects.id "
        "AND right(sibling.id,17)=right(controller_objects.id,17) "
        "AND sibling.data->'object_key' IS DISTINCT FROM controller_objects.data->'object_key') "
        "AND NOT EXISTS (SELECT 1 FROM controller_objects AS owner "
        "WHERE (owner.kind IN ('export','sensor_pcap') OR "
        "(owner.kind='pcap_export_cleanup' AND owner.id<>controller_objects.id "
        "AND COALESCE(owner.data->>'state','READY') NOT IN ('READY','DELETING'))) "
        "AND owner.data->>'object_key'=controller_objects.data->>'object_key') "
    )
    # Apply the same ownership veto at selection, worker claim and inline claim.
    _CLEANUP_UNREFERENCED: Final[LiteralString] = _CLEANUP_KEY_BOUND + _CLEANUP_NO_OWNERS
    _last_reported_hold: str | None = None

    def _report_cleanup_holds(self, cursor: Any, cleanup_id: str | None = None) -> None:
        # Read-only diagnostic, never a claim. Sample at most one blocked intent per
        # worker pass, separate from the eligible LIMIT. Inline checks use the exact ID.
        after = self._last_reported_hold if cleanup_id is None else None
        cursor.execute(
            "SELECT id,CASE WHEN data->>'state'='HELD' THEN 'reservation held' "
            "WHEN (TRUE " + self._CLEANUP_KEY_BOUND + ") IS NOT TRUE THEN 'invalid key binding' "
            "ELSE 'shared reference or conflicting reservation' END "
            "FROM controller_objects WHERE kind='pcap_export_cleanup' "
            "AND (%s::text IS NULL OR id=%s) AND (%s::text IS NULL OR id>%s) "
            "AND (data->>'state'='HELD' OR (COALESCE(data->>'state','READY') "
            "IN ('READY','DELETING') AND (TRUE " + self._CLEANUP_UNREFERENCED + ") IS NOT TRUE)) "
            "ORDER BY id LIMIT 1",
            (cleanup_id, cleanup_id, after, after),
        )
        row = cursor.fetchone()
        if cleanup_id is None:
            self._last_reported_hold = row[0] if row else None
        if row:
            logger.warning("PCAP cleanup held for %s: %s", row[0], row[1])

    @staticmethod
    def _pcap_cleanup_id(scope: str, object_key: str) -> str:
        digest = hashlib.sha256(object_key.encode()).hexdigest()[:16]
        return f"{scope}:{digest}"

    def _export_cleanup_ids(self, export_id: str, key: str, parent: str | None) -> list[str]:
        scopes = ["publication", "retention"]
        if parent:
            scopes.append(f"job-delete:{parent}")
        return [self._pcap_cleanup_id(f"{scope}:{export_id}", key) for scope in scopes]

    @staticmethod
    def _capture_key(job_id: str) -> str:
        """Return the historical deterministic key used by legacy stored rows."""
        return f"captures/{job_id}.pcap"
