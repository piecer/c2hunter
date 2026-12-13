"""Session contract for storage mixins, with the concrete transaction owner in production."""

from __future__ import annotations

import hashlib
import logging
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable
from contextlib import AbstractContextManager
from copy import deepcopy as _copy_record
from functools import wraps
from typing import TYPE_CHECKING, Any, cast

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

    @abstractmethod
    def _rollback_on_error(self) -> AbstractContextManager[None]: ...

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

    @staticmethod
    def _pcap_cleanup_id(scope: str, object_key: str) -> str:
        digest = hashlib.sha256(object_key.encode()).hexdigest()[:16]
        return f"{scope}:{digest}"

    @staticmethod
    def _capture_key(job_id: str) -> str:
        """Return the historical deterministic key used by legacy stored rows."""
        return f"captures/{job_id}.pcap"
