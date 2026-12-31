"""One reusable dashboard session per opted-in controller, never a result cache."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from typing import Protocol

from .api_errors import ApiError
from .repository_ports import DashboardReader

# Leave request workers available for heartbeats and other controller endpoints.
MAX_WAITERS = 7
WAIT_SECONDS = 2.0


class _OwnedReader(DashboardReader, Protocol):
    def close(self) -> None: ...


def _busy() -> ApiError:
    return ApiError(
        503, "DASHBOARD_BUSY", "대시보드 조회 대기 한도 초과", headers={"Retry-After": "1"}
    )


class DashboardLane:
    """Own a lazy read adapter, distinct from the borrowed application adapter."""

    def __init__(self, primary: DashboardReader, reader: _OwnedReader) -> None:
        if reader is primary:
            raise ValueError("dashboard reader must have independent ownership")
        self._reader = reader
        self._condition = threading.Condition()
        self._shutdown = threading.Lock()
        self._leases: set[object] = set()
        self._stopping = False
        self._busy = False
        self._waiting = 0
        self._reset_required = False

    def activate(self) -> object:
        with self._condition:
            if self._stopping:
                raise _busy()
            lease = object()
            self._leases.add(lease)
            return lease

    def stop(self, lease: object | None = None) -> None:
        with self._shutdown:
            with self._condition:
                if lease is not None:
                    if lease not in self._leases:
                        return
                    self._leases.remove(lease)
                    if self._leases:
                        return
                self._leases.clear()
                self._stopping = True
                self._condition.notify_all()
                self._condition.wait_for(lambda: not self._busy and not self._waiting)
            # On close failure keep admission fenced until explicit stop retries.
            self._reset()
            with self._condition:
                self._stopping = False

    def _reset(self) -> None:
        self._reset_required = True
        self._reader.close()
        self._reset_required = False

    def _acquire(self) -> bool:
        """Admit one HTTP read; return whether a lifespan owns the connection."""
        with self._condition:
            if self._stopping:
                raise _busy()
            if self._busy:
                self._wait_for_slot()
            self._busy = True
            return bool(self._leases)

    def _wait_for_slot(self) -> None:
        if self._waiting >= MAX_WAITERS:
            raise _busy()
        self._waiting += 1
        try:
            ready = self._condition.wait_for(lambda: self._stopping or not self._busy, WAIT_SECONDS)
            if not ready or self._stopping:
                raise _busy()
        finally:
            self._waiting -= 1
            if self._stopping:
                self._condition.notify_all()

    @contextmanager
    def session(self) -> Iterator[DashboardReader]:
        import psycopg

        # An HTTP read never owns a transaction already open on the primary.
        # Explicit transactional callers use the repository directly, not this lane.
        reusable = self._acquire()
        try:
            if self._reset_required:
                self._reset()
            yield self._reader
            if not reusable:
                self._reset()
        except BaseException as error:
            # Even a failed rollback cannot strand an open transaction for the next read.
            if not self._reset_required:
                with suppress(BaseException):
                    self._reset()
            if isinstance(error, psycopg.Error):
                raise ApiError(503, "DASHBOARD_UNAVAILABLE", "대시보드 조회 실패") from None
            raise
        finally:
            with self._condition:
                self._busy = False
                self._condition.notify()
