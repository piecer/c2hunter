"""Small lazy pool, private to one account database (never the domain repository)."""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from .auth_models import AuthError

Identity = tuple[int, int] | None


class AuthConnections:
    """Lease one handle per transaction. Retiring a generation never closes a borrower."""

    def __init__(self, capacity: int = 8) -> None:
        self._slots = threading.BoundedSemaphore(capacity)
        self._lock = threading.Lock()
        self._idle: list[Any] = []
        self._identity: Identity = None
        self._generation = 0

    def _take(self, identity: Identity) -> tuple[int, Any]:
        with self._lock:
            retired = []
            if self._identity != identity:
                self._identity = identity
                self._generation += 1
                retired, self._idle = self._idle, []
            generation = self._generation
            connection = self._idle.pop() if self._idle else None
        for old in retired:
            old.close()
        return generation, connection

    def _put(self, generation: int, connection: Any) -> None:
        with self._lock:
            if self._generation == generation and not getattr(connection, "closed", False):
                self._idle.append(connection)
                return
        connection.close()

    @contextmanager
    def lease(self, identity: Identity, connect: Callable[[], Any]) -> Iterator[Any]:
        if not self._slots.acquire(timeout=5):
            raise AuthError("SECURITY_UNAVAILABLE")
        try:
            generation, connection = self._take(identity)
            if connection is None or getattr(connection, "closed", False):
                connection = connect()
            clean = False
            try:
                try:
                    yield connection
                except BaseException:
                    connection.rollback()
                    clean = True
                    raise
                connection.commit()
                clean = True
            finally:
                if clean:
                    self._put(generation, connection)
                else:
                    # Never reuse after rollback failure or an uncertain commit.
                    connection.close()
        finally:
            self._slots.release()

    def close(self) -> None:
        """Release idle handles now; checked-out handles retire on return."""
        with self._lock:
            self._generation += 1
            retired, self._idle = self._idle, []
        for old in retired:
            old.close()
