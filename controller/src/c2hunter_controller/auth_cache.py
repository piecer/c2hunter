"""Single-entry caches for store metadata, never for credentials or principals."""

from __future__ import annotations

from collections.abc import Callable
from threading import Lock
from time import monotonic

from .auth_connections import Identity

type Snapshot = tuple[int, float]


class MetadataCache[T]:
    def __init__(self, ttl: float) -> None:
        self._ttl = ttl
        self._lock = Lock()
        self._refresh = Lock()
        self._entry: tuple[Identity, float, T] | None = None
        self._generation = 0

    def invalidate(self) -> None:
        with self._lock:
            self._entry = None
            self._generation += 1

    def snapshot(self) -> Snapshot:
        """Capture invalidation epoch and deadline before opening a database snapshot."""
        with self._lock:
            return self._generation, monotonic() + self._ttl

    def get(self, identity: Identity, load: Callable[[], T], snapshot: Snapshot | None = None) -> T:
        with self._lock:
            entry = self._entry
            if entry is not None and identity == entry[0] and monotonic() < entry[1]:
                return entry[2]
        # Only cold readers of this one value wait. Invalidation does not require
        # this lock, and unrelated sessions/metadata have independent lanes.
        with self._refresh:
            return self._resolve(identity, load, snapshot or self.snapshot())

    def _resolve(self, identity: Identity, load: Callable[[], T], snapshot: Snapshot) -> T:
        # A policy reader may already hold an older database snapshot. Never let
        # that read repopulate the cache after a successful update or shutdown.
        generation, deadline = snapshot
        with self._lock:
            entry = self._entry
            if entry is not None and identity == entry[0] and monotonic() < entry[1]:
                return entry[2]
        value = load()
        with self._lock:
            if self._generation == generation and monotonic() < deadline:
                self._entry = (identity, deadline, value)
                self._generation += 1
        return value
