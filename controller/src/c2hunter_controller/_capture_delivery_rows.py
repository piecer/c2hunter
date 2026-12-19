"""Job-scoped private rows. Only the outer operation owns the repository transaction."""

from __future__ import annotations

import heapq
import json
import threading
from collections.abc import Iterator
from contextlib import closing, contextmanager
from typing import Any, Protocol

from .repository_backend import backend_kind

PAGE_SIZE = 128
SlotPage = list[tuple[str, dict[str, Any]]]


def delivery_kind(job_id: str) -> str:
    return "capture-delivery-v1/" + job_id


class DeliveryOwner(Protocol):
    _lock: threading.RLock


class DeliveryRows(Protocol):
    job: dict[str, Any] | None

    def sensor(self, sensor_id: str) -> dict[str, Any] | None: ...
    def get(self, key: str) -> dict[str, Any] | None: ...
    def put(self, key: str, value: dict[str, Any]) -> None: ...
    def page(self, after: str, upper: str) -> SlotPage: ...


class _MemoryRows:
    def __init__(self, repo: Any, job_id: str) -> None:
        self.job: dict[str, Any] | None = repo.jobs.get(job_id)
        self.sensors: dict[str, dict[str, Any]] = repo.sensors
        self.rows: dict[str, dict[str, Any]] = repo._capture_delivery.get(job_id, {})
        self.pending: dict[str, dict[str, Any]] = {}

    def sensor(self, sensor_id: str) -> dict[str, Any] | None:
        return self.sensors.get(sensor_id)

    def get(self, key: str) -> dict[str, Any] | None:
        return self.pending.get(key, self.rows.get(key))

    def put(self, key: str, value: dict[str, Any]) -> None:
        self.pending[key] = value

    def page(self, after: str, upper: str) -> SlotPage:
        # The volatile adapter has no ordered index. Bound the working set, not
        # the number of keys examined; do not sort/copy the whole job ledger.
        keys = heapq.nsmallest(PAGE_SIZE, (key for key in self.rows if after < key <= upper))
        return [(key, self.rows[key]) for key in keys]


class _SQLRows:
    def __init__(self, cursor: Any, job_id: str, *, postgres: bool) -> None:
        self.cursor = cursor
        self.postgres = postgres
        self.kind = delivery_kind(job_id)
        # Serialize every mutation on the existing job row, before reading the ledger.
        self.job = self._read("job", job_id)

    def _read(self, kind: str, key: str) -> dict[str, Any] | None:
        self.cursor.execute(
            "SELECT data FROM controller_objects WHERE kind=%s AND id=%s FOR UPDATE"
            if self.postgres
            else "SELECT data FROM objects WHERE kind=? AND id=?",
            (kind, key),
        )
        row = self.cursor.fetchone()
        if row is None:
            return None
        value = row[0] if self.postgres else json.loads(row[0])
        if not isinstance(value, dict):
            raise ValueError("invalid stored delivery object")
        return value

    def sensor(self, sensor_id: str) -> dict[str, Any] | None:
        return self._read("sensor", sensor_id)

    def get(self, key: str) -> dict[str, Any] | None:
        return self._read(self.kind, key)

    def page(self, after: str, upper: str) -> SlotPage:
        self.cursor.execute(
            'SELECT id,data FROM controller_objects WHERE kind=%s AND id COLLATE "C">%s '
            'AND id COLLATE "C"<=%s ORDER BY id COLLATE "C" LIMIT %s'
            if self.postgres
            else "SELECT id,data FROM objects WHERE kind=? AND id>? AND id<=? ORDER BY id LIMIT ?",
            (self.kind, after, upper, PAGE_SIZE),
        )
        return [
            (key, value if self.postgres else json.loads(value))
            for key, value in self.cursor.fetchall()
        ]

    def put(self, key: str, value: dict[str, Any]) -> None:
        self.cursor.execute(
            "INSERT INTO controller_objects(kind,id,data) VALUES(%s,%s,%s::jsonb) "
            "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data"
            if self.postgres
            else "INSERT INTO objects(kind,id,data) VALUES(?,?,?) "
            "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
            (self.kind, key, json.dumps(value, allow_nan=False, separators=(",", ":"))),
        )
        if self.cursor.rowcount != 1:
            raise OSError("delivery write not confirmed")


@contextmanager
def transaction(repo: Any, job_id: str) -> Iterator[DeliveryRows]:
    backend = backend_kind(repo)
    with repo._lock:
        if backend == "memory":
            rows = _MemoryRows(repo, job_id)
            yield rows
            if rows.pending:
                rows.rows.update(rows.pending)
                repo._capture_delivery[job_id] = rows.rows
        elif backend == "sqlite":
            db = repo.connection
            if db.in_transaction or db.autocommit is True:
                raise RuntimeError("delivery requires an idle repository connection")
            with db, closing(db.cursor()) as cursor:
                db.execute("BEGIN IMMEDIATE")
                yield _SQLRows(cursor, job_id, postgres=False)
        elif backend == "postgres":
            from psycopg.pq import TransactionStatus

            db = repo.connection
            if db.autocommit or db.info.transaction_status != TransactionStatus.IDLE:
                raise RuntimeError("delivery requires an idle repository connection")
            with db.transaction(), db.cursor() as cursor:
                cursor.execute("SET LOCAL lock_timeout='5s'")
                yield _SQLRows(cursor, job_id, postgres=True)
        else:
            raise TypeError("unsupported delivery repository")
