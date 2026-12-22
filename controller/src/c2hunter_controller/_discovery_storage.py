"""Job-bound offline manual reviews; no policy evaluation or generic job loaders."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Iterator
from contextlib import closing, contextmanager
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from . import historical_baseline as baseline
from . import historical_read as history
from .repository_backend import backend_kind


class ReviewError(ValueError):
    def __init__(self, code: str) -> None:
        allowed = {"NOT_FOUND", "UNAVAILABLE", "CONFLICT", "LIMIT", "INVALID"}
        self.code = code if code in allowed else "INVALID"
        super().__init__(self.code)


_JOB_ID = re.compile(r"[^\x00-\x1f\x7f-\x9f\ud800-\udfff]{1,200}")
_KIND = "c2-manual-review-v1"
_PAYLOAD_BYTES = 262144
# Two images (initial read and recheck) leave 16 MiB for scratch and publication.
_IMAGE_BYTES = 24 * 1024 * 1024
_RECORD_BYTES = 4 * ((_PAYLOAD_BYTES + 2) // 3) + 160
_READ_CODES = {
    "BASELINE_SOURCE_NOT_FOUND": "NOT_FOUND",
    "BASELINE_SOURCE_CHANGED": "CONFLICT",
    "BASELINE_SOURCE_LIMIT": "LIMIT",
    "BASELINE_CANDIDATE_LIMIT": "LIMIT",
    "BASELINE_STORAGE_UNAVAILABLE": "UNAVAILABLE",
    "BASELINE_BUSY": "UNAVAILABLE",
}


@dataclass(frozen=True, slots=True)
class ReviewSource:
    acquired: history._Acquired
    binding: str
    saved: bytes | None


def _check_size(source: history._Acquired) -> None:
    history._ImageBudget(_IMAGE_BYTES).charge((source.metadata, source.flows, source.candidates))


def _binding(source: history._Acquired) -> str:
    # One framed JSON value; keep both the row order and the actual candidate positions.
    digest = hashlib.sha256()
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    for part in encoder.iterencode((source.metadata, source.flows, source.candidates)):
        digest.update(part.encode())
    return digest.hexdigest()


class _InlineBudget(baseline._OriginalBudget):
    """A native candidate can contain nested tuples and aware evidence times."""

    def visit(self, item: object, depth: int = 0) -> None:
        if type(item) is datetime:
            if item.utcoffset() is None:
                raise ValueError("BASELINE_SOURCE_INVALID")
            item = item.isoformat()
        super().visit(item, depth)


def _inline_candidates(
    rows: list[dict[str, Any]], review: history._ImageBudget
) -> list[tuple[int, dict[str, Any]]]:
    if type(rows) is not list or len(rows) > history.CANDIDATE_COUNT:
        raise history.HistoricalReadError("BASELINE_CANDIDATE_LIMIT")
    budget = _InlineBudget(history.CANDIDATE_BYTES, frozen=None)
    admission = history._RowAdmission(candidates=True)
    result: list[tuple[int, dict[str, Any]]] = []
    try:
        for position, row in enumerate(rows):
            if type(row) is not dict:
                raise history.HistoricalReadError()
            budget.max_bytes = min(history.CANDIDATE_BYTES, budget.size + history.ROW_BYTES)
            budget.visit(row, 1)
            # Only materialize a metered row. Do not change the shared job or
            # weaken JSON-only acquisition for any other historical reader.
            value = json.loads(json.dumps(row, default=datetime.isoformat))
            admission.admit(value)
            history._retain(result, (position, value), review)
    except history.HistoricalReadError:
        raise
    except (TypeError, ValueError, OverflowError) as exc:
        if exc.args == ("BASELINE_SOURCE_LIMIT",):
            raise history.HistoricalReadError("BASELINE_CANDIDATE_LIMIT") from None
        raise history.HistoricalReadError() from None
    return result


def _detach(source: history._Acquired) -> history._Acquired:
    # Bound deepcopy's memo to one row and charge the actual copied containers:
    # list capacity may differ even though the borrowed values already fit.
    budget = history._ImageBudget(_IMAGE_BYTES)
    budget.charge(([], [], source.candidates))  # Candidates are already detached.
    metadata: list[dict[str, Any]] = []
    flows: list[dict[str, Any]] = []
    for row in source.metadata:
        history._retain(metadata, deepcopy(row), budget)
    for row in source.flows:
        history._retain(flows, deepcopy(row), budget)
    return history._Acquired(metadata, flows, source.candidates)


def _pack(binding: str, payload: bytes) -> str:
    digest = hashlib.sha256(payload).hexdigest()
    data = base64.b64encode(payload).decode("ascii")
    return json.dumps({"review": f"{binding}:{digest}:{data}"})


def _unpack(raw: str, binding: str) -> bytes:
    if type(raw) is not str:
        raise ReviewError("INVALID")
    if len(raw) > _RECORD_BYTES or (not raw.isascii() and len(raw.encode()) > _RECORD_BYTES):
        raise ReviewError("LIMIT")
    # Only our single-field ASCII frame (including the jsonb text rendering) is valid.
    # Avoid parsing arbitrary nested JSON from a corrupt row.
    match = re.fullmatch(r'\{"review": "([0-9a-f]{64}):([0-9a-f]{64}):([A-Za-z0-9+/]+=*)"\}', raw)
    if not match:
        raise ReviewError("INVALID")
    original, digest, data = match.groups()
    try:
        payload = base64.b64decode(data, validate=True)
    except ValueError:
        raise ReviewError("INVALID") from None
    _validate(original, payload)
    if hashlib.sha256(payload).hexdigest() != digest or base64.b64encode(payload).decode() != data:
        raise ReviewError("INVALID")
    if binding != original:
        raise ReviewError("CONFLICT")
    return payload


@dataclass(frozen=True, slots=True)
class _Rows:
    job_id: str
    db: Any
    kind: str

    def _load(self) -> str | None:
        if self.kind == "memory":
            records: dict[str, str] = self.db._manual_reviews
            if self.job_id not in records:
                return None
            raw = records[self.job_id]
            if type(raw) is not str:
                raise ReviewError("INVALID")
            return raw
        self.db.execute(
            "SELECT CASE WHEN octet_length(data::text)<=%s THEN data::text END "
            "FROM controller_objects WHERE kind=%s AND id=%s"
            if self.kind == "postgres"
            else "SELECT CASE WHEN length(CAST(data AS BLOB))<=? THEN data END "
            "FROM objects WHERE kind=? AND id=?",
            (_RECORD_BYTES, _KIND, self.job_id),
        )
        row = self.db.fetchone()
        if row is None:
            return None
        if row[0] is None:
            raise ReviewError("LIMIT")
        value: str = row[0]
        return value

    def insert(self, raw: str) -> None:
        if self.kind == "memory":
            self.db._manual_reviews[self.job_id] = raw
            return
        self.db.execute(
            "INSERT INTO controller_objects(kind,id,data) VALUES(%s,%s,%s::jsonb)"
            if self.kind == "postgres"
            else "INSERT INTO objects(kind,id,data) VALUES(?,?,?)",
            (_KIND, self.job_id, raw),
        )
        if self.db.rowcount != 1:
            raise ReviewError("UNAVAILABLE")

    def current(self, *, detach: bool = False) -> ReviewSource:
        review = history._ImageBudget(_IMAGE_BYTES)
        try:
            review.charge(([], [], []))  # Root and empty lanes; account for growth as we go.
            if self.kind == "memory":
                source = history._memory_acquire(
                    self.db.jobs,
                    self.db.candidates,
                    self.job_id,
                    "COMPARISON",
                    review=review,
                    inline=lambda rows: _inline_candidates(rows, review),
                )
                if detach:
                    source = _detach(source)
            elif self.kind == "postgres":
                source = history._postgres_acquire(
                    self.db, self.job_id, "COMPARISON", review=review
                )
            else:
                source = history._sqlite_acquire(
                    self.db.connection, self.job_id, "COMPARISON", review=review
                )
            _check_size(source)
        except history.HistoricalReadError as exc:
            if self._load() is not None:
                raise ReviewError("CONFLICT") from None
            raise ReviewError(_READ_CODES.get(exc.code, "INVALID")) from None
        binding = _binding(source)
        saved = self._load()
        payload = None if saved is None else _unpack(saved, binding)
        if source.metadata[0]["status"] != "COMPLETED":
            raise ReviewError("INVALID")
        return ReviewSource(source, binding, payload)


@contextmanager
def _locked(repo: Any, job_id: str, *, write: bool) -> Iterator[_Rows]:
    if type(job_id) is not str or not _JOB_ID.fullmatch(job_id):
        raise ReviewError("INVALID")
    kind = backend_kind(repo)
    if kind is None:
        raise ReviewError("UNAVAILABLE")
    try:
        with repo._lock:
            if kind == "memory":
                yield _Rows(job_id, repo, kind)
            elif kind == "postgres":
                from psycopg.pq import TransactionStatus

                db = repo.connection
                if db.autocommit or db.info.transaction_status != TransactionStatus.IDLE:
                    raise ReviewError("UNAVAILABLE")
                with db.transaction(), db.cursor() as cursor:
                    cursor.execute("SET LOCAL lock_timeout='5s'")
                    yield _Rows(job_id, cursor, kind)
            else:
                db = repo.connection
                if db.in_transaction or db.autocommit is True:
                    raise ReviewError("UNAVAILABLE")
                with db, closing(db.cursor()) as cursor:
                    cursor.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                    yield _Rows(job_id, cursor, kind)
    except ReviewError:
        raise
    except Exception:
        # Driver diagnostics can contain job data. Translate only after transaction exit.
        raise ReviewError("UNAVAILABLE") from None


def read_review(repo: Any, job_id: str) -> ReviewSource:
    with _locked(repo, job_id, write=False) as rows:
        return rows.current(detach=True)


def _validate(binding: str, payload: bytes) -> None:
    if type(binding) is not str or not re.fullmatch("[0-9a-f]{64}", binding):
        raise ReviewError("INVALID")
    if type(payload) is not bytes or not payload:
        raise ReviewError("INVALID")
    if len(payload) > _PAYLOAD_BYTES:
        raise ReviewError("LIMIT")


def publish_review(repo: Any, job_id: str, *, binding: str, payload: bytes) -> bytes:
    _validate(binding, payload)
    with _locked(repo, job_id, write=True) as rows:
        current = rows.current()
        if binding != current.binding:
            raise ReviewError("CONFLICT")
        if current.saved is None:
            rows.insert(_pack(binding, payload))
        elif current.saved != payload:
            raise ReviewError("CONFLICT")
        return payload
