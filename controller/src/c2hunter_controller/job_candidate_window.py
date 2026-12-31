"""Read selection fields, then hydrate selected PostgreSQL job candidates in one snapshot."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from functools import partial
from typing import Any

from ._postgres_session import can_project_json
from .job_history import postgres_snapshot

Row = dict[str, Any]
_KEYS = (
    "id",
    "score",
    "excluded",
    "severity",
    "candidate_ip",
    "first_seen",
    "last_seen",
    "flow_count",
    "packet_count",
    "byte_count",
)
_EMBEDDED = frozenset({"current_verdict", "current_action", "threat_intelligence"})


@dataclass(frozen=True)
class CandidateWindow:
    rows: list[Row]
    originals: dict[str, Row]
    fetch: Callable[[list[str]], dict[str, Row]]


# A list is a fully materialized fallback in storage order. None means no
# projection was started (borrowed transaction or rejected plan).
WindowResult = CandidateWindow | list[Row] | None
OpenWindow = Callable[[str], AbstractContextManager[WindowResult]]


def _fetch(cursor: Any, job_id: str, keys: list[str]) -> dict[str, Row]:
    if not keys:
        return {}
    cursor.execute(
        "SELECT candidate_id,data FROM candidate_records WHERE job_id=%s AND candidate_id=ANY(%s)",
        (job_id, keys),
    )
    return dict(cursor.fetchall())


def _ordinary(row: Row) -> bool:
    # An IP-keyed root can be redacted to identity fields. Embedded workflows
    # and non-scalar filter inputs need the complete public projection too.
    return (
        _EMBEDDED.isdisjoint(row)
        and not any("." in key or ":" in key for key in row)
        and not any(isinstance(row.get(key), dict | list) for key in _KEYS)
    )


def _prefer_window(cursor: Any, job_id: str, size: int) -> bool:
    # The sample chooses a plan, never the result. Dense workflows need full
    # redaction anyway; only pay for two reads if most rows look deferrable.
    cursor.execute(
        """SELECT octet_length(sample.data::text)<=%s AND NOT EXISTS (
                SELECT 1 FROM controller_objects
                WHERE kind IN ('candidate-decision','candidate-action',
                               'candidate-ti-lookup','candidate-misp-action')
                  AND data->>'candidate_id'=sample.candidate_id)
            FROM (SELECT data,candidate_id FROM candidate_records
                  WHERE job_id=%s ORDER BY position LIMIT 16) AS sample""",
        (size, job_id),
    )
    sample = cursor.fetchall()
    return len(sample) == 16 and sum(1 for (small,) in sample if small) >= 12


def _restore_rows(
    records: list[tuple[str, bool, Any]], fetch: Callable[[list[str]], dict[str, Row]]
) -> list[Row]:
    restored = fetch([key for key, compact, _ in records if compact])
    values = (restored[key] if compact else row for key, compact, row in records)
    return [value if isinstance(value, dict) else json.loads(value) for value in values]


def _materialize(cursor: Any, job_id: str) -> CandidateWindow | list[Row]:
    fetch = partial(_fetch, cursor, job_id)
    # Complete native decoding before the legacy Python conversions, just as
    # get_candidates() does. Never key damaged rows by their embedded ID.
    records = cursor.fetchall()
    if any(not isinstance(row, dict) or row.get("id") != key for key, _, row in records):
        return _restore_rows(records, fetch)

    originals = {key: row for key, compact, row in records if not compact}
    legacy = [key for key, compact, row in records if compact and not _ordinary(row)]
    originals.update(fetch(legacy))
    return CandidateWindow([row for _, _, row in records], originals, fetch)


def postgres_window(cursor: Any, job_id: str) -> WindowResult:
    if not can_project_json(cursor) or not postgres_snapshot(cursor):
        return None
    # Each nesting level costs at least two bytes. Bound the *original* JSON,
    # not its projection, so skipping an array cannot hide a driver decode error.
    # Keep outliers inline instead of making one large row reload the whole job.
    size = min(1536, sys.get_int_max_str_digits() or 1536, 2 * (sys.getrecursionlimit() - 256))
    if not _prefer_window(cursor, job_id, size):
        return None
    cursor.execute(
        """SELECT candidate_id,compact,CASE WHEN compact THEN
                 data - ARRAY['evidence','traffic_buckets','traffic_series','adjustments']
                 ELSE data END
            FROM (SELECT candidate_id,position,data,
                    jsonb_typeof(data)='object' AND octet_length(data::text)<=%s AS compact
                  FROM candidate_records WHERE job_id=%s OFFSET 0) AS source
            ORDER BY position""",
        (size, job_id),
    )
    return _materialize(cursor, job_id)
