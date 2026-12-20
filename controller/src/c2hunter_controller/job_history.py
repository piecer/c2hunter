"""Page selection for analysis history. The public default and details are unchanged."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from typing import Any, TypeGuard, cast

from .api_errors import ApiError
from .api_pagination import _page
from .observation_publication import candidate_fields, is_policy_trace
from .pcap_attack_guidance_schema import project_job_guidance, validate_job_guidance

Row = dict[str, Any]
_SORTS = {"created_at", "updated_at", "name", "status", "source_type"}
_FIELDS = (
    "id",
    "name",
    "description",
    "status",
    "source_type",
    "mode",
    "start_time",
    "end_time",
    "created_at",
    "packet_count",
    "flow_count",
    "candidate_count",
    "warnings",
    "pcap_attack_guidance_summary",
)
_SUMMARY = ("verdict", "coverage_complete", "truncated", "counts_are_lower_bounds")


def _pick(value: Any, fields: tuple[str, ...]) -> Row:
    return {k: value[k] for k in fields if k in value} if isinstance(value, dict) else {}


def _public_report(value: Any) -> TypeGuard[Row]:
    # Picking warnings or counts first would destroy the private report's shape.
    return isinstance(value, dict) and not is_policy_trace(value)


def _history_fields(job: Row) -> Row:
    row = _pick(job, _FIELDS)
    if is_policy_trace(job):
        row.pop("warnings", None)
    return row


def history_row(job: Row) -> Row:
    """Allowlist only values read by the history table, including warning qualifiers."""
    row = _history_fields(job)
    sensors = job.get("sensor_ids")
    row["sensor_count"] = len(sensors) if isinstance(sensors, list | tuple | str) else 0
    if _public_report(job.get("candidate_selection")):
        row["candidate_selection"] = _pick(
            job["candidate_selection"],
            ("limit", "eligible_count", "selected_count", "omitted_count", "truncated"),
        )
    if "source" in job:
        row["source"] = _pick(job["source"], ("filename", "size_bytes"))
    if "analysis" in job:
        row["analysis"] = _pick(job["analysis"], ("module",))
    network = job.get("network_anomaly")
    if _public_report(network):
        report = _pick(network, ("warnings",))
        if _public_report(network.get("summary")):
            report["summary"] = _pick(network["summary"], (*_SUMMARY, "issue_count"))
        row["network_anomaly"] = report
    if _public_report(job.get("ddos_attack_summary")):
        row["ddos_attack_summary"] = _pick(
            job["ddos_attack_summary"], (*_SUMMARY, "finding_count", "confidence")
        )
    return candidate_fields(row, reject=False)


@dataclass(frozen=True)
class HistoryQuery:
    page: int
    page_size: int
    status: str | None
    source_type: str | None
    search: str | None
    sort: str
    history: bool

    @property
    def field(self) -> str:
        field = self.sort.removeprefix("-")
        if field not in _SORTS:
            raise ApiError(422, "INVALID_SORT", "허용되지 않은 정렬 필드")
        return field

    def select(self, jobs: Iterable[Row]) -> Row:
        items = list(jobs)
        if self.status:
            items = [item for item in items if item["status"] == self.status]
        if self.source_type:
            items = [item for item in items if item.get("source_type") == self.source_type]
        if self.search:
            normalized = self.search.casefold()
            items = [
                item
                for item in items
                if normalized in str(item.get("name", "")).casefold()
                or normalized in str(item.get("description", "")).casefold()
            ]
        field = self.field
        items.sort(key=lambda item: str(item.get(field, "")), reverse=self.sort.startswith("-"))
        return _page(items, self.page, self.page_size)


def memory_page(jobs: dict[str, Row], query: HistoryQuery) -> Row:
    # Validate before filtering, including a malformed guide outside this page.
    for job in jobs.values():
        if "pcap_attack_guidance" in job:
            validate_job_guidance(job)
    page = query.select(jobs.values())
    page["items"] = [_memory_item(item, query.history) for item in page["items"]]
    return page


def _item(item: Row, history: bool) -> Row:
    projected = project_job_guidance(item, compact=True)
    return history_row(projected) if history else projected


def _memory_item(item: Row, history: bool) -> Row:
    projected = _item(item, history)
    projected.pop("flow_records", None)
    projected.pop("payload_signatures", None)
    return deepcopy(projected)


def _decode(data: Any) -> Row:
    return data if isinstance(data, dict) else cast(Row, json.loads(data))


def _legacy(cursor: Any, query: HistoryQuery) -> Row:
    cursor.execute("SELECT data FROM controller_objects WHERE kind='job' ORDER BY id")
    jobs = [_decode(row[0]) for row in cursor.fetchall()]
    page = query.select(project_job_guidance(job, compact=True) for job in jobs)
    if query.history:
        page["items"] = [history_row(job) for job in page["items"]]
    return page


def _statement(query: HistoryQuery) -> str:
    # No caller text is interpolated: field is allowlisted, all values bound.
    direction = "DESC" if query.sort.startswith("-") else "ASC"
    status = "data->>'status' = %s" if query.status else "TRUE"
    source = "data->>'source_type' = %s" if query.source_type else "TRUE"
    return f"""WITH matching AS MATERIALIZED (  -- keys only; never sort full reports
        SELECT id, COALESCE(data->>'{query.field}', '') COLLATE "C" AS value
        FROM controller_objects WHERE kind='job' AND {status} AND {source}
    ), selected AS (
        SELECT * FROM matching ORDER BY value {direction}, id LIMIT %s OFFSET %s
    )
    SELECT totals.n, j.data FROM (SELECT COUNT(*) AS n FROM matching) totals
    LEFT JOIN selected s ON TRUE
    LEFT JOIN controller_objects j ON j.kind='job' AND j.id=s.id
    ORDER BY s.value {direction}, s.id"""  # noqa: S608 -- closed fragments above


def _selected(cursor: Any, query: HistoryQuery) -> Row:
    offset = min((query.page - 1) * query.page_size, 2**63 - 1)
    parameters = [v for v in [query.status, query.source_type] if v]
    cursor.execute(_statement(query), (*parameters, query.page_size, offset))
    rows = cursor.fetchall()
    return {
        "items": [_item(_decode(data), query.history) for _, data in rows if data is not None],
        "page": query.page,
        "page_size": query.page_size,
        "total": rows[0][0],
    }


# Non-text ordering, Unicode casefold and legacy key shapes use the exact Python
# comparison. Transfer just the relevant keys, then fetch the selected IDs.
_KEY_FIELDS = ("name", "description", "status", "source_type", "created_at", "updated_at")


def postgres_job_fields(cursor: Any, fields: tuple[str, ...]) -> Iterator[tuple[str, Row]]:
    # Read each potentially TOASTed report once, not once per value and
    # presence flag. Missing keys remain absent; JSON null stays explicit.
    cursor.execute(
        """SELECT id, (SELECT jsonb_object_agg(key,value) FROM jsonb_each(data)
                       WHERE key=ANY(%s)) FROM controller_objects WHERE kind='job' ORDER BY id""",
        (list(fields),),
    )
    for key, projection in cursor:
        yield key, projection or {}


def sqlite_projection(fields: tuple[str, ...]) -> str:
    # CASE is lazy: a large outlier must not impose JSON1 work on small rows.
    # Array-heavy reports benefit from projection; a single long string does
    # not. The '[' check is a cost hint, never a decision about JSON validity.
    # Use the original decoder for BLOBs and ambiguous keys (JSON1 takes the
    # first duplicate), and validate full guidance even outside the page.
    paths = ",".join(f"'$.{field}'" for field in fields)
    flags = ",".join(f"json_type(data,'$.{field}') IS NOT NULL" for field in fields)
    names = ",".join(f"'{field}'" for field in fields)
    return f"""CASE
        WHEN length(CAST(data AS BLOB))<=4096 OR typeof(data)!='text' THEN data
        WHEN NOT instr(CAST(data AS BLOB),CAST('[' AS BLOB)) THEN data
        WHEN NOT json_valid(data) OR instr(CAST(data AS BLOB),CAST('\\u0000' AS BLOB)) THEN data
        WHEN json_type(data)!='object' THEN data
        WHEN EXISTS(SELECT 1 FROM json_each(src.data) j
            WHERE j.key IN ({names},'pcap_attack_guidance') GROUP BY j.key
            HAVING j.key='pcap_attack_guidance' OR COUNT(*)>1
                OR json_type(src.data,'$.'||j.key) IS NULL) THEN data
        ELSE json_array(json_extract(data,{paths}),{flags}) END"""  # noqa: S608 -- constant fields


def unpack_projection(fields: tuple[str, ...], record: list[Any]) -> Row:
    # Multi-path extraction preserves JSON types; flags distinguish null from absent.
    values, *flags = record
    return {k: v for k, v, present in zip(fields, values, flags, strict=True) if present}


class _JobKey(dict[str, Any]):
    """Partial selector; only these rows need a second read after pagination."""


def sqlite_jobs(cursor: sqlite3.Cursor, fields: tuple[str, ...], *, page: bool) -> list[Row]:
    projection = sqlite_projection(fields)
    cursor.execute(
        f"SELECT rowid,{projection} FROM objects src WHERE kind='job' ORDER BY rowid"  # noqa: S608 -- constant fields
    )
    decode = json.JSONDecoder().decode
    jobs = []
    # Keep an occasional already-decoded scalar outlier for page reuse, but
    # never let an inventory of large legacy records pin all their payloads.
    spare = 128 * 1024 if page else 0
    for rowid, raw in cursor:
        item = decode(raw) if isinstance(raw, str) else json.loads(raw)
        if isinstance(item, dict):
            if "pcap_attack_guidance" in item:
                validate_job_guidance(item)
            if len(raw) <= 4096:
                jobs.append(item)
                continue
            if len(raw) <= spare:
                spare -= len(raw)
                jobs.append(item)
                continue
            item = _pick(item, fields)
        else:
            item = unpack_projection(fields, item)
        jobs.append(_JobKey(item, id=rowid) if page else item)
    return jobs


def _key_page(cursor: Any, postgres: bool, query: HistoryQuery) -> Row:
    if postgres:
        records = postgres_job_fields(cursor, _KEY_FIELDS)
        result = query.select(_JobKey(item, id=key) for key, item in records)
    else:
        result = query.select(sqlite_jobs(cursor, _KEY_FIELDS, page=True))
    ids = [item["id"] for item in result["items"] if isinstance(item, _JobKey)]
    selected = _fetch_jobs(cursor, postgres, ids) if ids else {}
    result["items"] = [
        _item(selected[item["id"]] if isinstance(item, _JobKey) else item, query.history)
        for item in result["items"]
    ]
    return result


def _fetch_jobs(cursor: Any, postgres: bool, ids: list[Any]) -> dict[Any, Row]:
    if postgres:
        cursor.execute(
            "SELECT id,data FROM controller_objects WHERE kind='job' AND id=ANY(%s)", (ids,)
        )
    else:
        # Physical keys come exclusively from the job scan in this snapshot.
        # Avoid a second scan of the entire (kind, id) index.
        marks = ",".join("?" for _ in ids)
        cursor.execute(
            f"SELECT rowid,data FROM objects WHERE rowid IN ({marks})",  # noqa: S608 -- placeholders only
            ids,
        )
    return {key: _decode(data) for key, data in cursor}


def _needs_python(query: HistoryQuery) -> bool:
    return bool(query.search or any("\x00" in (s or "") for s in (query.status, query.source_type)))


@contextmanager
def sqlite_snapshot(connection: sqlite3.Connection) -> Iterator[sqlite3.Cursor]:
    # One snapshot across the shape/guide guard and page read; never finish a borrowed write.
    owned = not connection.in_transaction
    if owned:
        connection.execute("BEGIN")
    try:
        cursor = connection.cursor()
        try:
            yield cursor
        finally:
            cursor.close()
    finally:
        if owned:
            connection.execute("ROLLBACK")


def postgres_snapshot(cursor: Any) -> bool:
    from psycopg.pq import TransactionStatus

    connection = cursor.connection
    if connection.autocommit or connection.info.transaction_status != TransactionStatus.IDLE:
        return False
    cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
    return True


def validate_postgres_guides(cursor: Any) -> None:
    # Malformed guidance must fail even outside the page or dashboard top five.
    cursor.execute(
        "SELECT data FROM controller_objects WHERE kind='job' "
        "AND data ? 'pcap_attack_guidance' ORDER BY id"
    )
    for (data,) in cursor:
        validate_job_guidance(_decode(data))


def sqlite_page(connection: sqlite3.Connection, query: HistoryQuery) -> Row:
    with sqlite_snapshot(connection) as cursor:
        return _key_page(cursor, False, query)


def postgres_page(cursor: Any, query: HistoryQuery) -> Row:
    if not postgres_snapshot(cursor):
        return _legacy(cursor, query)
    validate_postgres_guides(cursor)
    if _needs_python(query) or query.sort.removeprefix("-") not in _SORTS:
        return _key_page(cursor, True, query)
    cursor.execute(
        "SELECT 1 FROM controller_objects WHERE kind='job' AND ("
        "coalesce(jsonb_typeof(data->%s::text),'string')!='string' OR "
        "(%s AND coalesce(jsonb_typeof(data->'status'),'missing') NOT IN ('null','string')) OR "
        "(%s AND coalesce(jsonb_typeof(data->'source_type'),'string') "
        "NOT IN ('null','string'))) LIMIT 1",
        (query.field, bool(query.status), bool(query.source_type)),
    )
    if cursor.fetchone():
        return _key_page(cursor, True, query)
    return _selected(cursor, query)
