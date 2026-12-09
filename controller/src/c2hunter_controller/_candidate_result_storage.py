"""Candidate-result storage borrowing the facade's existing resources.

Locks and explicit writer ownership remain in the facades. PostgreSQL query
preludes precede their borrowed shared cursor, exactly as in the public methods.
Copy/clock callbacks retain late facade-module lookups without reverse imports.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from datetime import datetime

    from .production import PostgresRepository
    from .repositories import MemoryRepository, SQLiteRepository


def memory_save_candidates(
    self: MemoryRepository,
    job_id: str,
    candidates: list[dict[str, Any]],
    *,
    copy_value: Callable[[Any], Any],
) -> None:
    if job_id not in self.jobs:
        raise ValueError("candidate parent job not found")
    self.candidates[job_id] = copy_value(candidates)


def memory_get_candidates(
    self: MemoryRepository, job_id: str, *, copy_value: Callable[[Any], Any]
) -> list[dict[str, Any]]:
    return copy_value(self.candidates.get(job_id, []))


def memory_get_candidate(
    self: MemoryRepository, candidate_id: str, *, copy_value: Callable[[Any], Any]
) -> tuple[str, dict[str, Any]] | None:
    for job_id, candidates in self.candidates.items():
        candidate = next((item for item in candidates if item.get("id") == candidate_id), None)
        if candidate is not None:
            return job_id, copy_value(candidate)
    return None


def memory_query_candidates(
    self: MemoryRepository,
    *,
    minimum_score: int = 0,
    severity: str | None = None,
    include_suppressed: bool = False,
    copy_value: Callable[[Any], Any],
) -> list[tuple[str, dict[str, Any]]]:
    return [
        (job_id, copy_value(candidate))
        for job_id, candidates in self.candidates.items()
        for candidate in candidates
        if int(candidate.get("score", 0)) >= minimum_score
        and (severity is None or candidate.get("severity") == severity)
        and (include_suppressed or not candidate.get("excluded", False))
    ]


def memory_query_candidate_page(
    self: MemoryRepository,
    *,
    minimum_score: int,
    severity: str | None,
    include_suppressed: bool,
    sort: str,
    page: int,
    page_size: int,
    copy_value: Callable[[Any], Any],
) -> tuple[list[tuple[str, dict[str, Any]]], int]:
    rows = self.query_candidates(
        minimum_score=minimum_score,
        severity=severity,
        include_suppressed=include_suppressed,
    )
    grouped: dict[str, tuple[str, dict[str, Any], int]] = {}
    for job_id, candidate in rows:
        candidate_id = str(candidate["id"])
        candidate_ip = str(candidate.get("candidate_ip") or "")
        group_key = candidate_ip or f"candidate:{candidate_id}"
        existing = grouped.get(group_key)
        occurrence_count = 1 if existing is None else existing[2] + 1
        if existing is None or (str(candidate.get("last_seen", "")), candidate_id) > (
            str(existing[1].get("last_seen", "")),
            str(existing[1]["id"]),
        ):
            grouped[group_key] = (job_id, candidate, occurrence_count)
        else:
            grouped[group_key] = (existing[0], existing[1], occurrence_count)
    rows = []
    for job_id, candidate, occurrence_count in grouped.values():
        projected = copy_value(candidate)
        if occurrence_count > 1:
            projected["occurrence_count"] = occurrence_count
            projected["duplicate_count"] = occurrence_count - 1
        rows.append((job_id, projected))
    descending = sort.startswith("-")
    field = sort.removeprefix("-")
    if field == "score":
        rows.sort(
            key=lambda row: (float(row[1].get(field, 0) or 0), str(row[1]["id"])),
            reverse=descending,
        )
    else:
        rows.sort(
            key=lambda row: (str(row[1].get(field, "")), str(row[1]["id"])), reverse=descending
        )
    start = (page - 1) * page_size
    return rows[start : start + page_size], len(rows)


def memory_query_candidate_refs(
    self: MemoryRepository, *, minimum_score: int, severity: str | None, include_suppressed: bool
) -> list[tuple[str, bool]]:
    return [
        (str(candidate["id"]), bool(candidate.get("excluded", False)))
        for _, candidate in self.query_candidates(
            minimum_score=minimum_score,
            severity=severity,
            include_suppressed=include_suppressed,
        )
    ]


def memory_list_candidate_sets(
    self: MemoryRepository, *, copy_value: Callable[[Any], Any]
) -> dict[str, list[dict[str, Any]]]:
    return copy_value(self.candidates)


def sqlite_save_candidates(
    self: SQLiteRepository, job_id: str, candidates: list[dict[str, Any]]
) -> None:
    try:
        self.connection.execute("BEGIN IMMEDIATE")
        if (
            self.connection.execute(
                "SELECT 1 FROM objects WHERE kind='job' AND id=?", (job_id,)
            ).fetchone()
            is None
        ):
            raise ValueError("candidate parent job not found")
        self.connection.execute("DELETE FROM candidate_records WHERE job_id=?", (job_id,))
        self.connection.executemany(
            "INSERT INTO candidate_records("
            "candidate_id,job_id,position,score,severity,excluded,data"
            ") VALUES(?,?,?,?,?,?,?)",
            [
                (
                    str(candidate["id"]),
                    job_id,
                    position,
                    int(candidate.get("score", 0)),
                    str(candidate.get("severity", "")),
                    int(bool(candidate.get("excluded", False))),
                    self._serialize(candidate),
                )
                for position, candidate in enumerate(candidates)
            ],
        )
        self.connection.commit()
    except Exception:
        self.connection.rollback()
        raise


def sqlite_get_candidates(self: SQLiteRepository, job_id: str) -> list[dict[str, Any]]:
    rows = self.connection.execute(
        "SELECT data FROM candidate_records WHERE job_id=? ORDER BY position", (job_id,)
    ).fetchall()
    return [json.loads(row[0]) for row in rows]


def sqlite_get_candidate(
    self: SQLiteRepository, candidate_id: str
) -> tuple[str, dict[str, Any]] | None:
    row = self.connection.execute(
        "SELECT job_id,data FROM candidate_records WHERE candidate_id=?", (candidate_id,)
    ).fetchone()
    return (str(row[0]), json.loads(row[1])) if row else None


def sqlite_query_candidates(
    self: SQLiteRepository,
    *,
    minimum_score: int = 0,
    severity: str | None = None,
    include_suppressed: bool = False,
) -> list[tuple[str, dict[str, Any]]]:
    clauses = ["CAST(json_extract(data,'$.score') AS INTEGER)>=?"]
    parameters: list[Any] = [minimum_score]
    if severity is not None:
        clauses.append("json_extract(data,'$.severity')=?")
        parameters.append(severity)
    if not include_suppressed:
        clauses.append("COALESCE(json_extract(data,'$.excluded'),0)=0")
    rows = self.connection.execute(
        "SELECT job_id,data FROM candidate_records WHERE "  # noqa: S608 -- clauses are code-owned and values are bound
        + " AND ".join(clauses),
        parameters,
    ).fetchall()
    return [(str(row[0]), json.loads(row[1])) for row in rows]


def sqlite_candidate_query_parts(
    minimum_score: int, severity: str | None, include_suppressed: bool
) -> tuple[list[str], list[Any]]:
    clauses = ["score>=?"]
    parameters: list[Any] = [minimum_score]
    if severity is not None:
        clauses.append("severity=?")
        parameters.append(severity)
    if not include_suppressed:
        clauses.append("excluded=0")
    return clauses, parameters


def sqlite_query_candidate_page(
    self: SQLiteRepository,
    *,
    minimum_score: int,
    severity: str | None,
    include_suppressed: bool,
    sort: str,
    page: int,
    page_size: int,
) -> tuple[list[tuple[str, dict[str, Any]]], int]:
    clauses, parameters = self._candidate_query_parts(minimum_score, severity, include_suppressed)
    field = sort.removeprefix("-")
    direction = "DESC" if sort.startswith("-") else "ASC"
    columns = {
        "score": "score",
        "severity": "severity",
        "candidate_ip": "json_extract(data,'$.candidate_ip')",
        "first_seen": "json_extract(data,'$.first_seen')",
        "last_seen": "json_extract(data,'$.last_seen')",
    }
    order_column = columns[field]
    where = " AND ".join(clauses)
    group_key = "COALESCE(NULLIF(json_extract(data,'$.candidate_ip'),''),candidate_id)"
    total = int(
        self.connection.execute(
            f"SELECT COUNT(DISTINCT {group_key}) FROM candidate_records WHERE {where}",  # noqa: S608 -- expressions are code-owned
            parameters,
        ).fetchone()[0]
    )
    rows = self.connection.execute(
        "WITH filtered AS ("  # noqa: S608 -- columns and clauses are code-owned
        f"SELECT job_id,candidate_id,score,severity,data,{group_key} AS group_key "
        f"FROM candidate_records WHERE {where}"
        "), ranked AS ("
        "SELECT job_id,candidate_id,score,severity,data,"
        "COUNT(*) OVER (PARTITION BY group_key) AS occurrence_count,"
        "ROW_NUMBER() OVER (PARTITION BY group_key "
        "ORDER BY COALESCE(json_extract(data,'$.last_seen'),'') DESC,"
        "candidate_id DESC) AS rank "
        "FROM filtered) "
        "SELECT job_id,data,occurrence_count FROM ranked WHERE rank=1 "
        f"ORDER BY {order_column} {direction},candidate_id ASC LIMIT ? OFFSET ?",
        [*parameters, page_size, (page - 1) * page_size],
    ).fetchall()
    result: list[tuple[str, dict[str, Any]]] = []
    for row in rows:
        candidate = json.loads(row[1])
        occurrence_count = int(row[2])
        if occurrence_count > 1:
            candidate["occurrence_count"] = occurrence_count
            candidate["duplicate_count"] = occurrence_count - 1
        result.append((str(row[0]), candidate))
    return result, total


def sqlite_query_candidate_refs(
    self: SQLiteRepository, *, minimum_score: int, severity: str | None, include_suppressed: bool
) -> list[tuple[str, bool]]:
    clauses, parameters = self._candidate_query_parts(minimum_score, severity, include_suppressed)
    rows = self.connection.execute(
        "SELECT candidate_id,excluded FROM candidate_records WHERE "  # noqa: S608 -- clauses are code-owned and values are bound
        + " AND ".join(clauses),
        parameters,
    ).fetchall()
    return [(str(row[0]), bool(row[1])) for row in rows]


def sqlite_list_candidate_sets(self: SQLiteRepository) -> dict[str, list[dict[str, Any]]]:
    rows = self.connection.execute(
        "SELECT job_id,data FROM candidate_records ORDER BY job_id,position"
    ).fetchall()
    result: dict[str, list[dict[str, Any]]] = {}
    for job_id, data in rows:
        result.setdefault(str(job_id), []).append(json.loads(data))
    return result


def postgres_save_candidates(
    self: PostgresRepository,
    job_id: str,
    candidates: list[dict[str, Any]],
    *,
    connection: Any,
    timestamp: Callable[[], datetime],
) -> None:
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT id FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
                (job_id,),
            )
            if cursor.fetchone() is None:
                raise ValueError("candidate parent job not found")
            cursor.execute("DELETE FROM candidate_records WHERE job_id=%s", (job_id,))
            cursor.executemany(
                "INSERT INTO candidate_records("
                "candidate_id,job_id,position,score,severity,excluded,data"
                ") VALUES(%s,%s,%s,%s,%s,%s,%s::jsonb)",
                [
                    (
                        str(candidate["id"]),
                        job_id,
                        position,
                        int(candidate.get("score", 0)),
                        str(candidate.get("severity", "")),
                        bool(candidate.get("excluded", False)),
                        self._json(candidate),
                    )
                    for position, candidate in enumerate(candidates)
                ],
            )
            cursor.execute(
                "INSERT INTO audit_events(kind,object_id,occurred_at,data) "
                "VALUES('candidates',%s,%s,%s::jsonb)",
                (job_id, timestamp(), self._json(candidates)),
            )
        connection.commit()
    except Exception:
        connection.rollback()
        raise


def postgres_get_candidates(
    self: PostgresRepository, job_id: str, *, cursor: Any
) -> list[dict[str, Any]]:
    cursor.execute(
        "SELECT data FROM candidate_records WHERE job_id=%s ORDER BY position", (job_id,)
    )
    rows = cursor.fetchall()
    return [row[0] if isinstance(row[0], dict) else json.loads(row[0]) for row in rows]


def postgres_get_candidate(
    self: PostgresRepository, candidate_id: str, *, cursor: Any
) -> tuple[str, dict[str, Any]] | None:
    cursor.execute(
        "SELECT job_id,data FROM candidate_records WHERE candidate_id=%s", (candidate_id,)
    )
    row = cursor.fetchone()
    if row is None:
        return None
    data = row[1] if isinstance(row[1], dict) else json.loads(row[1])
    return str(row[0]), data


def postgres_query_candidates(
    self: PostgresRepository,
    *,
    minimum_score: int = 0,
    severity: str | None = None,
    include_suppressed: bool = False,
) -> list[tuple[str, dict[str, Any]]]:
    clauses = ["score >= %s"]
    parameters: list[Any] = [minimum_score]
    if severity is not None:
        clauses.append("severity = %s")
        parameters.append(severity)
    if not include_suppressed:
        clauses.append("excluded = false")
    with self._shared_cursor() as cursor:
        cursor.execute(
            "SELECT job_id,data FROM candidate_records WHERE "  # noqa: S608 -- clauses are code-owned and values are bound
            + " AND ".join(clauses),
            parameters,
        )
        rows = cursor.fetchall()
        return [
            (str(row[0]), row[1] if isinstance(row[1], dict) else json.loads(row[1]))
            for row in rows
        ]


def postgres_candidate_query_parts(
    minimum_score: int, severity: str | None, include_suppressed: bool
) -> tuple[list[str], list[Any]]:
    clauses = ["score >= %s"]
    parameters: list[Any] = [minimum_score]
    if severity is not None:
        clauses.append("severity = %s")
        parameters.append(severity)
    if not include_suppressed:
        clauses.append("excluded = false")
    return clauses, parameters


def postgres_query_candidate_page(
    self: PostgresRepository,
    *,
    minimum_score: int,
    severity: str | None,
    include_suppressed: bool,
    sort: str,
    page: int,
    page_size: int,
    copy_value: Callable[[Any], Any],
) -> tuple[list[tuple[str, dict[str, Any]]], int]:
    clauses, parameters = self._candidate_query_parts(minimum_score, severity, include_suppressed)
    field = sort.removeprefix("-")
    direction = "DESC" if sort.startswith("-") else "ASC"
    columns = {
        "score": "score",
        "severity": "severity",
        "candidate_ip": "data->>'candidate_ip'",
        "first_seen": "data->>'first_seen'",
        "last_seen": "data->>'last_seen'",
    }
    order_column = columns[field]
    where = " AND ".join(clauses)
    group_key = "COALESCE(NULLIF(data->>'candidate_ip',''),candidate_id)"
    with self._shared_cursor() as cursor:
        cursor.execute(
            f"SELECT COUNT(DISTINCT {group_key}) FROM candidate_records WHERE {where}",  # noqa: S608 -- code-owned expressions
            parameters,
        )
        total_row = cursor.fetchone()
        page_query = (
            "WITH filtered AS ("  # noqa: S608 -- clauses and sort columns are code-owned
            f"SELECT job_id,candidate_id,score,severity,data,{group_key} AS group_key "
            f"FROM candidate_records WHERE {where}"
            "), ranked AS ("
            "SELECT job_id,candidate_id,score,severity,data,"
            "COUNT(*) OVER (PARTITION BY group_key) AS occurrence_count,"
            "ROW_NUMBER() OVER (PARTITION BY group_key "
            "ORDER BY COALESCE(data->>'last_seen','') DESC,candidate_id DESC) AS rank "
            "FROM filtered) "
            "SELECT job_id,data,occurrence_count FROM ranked WHERE rank=1 "
            f"ORDER BY {order_column} {direction},candidate_id ASC LIMIT %s OFFSET %s"
        )
        cursor.execute(
            page_query,
            [*parameters, page_size, (page - 1) * page_size],
        )
        rows = cursor.fetchall()
        total = int(total_row[0]) if total_row is not None else 0
        result: list[tuple[str, dict[str, Any]]] = []
        for row in rows:
            candidate = row[1] if isinstance(row[1], dict) else json.loads(row[1])
            candidate = copy_value(candidate)
            occurrence_count = int(row[2])
            if occurrence_count > 1:
                candidate["occurrence_count"] = occurrence_count
                candidate["duplicate_count"] = occurrence_count - 1
            result.append((str(row[0]), candidate))
        return result, total


def postgres_query_candidate_refs(
    self: PostgresRepository, *, minimum_score: int, severity: str | None, include_suppressed: bool
) -> list[tuple[str, bool]]:
    clauses, parameters = self._candidate_query_parts(minimum_score, severity, include_suppressed)
    with self._shared_cursor() as cursor:
        cursor.execute(
            "SELECT candidate_id,excluded FROM candidate_records WHERE "  # noqa: S608 -- code-owned clauses
            + " AND ".join(clauses),
            parameters,
        )
        rows = cursor.fetchall()
        return [(str(row[0]), bool(row[1])) for row in rows]


def postgres_list_candidate_sets(
    self: PostgresRepository, *, cursor: Any
) -> dict[str, list[dict[str, Any]]]:
    cursor.execute("SELECT job_id,data FROM candidate_records ORDER BY job_id,position")
    rows = cursor.fetchall()
    result: dict[str, list[dict[str, Any]]] = {}
    for job_id, data in rows:
        result.setdefault(str(job_id), []).append(
            data if isinstance(data, dict) else json.loads(data)
        )
    return result
