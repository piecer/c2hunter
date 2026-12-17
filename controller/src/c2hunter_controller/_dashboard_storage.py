"""Dashboard reads under the caller's repository lock, without loading all evidence."""

from __future__ import annotations

import json
from collections.abc import Iterator
from copy import deepcopy
from datetime import datetime
from typing import TYPE_CHECKING, Any

from .candidate_read import _candidate_workflow_index_from_records
from .dashboard_read import CandidateRow, Row, dashboard_data
from .job_history import (
    postgres_job_fields,
    postgres_snapshot,
    sqlite_jobs,
    sqlite_projection,
    sqlite_snapshot,
    unpack_projection,
    validate_postgres_guides,
)
from .pcap_attack_guidance_schema import validate_job_guidance

if TYPE_CHECKING:
    from .production import PostgresRepository
    from .repositories import MemoryRepository, SQLiteRepository

_JOB_FIELDS = (
    "id",
    "status",
    "created_at",
    "completed_at",
    "name",
    "candidate_count",
    "packet_count",
    "flow_count",
    "error",
)
_CANDIDATE_FIELDS = (
    "id",
    "excluded",
    "candidate_kind",
    "severity",
    "first_seen",
    "last_seen",
    "current_verdict",
    "current_action",
    "flow_count",
    "packet_count",
    "byte_count",
)


def _workflow(repo: MemoryRepository | SQLiteRepository | PostgresRepository) -> dict[str, Row]:
    # Only verdicts and their matching actions participate in dashboard status.
    return _candidate_workflow_index_from_records(
        {
            "decisions": repo.list_candidate_decisions(None),
            "actions": repo.list_candidate_actions(None),
            "lookups": [],
            "misp_actions": [],
        }
    )


def memory_dashboard(repo: MemoryRepository, now: datetime) -> Row:
    jobs = []
    for job in repo.jobs.values():
        validate_job_guidance(job)
        jobs.append({k: job[k] for k in _JOB_FIELDS if k in job})
    rows = (
        (job_id, "", candidate)
        for job_id, candidates in repo.candidates.items()
        for candidate in candidates
    )
    return deepcopy(
        dashboard_data(jobs, rows, _workflow(repo), now, lambda top: [r for _, _, r in top])
    )


def _candidates(cursor: Any, postgres: bool) -> Iterator[CandidateRow]:
    if postgres:
        # Detoast just once even for evidence-heavy candidates.
        cursor.execute(
            """SELECT job_id,candidate_id,
            (SELECT jsonb_object_agg(key,value) FROM jsonb_each(data) WHERE key=ANY(%s))
            FROM candidate_records ORDER BY job_id,position""",
            (list(_CANDIDATE_FIELDS),),
        )
        for job_id, key, item in cursor:
            yield job_id, key, item or {}
        return
    projection = sqlite_projection(_CANDIDATE_FIELDS)
    cursor.execute(
        f"SELECT job_id,candidate_id,{projection} "  # noqa: S608 -- constant fields
        "FROM candidate_records src ORDER BY job_id,position"
    )
    decode = json.JSONDecoder().decode
    for job_id, key, data in cursor:
        item = decode(data) if isinstance(data, str) else json.loads(data)
        if isinstance(item, list):
            item = unpack_projection(_CANDIDATE_FIELDS, item)
        yield job_id, key, item


def _fetch(cursor: Any, postgres: bool, top: list[CandidateRow]) -> list[Row]:
    if not top:
        return []
    keys = [key for _, key, _ in top]
    if postgres:
        cursor.execute(
            "SELECT candidate_id,data FROM candidate_records WHERE candidate_id=ANY(%s)", (keys,)
        )
    else:
        marks = ",".join("?" for _ in keys)
        cursor.execute(
            f"SELECT candidate_id,data FROM candidate_records WHERE candidate_id IN ({marks})",  # noqa: S608 -- placeholders only
            keys,
        )
    items = {key: data if isinstance(data, dict) else json.loads(data) for key, data in cursor}
    return [items[key] for key in keys]


def _sql_dashboard(
    repo: SQLiteRepository | PostgresRepository, cursor: Any, postgres: bool, now: datetime
) -> Row:
    if postgres:
        validate_postgres_guides(cursor)
        jobs = [item for _, item in postgres_job_fields(cursor, _JOB_FIELDS)]
    else:
        jobs = sqlite_jobs(cursor, _JOB_FIELDS, page=False)
    return dashboard_data(
        jobs,
        _candidates(cursor, postgres),
        _workflow(repo),
        now,
        lambda top: _fetch(cursor, postgres, top),
    )


def sqlite_dashboard(repo: SQLiteRepository, now: datetime) -> Row:
    with sqlite_snapshot(repo.connection) as cursor:
        return _sql_dashboard(repo, cursor, False, now)


def postgres_dashboard(repo: PostgresRepository, cursor: Any, now: datetime) -> Row:
    if not postgres_snapshot(cursor):
        # Do not alter a caller-owned transaction or risk mismatched winners in
        # READ COMMITTED mode. Keep the single original candidate read in this case.
        jobs = repo.list_jobs()
        workflow = _workflow(repo)
        rows = (
            (key, "", row) for key, values in repo.list_candidate_sets().items() for row in values
        )
        return dashboard_data(jobs, rows, workflow, now, lambda top: [r for _, _, r in top])
    return _sql_dashboard(repo, cursor, True, now)
