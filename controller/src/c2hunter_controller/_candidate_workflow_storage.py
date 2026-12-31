"""Candidate-workflow bodies borrowing repository state and transaction owners.

Backend differences, call-time facade hooks and materialization boundaries are
intentional. This module introduces no locks, connections or transaction policy.
"""

from __future__ import annotations

import json
from copy import deepcopy
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast

from ._postgres_session import can_project_json

if TYPE_CHECKING:
    from .production import PostgresRepository
    from .repositories import MemoryRepository, SQLiteRepository


def _valid_candidate_decision_record(decision: dict[str, Any]) -> bool:
    if not all(
        isinstance(decision.get(field), str) and bool(decision.get(field))
        for field in (
            "id",
            "candidate_id",
            "verdict",
            "confidence",
            "note",
            "created_by",
            "created_at",
        )
    ):
        return False
    try:
        created_at = datetime.fromisoformat(str(decision["created_at"]).replace("Z", "+00:00"))
    except ValueError:
        return False
    if created_at.utcoffset() is None:
        return False
    return decision.get("verdict") in {
        "CONFIRMED_C2",
        "FALSE_POSITIVE",
        "UNDER_REVIEW",
    } and decision.get("confidence") in {"CONFIRMED", "HIGH", "MEDIUM", "LOW"}


def _candidate_workflow_counts_from_records(
    candidate_ids: list[str],
    decisions: list[dict[str, Any]],
    actions: list[dict[str, Any]],
) -> dict[str, int]:
    latest_decisions: dict[str, dict[str, Any]] = {}
    valid_decisions = [
        decision for decision in decisions if _valid_candidate_decision_record(decision)
    ]
    for decision in sorted(valid_decisions, key=lambda item: str(item["created_at"])):
        latest_decisions[str(decision.get("candidate_id", ""))] = decision
    latest_actions: dict[str, dict[str, Any]] = {}
    for action in sorted(actions, key=lambda item: str(item.get("created_at", ""))):
        candidate_id = str(action.get("candidate_id", ""))
        current_decision = latest_decisions.get(candidate_id)
        if current_decision is not None and action.get("verdict_id") == current_decision.get("id"):
            latest_actions[candidate_id] = action
    counts = {
        "needs_review": 0,
        "in_review": 0,
        "action_required": 0,
        "action_in_progress": 0,
        "action_completed": 0,
        "false_positive": 0,
        "done": 0,
    }
    for candidate_id in candidate_ids:
        current_decision = latest_decisions.get(candidate_id)
        verdict = (
            str(current_decision.get("verdict")) if current_decision is not None else "UNREVIEWED"
        )
        if verdict == "UNDER_REVIEW":
            counts["in_review"] += 1
        elif verdict == "FALSE_POSITIVE":
            counts["false_positive"] += 1
            counts["done"] += 1
        elif verdict == "CONFIRMED_C2":
            status = str(latest_actions.get(candidate_id, {}).get("status", "PENDING"))
            if status == "IN_PROGRESS":
                counts["action_in_progress"] += 1
            elif status == "COMPLETED":
                counts["action_completed"] += 1
                counts["done"] += 1
            else:
                counts["action_required"] += 1
        else:
            counts["needs_review"] += 1
    return counts


def memory_candidate_workflow_counts(
    repository: MemoryRepository,
    *,
    minimum_score: int,
    severity: str | None,
    include_suppressed: bool,
) -> dict[str, int]:
    grouped: dict[str, dict[str, Any]] = {}
    for _, candidate in repository.query_candidates(
        minimum_score=minimum_score,
        severity=severity,
        include_suppressed=include_suppressed,
    ):
        candidate_id = str(candidate["id"])
        group_key = str(candidate.get("candidate_ip") or f"candidate:{candidate_id}")
        existing = grouped.get(group_key)
        if existing is None or (str(candidate.get("last_seen", "")), candidate_id) > (
            str(existing.get("last_seen", "")),
            str(existing["id"]),
        ):
            grouped[group_key] = candidate
    candidate_ids = [str(candidate["id"]) for candidate in grouped.values()]
    records = repository.list_candidate_workflow_records(candidate_ids)
    return _candidate_workflow_counts_from_records(
        candidate_ids,
        records["decisions"],
        records["actions"],
    )


def memory_update_candidate(
    repository: MemoryRepository, candidate_id: str, updates: dict[str, Any]
) -> dict[str, Any] | None:
    for job_id, candidates in repository.candidates.items():
        for i, candidate in enumerate(candidates):
            if candidate.get("id") == candidate_id:
                if job_id not in repository.jobs:
                    return None
                if ("id" in updates and updates["id"] != candidate_id) or (
                    "job_id" in updates and updates["job_id"] != job_id
                ):
                    raise ValueError("candidate identity is immutable")
                # Create updated candidate
                updated = deepcopy(candidate)
                updates_copy = deepcopy(updates)

                if "score_adjustment" in updates_copy:
                    old_score = updated.get("score", 0)
                    adj = updates_copy.pop("score_adjustment")
                    updated["score"] = max(0, min(100, old_score + adj))

                if "exclude_reason" in updates_copy:
                    updated["excluded"] = True
                    updated["exclude_reason"] = updates_copy.pop("exclude_reason")

                # Apply any other direct field updates
                for key, value in updates_copy.items():
                    if isinstance(updated.get(key), list) and isinstance(value, list):
                        updated[key] = value
                    elif isinstance(updated.get(key), dict) and isinstance(value, dict):
                        updated[key].update(value)
                    else:
                        updated[key] = deepcopy(value)

                # Update timestamp
                from datetime import UTC

                updated["updated_at"] = datetime.now(UTC).isoformat()

                repository.candidates[job_id][i] = updated
                return deepcopy(updated)
    return None


def memory_delete_candidate(repository: MemoryRepository, candidate_id: str) -> bool:
    for job_id, candidates in list(repository.candidates.items()):
        if job_id not in repository.jobs:
            continue
        original_len = len(candidates)
        repository.candidates[job_id] = [c for c in candidates if c.get("id") != candidate_id]
        if len(repository.candidates[job_id]) < original_len:
            return True
    return False


def memory_save_candidate_decision(
    repository: MemoryRepository, decision: dict[str, Any]
) -> dict[str, Any]:
    repository.candidate_decisions[decision["id"]] = deepcopy(decision)
    return deepcopy(decision)


def memory_list_candidate_decisions(
    repository: MemoryRepository, candidate_id: str | None = None
) -> list[dict[str, Any]]:
    values = repository.candidate_decisions.values()
    selected = [
        item for item in values if candidate_id is None or item["candidate_id"] == candidate_id
    ]
    return sorted(deepcopy(selected), key=lambda item: str(item["created_at"]))


def memory_save_candidate_action(
    repository: MemoryRepository, action: dict[str, Any]
) -> dict[str, Any]:
    repository.candidate_actions[action["id"]] = deepcopy(action)
    return deepcopy(action)


def memory_list_candidate_actions(
    repository: MemoryRepository, candidate_id: str | None = None
) -> list[dict[str, Any]]:
    values = repository.candidate_actions.values()
    selected = [
        item for item in values if candidate_id is None or item["candidate_id"] == candidate_id
    ]
    return sorted(deepcopy(selected), key=lambda item: str(item["created_at"]))


def memory_save_candidate_ti_lookup(
    repository: MemoryRepository, lookup: dict[str, Any]
) -> dict[str, Any]:
    repository.candidate_ti_lookups[lookup["id"]] = deepcopy(lookup)
    return deepcopy(lookup)


def memory_list_candidate_ti_lookups(
    repository: MemoryRepository, candidate_id: str | None = None
) -> list[dict[str, Any]]:
    selected = [
        deepcopy(item)
        for item in repository.candidate_ti_lookups.values()
        if candidate_id is None or item["candidate_id"] == candidate_id
    ]
    return selected


def memory_save_candidate_misp_action(
    repository: MemoryRepository, action: dict[str, Any]
) -> dict[str, Any]:
    repository.candidate_misp_actions[action["id"]] = deepcopy(action)
    return deepcopy(action)


def memory_claim_candidate_misp_action(
    repository: MemoryRepository, action: dict[str, Any]
) -> bool:
    if action["id"] in repository.candidate_misp_actions:
        return False
    repository.candidate_misp_actions[action["id"]] = deepcopy(action)
    return True


def memory_list_candidate_misp_actions(
    repository: MemoryRepository, candidate_id: str | None = None
) -> list[dict[str, Any]]:
    values = repository.candidate_misp_actions.values()
    selected = [
        item for item in values if candidate_id is None or item["candidate_id"] == candidate_id
    ]
    return sorted(deepcopy(selected), key=lambda item: str(item["created_at"]))


def memory_list_candidate_workflow_records(
    repository: MemoryRepository, candidate_ids: list[str]
) -> dict[str, list[dict[str, Any]]]:
    selected = set(candidate_ids)
    return {
        "decisions": [
            deepcopy(item)
            for item in repository.candidate_decisions.values()
            if item.get("candidate_id") in selected
        ],
        "actions": [
            deepcopy(item)
            for item in repository.candidate_actions.values()
            if item.get("candidate_id") in selected
        ],
        "lookups": [
            deepcopy(item)
            for item in repository.candidate_ti_lookups.values()
            if item.get("candidate_id") in selected
        ],
        "misp_actions": [
            deepcopy(item)
            for item in repository.candidate_misp_actions.values()
            if item.get("candidate_id") in selected
        ],
    }


def sqlite_candidate_workflow_counts(
    repository: SQLiteRepository,
    *,
    minimum_score: int,
    severity: str | None,
    include_suppressed: bool,
) -> dict[str, int]:
    clauses, parameters = repository._candidate_query_parts(
        minimum_score, severity, include_suppressed
    )
    where = " AND ".join(clauses)
    group_key = "COALESCE(NULLIF(json_extract(data,'$.candidate_ip'),''),candidate_id)"
    rows = repository.connection.execute(
        "WITH filtered AS ("  # noqa: S608 -- columns and clauses are code-owned
        f"SELECT candidate_id,data,{group_key} AS group_key "
        f"FROM candidate_records WHERE {where}"
        "), ranked AS ("
        "SELECT candidate_id,ROW_NUMBER() OVER (PARTITION BY group_key "
        "ORDER BY COALESCE(json_extract(data,'$.last_seen'),'') DESC,"
        "candidate_id DESC) AS rank FROM filtered) "
        "SELECT candidate_id FROM ranked WHERE rank=1",
        parameters,
    ).fetchall()
    candidate_ids = [str(row[0]) for row in rows]
    records = repository.list_candidate_workflow_records(candidate_ids)
    return _candidate_workflow_counts_from_records(
        candidate_ids,
        records["decisions"],
        records["actions"],
    )


def sqlite_list_candidate_decisions(
    repository: SQLiteRepository, candidate_id: str | None = None
) -> list[dict[str, Any]]:
    values = repository._list("candidate-decision")
    return [item for item in values if candidate_id is None or item["candidate_id"] == candidate_id]


def sqlite_list_candidate_actions(
    repository: SQLiteRepository, candidate_id: str | None = None
) -> list[dict[str, Any]]:
    values = repository._list("candidate-action")
    return [item for item in values if candidate_id is None or item["candidate_id"] == candidate_id]


def sqlite_list_candidate_ti_lookups(
    repository: SQLiteRepository, candidate_id: str | None = None
) -> list[dict[str, Any]]:
    values = repository._list("candidate-ti-lookup")
    return [item for item in values if candidate_id is None or item["candidate_id"] == candidate_id]


def sqlite_claim_candidate_misp_action(
    repository: SQLiteRepository, action: dict[str, Any]
) -> bool:
    with repository._sqlite_write():
        cursor = repository.connection.execute(
            "INSERT INTO objects(kind,id,data) VALUES('candidate-misp-action',?,?) "
            "ON CONFLICT(kind,id) DO NOTHING",
            (action["id"], repository._serialize(action)),
        )
    return cursor.rowcount > 0


def sqlite_list_candidate_misp_actions(
    repository: SQLiteRepository, candidate_id: str | None = None
) -> list[dict[str, Any]]:
    values = repository._list("candidate-misp-action")
    return [item for item in values if candidate_id is None or item["candidate_id"] == candidate_id]


def sqlite_list_candidate_workflow_records(
    repository: SQLiteRepository, candidate_ids: list[str]
) -> dict[str, list[dict[str, Any]]]:
    selected = list(dict.fromkeys(candidate_ids))
    records: dict[str, list[dict[str, Any]]] = {
        "decisions": [],
        "actions": [],
        "lookups": [],
        "misp_actions": [],
    }
    if not selected:
        return records
    placeholders = ",".join("?" for _ in selected)
    for kind, key in {
        "candidate-decision": "decisions",
        "candidate-action": "actions",
        "candidate-ti-lookup": "lookups",
        "candidate-misp-action": "misp_actions",
    }.items():
        rows = repository.connection.execute(
            "SELECT data FROM objects WHERE kind=? "  # noqa: S608 -- generated placeholders only
            f"AND json_extract(data,'$.candidate_id') IN ({placeholders})",
            [kind, *selected],
        ).fetchall()
        records[key] = [json.loads(row[0]) for row in rows]
    return records


def sqlite_update_candidate(
    repository: SQLiteRepository, candidate_id: str, updates: dict[str, Any]
) -> dict[str, Any] | None:
    repository.connection.execute("BEGIN IMMEDIATE")
    row = repository.connection.execute(
        "SELECT c.data,c.job_id FROM candidate_records c JOIN objects j "
        "ON j.kind='job' AND j.id=c.job_id WHERE c.candidate_id=?",
        (candidate_id,),
    ).fetchone()
    if row is None:
        return None
    if ("id" in updates and updates["id"] != candidate_id) or (
        "job_id" in updates and updates["job_id"] != row[1]
    ):
        raise ValueError("candidate identity is immutable")
    from datetime import UTC

    updated = json.loads(row[0])
    updates_copy = deepcopy(updates)
    if "score_adjustment" in updates_copy:
        old_score = updated.get("score", 0)
        adjustment = updates_copy.pop("score_adjustment")
        updated["score"] = max(0, min(100, old_score + adjustment))
    if "exclude_reason" in updates_copy:
        updated["excluded"] = True
        updated["exclude_reason"] = updates_copy.pop("exclude_reason")
    updated.update(deepcopy(updates_copy))
    updated["updated_at"] = datetime.now(UTC).isoformat()
    repository.connection.execute(
        "UPDATE candidate_records SET score=?,severity=?,excluded=?,data=? WHERE candidate_id=?",
        (
            int(updated.get("score", 0)),
            str(updated.get("severity", "")),
            int(bool(updated.get("excluded", False))),
            repository._serialize(updated),
            candidate_id,
        ),
    )
    return cast(dict[str, Any], deepcopy(updated))


def sqlite_delete_candidate(repository: SQLiteRepository, candidate_id: str) -> bool:
    repository.connection.execute("BEGIN IMMEDIATE")
    cursor = repository.connection.execute(
        "DELETE FROM candidate_records WHERE candidate_id=? AND EXISTS ("
        "SELECT 1 FROM objects WHERE kind='job' AND id=candidate_records.job_id)",
        (candidate_id,),
    )
    return cursor.rowcount > 0


def postgres_candidate_workflow_counts(
    repository: PostgresRepository,
    *,
    minimum_score: int,
    severity: str | None,
    include_suppressed: bool,
) -> dict[str, int]:
    clauses, parameters = repository._candidate_query_parts(
        minimum_score, severity, include_suppressed
    )
    where = " AND ".join(f"c.{clause}" for clause in clauses)
    query = f"""
            WITH selected AS (
              SELECT DISTINCT ON (group_key) candidate_id
              FROM (
                SELECT c.candidate_id,c.data,
                  COALESCE(NULLIF(c.data->>'candidate_ip',''),c.candidate_id) AS group_key
                FROM candidate_records c WHERE {where}
              ) filtered
              ORDER BY group_key,COALESCE(data->>'last_seen','') DESC,candidate_id DESC
            ), current_decision AS (
              SELECT DISTINCT ON (o.data->>'candidate_id')
                o.data->>'candidate_id' AS candidate_id,
                o.data->>'id' AS verdict_id,
                o.data->>'verdict' AS verdict
              FROM controller_objects o JOIN selected s
                ON s.candidate_id=o.data->>'candidate_id'
              WHERE o.kind='candidate-decision'
                AND o.data->>'verdict' IN ('CONFIRMED_C2','FALSE_POSITIVE','UNDER_REVIEW')
                AND o.data->>'confidence' IN ('CONFIRMED','HIGH','MEDIUM','LOW')
                AND COALESCE(o.data->>'id','')<>''
                AND COALESCE(o.data->>'candidate_id','')<>''
                AND COALESCE(o.data->>'note','')<>''
                AND COALESCE(o.data->>'created_by','')<>''
                AND o.data->>'created_at' ~
                  '^\\d{{4}}-\\d{{2}}-\\d{{2}}T\\d{{2}}:\\d{{2}}:\\d{{2}}.*(Z|[+-]\\d{{2}}:\\d{{2}})$'
              ORDER BY o.data->>'candidate_id',o.data->>'created_at' DESC
            ), current_action AS (
              SELECT DISTINCT ON (o.data->>'candidate_id')
                o.data->>'candidate_id' AS candidate_id,o.data->>'status' AS status
              FROM controller_objects o JOIN current_decision d
                ON d.candidate_id=o.data->>'candidate_id'
                AND d.verdict_id=o.data->>'verdict_id'
              WHERE o.kind='candidate-action'
              ORDER BY o.data->>'candidate_id',o.data->>'created_at' DESC
            )
            SELECT
              COUNT(*) FILTER (WHERE d.verdict IS NULL),
              COUNT(*) FILTER (WHERE d.verdict='UNDER_REVIEW'),
              COUNT(*) FILTER (WHERE d.verdict='CONFIRMED_C2'
                AND COALESCE(a.status,'PENDING') NOT IN ('IN_PROGRESS','COMPLETED')),
              COUNT(*) FILTER (WHERE d.verdict='CONFIRMED_C2' AND a.status='IN_PROGRESS'),
              COUNT(*) FILTER (WHERE d.verdict='CONFIRMED_C2' AND a.status='COMPLETED'),
              COUNT(*) FILTER (WHERE d.verdict='FALSE_POSITIVE'),
              COUNT(*) FILTER (WHERE d.verdict='FALSE_POSITIVE'
                OR (d.verdict='CONFIRMED_C2' AND a.status='COMPLETED'))
            FROM selected s
            LEFT JOIN current_decision d USING(candidate_id)
            LEFT JOIN current_action a USING(candidate_id)
        """  # noqa: S608 -- where is assembled from code-owned clauses
    with repository._shared_cursor() as cursor:
        cursor.execute(query, parameters)
        row = cursor.fetchone()
        values = row or (0, 0, 0, 0, 0, 0, 0)
        return dict(
            zip(
                (
                    "needs_review",
                    "in_review",
                    "action_required",
                    "action_in_progress",
                    "action_completed",
                    "false_positive",
                    "done",
                ),
                (int(value) for value in values),
                strict=True,
            )
        )


def _postgres_history(
    repository: PostgresRepository, kind: str, candidate_id: str | None
) -> list[dict[str, Any]]:
    listing = repository._list
    if (
        type(candidate_id) is str
        and candidate_id.isascii()
        and "\x00" not in candidate_id
        and listing == repository._stock_list
    ):
        # NULL includes missing keys and non-object legacy payloads. Decode
        # inside the transaction as in _list, but compare after it finishes:
        # ->> alone would also match e.g. the number 1 against the string "1".
        # Preserve driver errors even on unrelated records. Inspect numbers
        # down to 64 levels (640 is Python's minimum integer digit limit),
        # leaving deeper values to the original decoder rather than SQL.
        with repository._shared_cursor() as cursor:
            if can_project_json(cursor):
                cursor.execute(
                    "SELECT data FROM controller_objects WHERE kind=%s "
                    "AND (COALESCE(data->>'candidate_id'=%s,TRUE) "
                    "OR data @? '$.**{64}' "
                    "OR data @? 'strict $.**{1 to 64} ? (@ >= 1e640 || @ <= -1e640)') ORDER BY id",
                    (kind, candidate_id),
                )
            else:
                cursor.execute(
                    "SELECT data FROM controller_objects WHERE kind=%s ORDER BY id", (kind,)
                )
            rows = cursor.fetchall()
            values = [row[0] if isinstance(row[0], dict) else json.loads(row[0]) for row in rows]
    else:
        values = listing(kind)
    return [item for item in values if candidate_id is None or item["candidate_id"] == candidate_id]


def postgres_list_candidate_decisions(
    repository: PostgresRepository, candidate_id: str | None = None
) -> list[dict[str, Any]]:
    return _postgres_history(repository, "candidate-decision", candidate_id)


def postgres_list_candidate_actions(
    repository: PostgresRepository, candidate_id: str | None = None
) -> list[dict[str, Any]]:
    return _postgres_history(repository, "candidate-action", candidate_id)


def postgres_list_candidate_ti_lookups(
    repository: PostgresRepository, candidate_id: str | None = None
) -> list[dict[str, Any]]:
    return _postgres_history(repository, "candidate-ti-lookup", candidate_id)


def postgres_claim_candidate_misp_action(
    repository: PostgresRepository, connection: Any, action: dict[str, Any]
) -> bool:
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO controller_objects(kind,id,data) "
                "VALUES('candidate-misp-action',%s,%s::jsonb) "
                "ON CONFLICT(kind,id) DO NOTHING",
                (action["id"], repository._json(action)),
            )
            claimed = bool(cursor.rowcount > 0)
        connection.commit()
        return claimed
    except Exception:
        connection.rollback()
        raise


def postgres_list_candidate_misp_actions(
    repository: PostgresRepository, candidate_id: str | None = None
) -> list[dict[str, Any]]:
    return _postgres_history(repository, "candidate-misp-action", candidate_id)


def postgres_list_candidate_workflow_records(
    repository: PostgresRepository, candidate_ids: list[str]
) -> dict[str, list[dict[str, Any]]]:
    records: dict[str, list[dict[str, Any]]] = {
        "decisions": [],
        "actions": [],
        "lookups": [],
        "misp_actions": [],
    }
    selected = list(dict.fromkeys(candidate_ids))
    if not selected:
        return records
    kinds = {
        "candidate-decision": "decisions",
        "candidate-action": "actions",
        "candidate-ti-lookup": "lookups",
        "candidate-misp-action": "misp_actions",
    }
    with repository._shared_cursor() as cursor:
        cursor.execute(
            "SELECT kind,data FROM controller_objects "
            "WHERE kind=ANY(%s) AND data->>'candidate_id'=ANY(%s)",
            (list(kinds), selected),
        )
        rows = cursor.fetchall()
        for kind, value in rows:
            records[kinds[str(kind)]].append(
                value if isinstance(value, dict) else json.loads(value)
            )
        return records


def postgres_update_candidate(
    repository: PostgresRepository, connection: Any, candidate_id: str, updates: dict[str, Any]
) -> dict[str, Any] | None:
    try:
        with connection.cursor() as cursor:
            row = repository._lock_candidate_parent_first(cursor, candidate_id)
            if row is None:
                connection.commit()
                return None
            if ("id" in updates and updates["id"] != candidate_id) or (
                "job_id" in updates and updates["job_id"] != row[0]
            ):
                raise ValueError("candidate identity is immutable")
            value = row[1]
            updated = value if isinstance(value, dict) else json.loads(value)
            updated = deepcopy(updated)
            updates_copy = deepcopy(updates)
            if "score_adjustment" in updates_copy:
                adjustment = updates_copy.pop("score_adjustment")
                updated["score"] = max(0, min(100, int(updated.get("score", 0)) + int(adjustment)))
            if "exclude_reason" in updates_copy:
                updated["excluded"] = True
                updated["exclude_reason"] = updates_copy.pop("exclude_reason")
            updated.update(updates_copy)
            updated["updated_at"] = datetime.now(UTC).isoformat()
            cursor.execute(
                "UPDATE candidate_records SET "
                "score=%s,severity=%s,excluded=%s,data=%s::jsonb "
                "WHERE candidate_id=%s",
                (
                    int(updated.get("score", 0)),
                    str(updated.get("severity", "")),
                    bool(updated.get("excluded", False)),
                    repository._json(updated),
                    candidate_id,
                ),
            )
        connection.commit()
        return deepcopy(updated)
    except Exception:
        connection.rollback()
        raise


def postgres_delete_candidate(
    repository: PostgresRepository, connection: Any, candidate_id: str
) -> bool:
    try:
        with connection.cursor() as cursor:
            if repository._lock_candidate_parent_first(cursor, candidate_id) is None:
                connection.commit()
                return False
            cursor.execute(
                "DELETE FROM candidate_records WHERE candidate_id=%s RETURNING candidate_id",
                (candidate_id,),
            )
            deleted = cursor.fetchone() is not None
        connection.commit()
        return deleted
    except Exception:
        connection.rollback()
        raise


def postgres_lock_candidate_parent_first(cursor: Any, candidate_id: str) -> tuple[str, Any] | None:
    cursor.execute("SELECT job_id FROM candidate_records WHERE candidate_id=%s", (candidate_id,))
    owner = cursor.fetchone()
    if owner is None:
        return None
    job_id = str(owner[0])
    cursor.execute(
        "SELECT id FROM controller_objects WHERE kind='job' AND id=%s FOR UPDATE",
        (job_id,),
    )
    if cursor.fetchone() is None:
        return None
    cursor.execute(
        "SELECT job_id,data FROM candidate_records WHERE candidate_id=%s FOR UPDATE",
        (candidate_id,),
    )
    row = cursor.fetchone()
    if row is None or str(row[0]) != job_id:
        return None
    return job_id, row[1]
