from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, cast

import pytest
from psycopg.pq import TransactionStatus as TS
from test_pcap_posting_index_postgres import _ScriptedRepository, _TransactionState

from c2hunter_controller.pcap_export_queue import (
    ExportPrincipalLimitError,
    ExportQueueFullError,
    ExportQueueStorageError,
    ExportSourceChangedError,
)
from c2hunter_controller.production import MinioBlobStore, PostgresRepository
from c2hunter_controller.repositories import ArtifactStorageError
from tests.postgres_initialization_fixtures import isolate_historical_migration


@dataclass
class Step:
    sql: str
    rows: list[Any] | None = None
    rowcount: int = 1
    error: Exception | None = None


class MatrixCursor:
    def __init__(self, connection: MatrixConnection) -> None:
        self.connection = connection
        self.rows: list[Any] = []
        self.rowcount = 0

    def __enter__(self) -> MatrixCursor:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def execute(self, query: str, params: Any = None) -> None:
        with self.connection._statement():
            self._execute(query, params)

    def _execute(self, query: str, params: Any) -> None:
        self.connection.calls.append((query, params))
        assert self.connection.steps, f"unexpected SQL: {query}"
        step = self.connection.steps.pop(0)
        assert step.sql in " ".join(query.split()), query
        if step.error is not None:
            raise step.error
        self.rows = list(step.rows or [])
        self.rowcount = step.rowcount

    def fetchone(self) -> Any:
        return self.rows.pop(0) if self.rows else None

    def fetchall(self) -> list[Any]:
        rows, self.rows = self.rows, []
        return rows


class MatrixConnection(_TransactionState):
    def __init__(
        self, *steps: Step, fail_commit: bool = False, fail_rollback: bool = False
    ) -> None:
        super().__init__()
        self.steps = list(steps)
        self.calls: list[tuple[str, Any]] = []
        self.commits = 0
        self.rollbacks = 0
        self.closed = False
        self.autocommit = False
        self.fail_commit = fail_commit
        self.fail_rollback = fail_rollback

    def cursor(self) -> MatrixCursor:
        return MatrixCursor(self)

    def commit(self) -> None:
        self.commits += 1
        if self.fail_commit:
            raise RuntimeError("private commit outage")
        self.info.transaction_status = TS.IDLE

    def rollback(self) -> None:
        self.rollbacks += 1
        if self.fail_rollback:
            raise RuntimeError("private rollback outage")
        self.info.transaction_status = TS.IDLE

    def close(self) -> None:
        self.closed = True


def repository(
    connection: MatrixConnection, deleted: list[str] | None = None
) -> PostgresRepository:
    removed = deleted if deleted is not None else []
    result = _ScriptedRepository(
        "postgresql://matrix.invalid/controller",
        cast(MinioBlobStore, SimpleNamespace(delete=removed.append)),
    )
    result._connection = connection
    return result


def job(
    export_id: str = "export-1", *, key: str | None = "key", fingerprint: str = "fp"
) -> dict[str, Any]:
    now = datetime(2026, 8, 24, tzinfo=UTC).isoformat()
    return {
        "id": export_id,
        "principal_scope": "analyst",
        "idempotency_key": key,
        "request_fingerprint": fingerprint,
        "coalesce_fingerprint": fingerprint,
        "job_id": "analysis-1",
        "source_job_id": "source-1",
        "source_generation": "a" * 64,
        "status": "QUEUED",
        "attempt": 0,
        "max_attempts": 3,
        "queued_at": now,
        "next_attempt_at": now,
        "progress": {"phase": "QUEUED", "percent": 0},
    }


def row(value: dict[str, Any]) -> tuple[str]:
    return (json.dumps(value),)


def test_postgres_migration_creates_durable_queue_and_indexes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connection = MatrixConnection(
        Step("CREATE TABLE IF NOT EXISTS controller_objects"),
        Step("ORDER BY id FOR UPDATE"),
        Step("INSERT INTO job_flow_records"),
        Step("INSERT INTO candidate_records"),
        Step("DELETE FROM job_candidates AS legacy"),
        Step("CREATE TABLE IF NOT EXISTS baseline_catalog"),
    )
    commits_after_calls: list[int] = []
    commit = connection.commit

    def record_commit() -> None:
        commits_after_calls.append(len(connection.calls))
        commit()

    monkeypatch.setattr(connection, "commit", record_commit)
    repo = PostgresRepository(
        "postgresql://matrix.invalid/controller", cast(MinioBlobStore, SimpleNamespace())
    )
    monkeypatch.setattr("psycopg.connect", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(repo, "_ensure_candidate_query_indexes", lambda _connection: None)
    historical_calls = isolate_historical_migration(monkeypatch, repo, connection)

    repo._initialize_schema(connection)
    assert historical_calls == [connection]
    migration = connection.calls[0][0]
    assert "CREATE TABLE IF NOT EXISTS pcap_export_jobs" in migration
    assert "pcap_export_jobs_principal_idempotency" in migration
    assert "pcap_export_jobs_reusable_coalesce" in migration
    assert "pcap_export_jobs_claim" in migration
    # Independent contract: do not derive the expectation from the schema producer.
    expected_baseline = """
        CREATE TABLE IF NOT EXISTS baseline_catalog(id INTEGER PRIMARY KEY CHECK(id=1));
        INSERT INTO baseline_catalog(id) VALUES(1) ON CONFLICT(id) DO NOTHING;
        CREATE TABLE IF NOT EXISTS baseline_scopes(
          scope_id TEXT PRIMARY KEY, config_json TEXT NOT NULL,
          config_byte_size INTEGER NOT NULL CHECK(config_byte_size BETWEEN 1 AND 65536),
          config_content_sha256 TEXT NOT NULL, config_sha256 TEXT NOT NULL,
          created_by TEXT NOT NULL, created_at TEXT NOT NULL,
          control_revision BIGINT NOT NULL CHECK(control_revision>=0),
          frozen INTEGER NOT NULL CHECK(frozen IN (0,1)),
          state TEXT NOT NULL CHECK(state IN ('EMPTY','HAS_REFERENCE','REVOKED','RETIRED')),
          accepted_event_end TEXT, active_generation_id TEXT, previous_generation_id TEXT,
          CHECK(octet_length(config_json) BETWEEN 1 AND 65536 )
        );
        CREATE TABLE IF NOT EXISTS baseline_generations(
          scope_id TEXT NOT NULL REFERENCES baseline_scopes(scope_id), generation_id TEXT NOT NULL,
          publication_revision BIGINT NOT NULL CHECK(publication_revision>=1),
          document_json TEXT NOT NULL, content_sha256 TEXT NOT NULL,
          byte_size INTEGER NOT NULL CHECK(byte_size BETWEEN 1 AND 2097152),
          PRIMARY KEY(scope_id,generation_id), UNIQUE(scope_id,publication_revision),
          CHECK(octet_length(document_json) BETWEEN 1 AND 2097152 )
        );
        CREATE TABLE IF NOT EXISTS baseline_operations(
          scope_id TEXT NOT NULL REFERENCES baseline_scopes(scope_id),
          revision BIGINT NOT NULL CHECK(revision>=1),
          idempotency_key TEXT NOT NULL, request_sha256 TEXT NOT NULL,
          operation_id TEXT NOT NULL UNIQUE, receipt_json TEXT NOT NULL,
          receipt_sha256 TEXT NOT NULL,
          receipt_byte_size INTEGER NOT NULL CHECK(receipt_byte_size BETWEEN 1 AND 4096),
          PRIMARY KEY(scope_id,revision), UNIQUE(scope_id,idempotency_key),
          CHECK(octet_length(receipt_json) BETWEEN 1 AND 4096 )
        );
    """
    baseline, params = connection.calls[5]
    assert " ".join(baseline.split()) == " ".join(expected_baseline.split())
    assert params is None
    assert connection.steps == []
    # Bootstrap DDL releases table locks before ordered job migration begins;
    # baseline DDL follows legacy candidates and precedes the final commit.
    assert commits_after_calls == [1, 6]
    assert connection.commits == 2


def test_postgres_enqueue_replay_conflict_and_coalesce_precede_full_capacity() -> None:
    original = job()
    replay_connection = MatrixConnection(
        Step("pg_advisory_xact_lock"),
        Step("idempotency_key=%s FOR UPDATE", [row(original)]),
    )
    replay, created = repository(replay_connection).enqueue_pcap_export_job(
        job("replay"), capacity=0, per_principal_limit=0
    )
    assert replay["id"] == "export-1" and created is False

    conflict_connection = MatrixConnection(
        Step("pg_advisory_xact_lock"),
        Step("idempotency_key=%s FOR UPDATE", [row(original)]),
    )
    with pytest.raises(ValueError, match="idempotency_conflict"):
        repository(conflict_connection).enqueue_pcap_export_job(
            job("conflict", fingerprint="different"), capacity=0, per_principal_limit=0
        )
    assert conflict_connection.rollbacks == 1

    coalesce_connection = MatrixConnection(
        Step("pg_advisory_xact_lock"),
        Step("idempotency_key=%s FOR UPDATE"),
        Step("coalesce_fingerprint=%s", [row(original)]),
    )
    coalesced, created = repository(coalesce_connection).enqueue_pcap_export_job(
        job("coalesce"), capacity=0, per_principal_limit=0
    )
    assert coalesced["id"] == "export-1" and created is False


@pytest.mark.parametrize(
    ("counts", "capacity", "principal_limit", "error"),
    [
        ((2, 0), 2, 2, ExportQueueFullError),
        ((1, 1), 2, 1, ExportPrincipalLimitError),
    ],
)
def test_postgres_enqueue_applies_global_and_principal_caps(
    counts: tuple[int, int], capacity: int, principal_limit: int, error: type[Exception]
) -> None:
    connection = MatrixConnection(
        Step("pg_advisory_xact_lock"),
        Step("coalesce_fingerprint=%s"),
        Step("SELECT COUNT(*)", [counts]),
    )
    with pytest.raises(error):
        repository(connection).enqueue_pcap_export_job(
            job(key=None), capacity=capacity, per_principal_limit=principal_limit
        )
    assert connection.rollbacks == 1


def test_postgres_enqueue_serializes_admission_without_locking_aggregate() -> None:
    connection = MatrixConnection(
        Step("pg_advisory_xact_lock"),
        Step("coalesce_fingerprint=%s"),
        Step("SELECT COUNT(*)", [(0, 0)]),
        Step("INSERT INTO pcap_export_jobs", rowcount=1),
    )
    stored, created = repository(connection).enqueue_pcap_export_job(
        job(key=None), capacity=1, per_principal_limit=1
    )
    assert created is True and stored["id"] == "export-1"
    assert "FOR UPDATE" not in connection.calls[2][0]


def test_postgres_enqueue_revalidates_and_locks_source_before_insert() -> None:
    source = {"id": "analysis-1", "status": "COMPLETED"}
    generation_document = {
        "source_job_id": "analysis-1",
        "provenance_job_ids": ["analysis-1"],
        "source_manifest": [],
        "source_total_bytes": None,
        "source_packet_count": None,
    }
    generation = hashlib.sha256(
        json.dumps(generation_document, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    queued = {
        **job(key=None),
        "source_job_id": "analysis-1",
        "source_generation": generation,
        "source_manifest": [],
        "canonical_request": {"job_id": "analysis-1"},
        "effective_limits": {},
        "status": "RUNNING",
        "attempt": 1,
        "lease_token": "sync:export-1",
        "lease_expires_at": "2026-08-24T00:30:00+00:00",
    }
    connection = MatrixConnection(
        Step("pg_advisory_xact_lock"),
        Step("coalesce_fingerprint=%s"),
        Step("SELECT COUNT(*)", [(0, 0)]),
        Step("kind='job' AND id=%s FOR UPDATE", [row(source)]),
        Step("kind='sensor_pcap'", []),
        Step("INSERT INTO pcap_export_jobs", rowcount=1),
    )

    stored, created = repository(connection).enqueue_pcap_export_job(
        queued, capacity=1, per_principal_limit=1
    )

    assert created is True and stored["source_generation"] == generation
    assert "FOR UPDATE" in connection.calls[3][0]
    insert_sql, insert_params = connection.calls[5]
    assert "lease_token,lease_expires_at" in insert_sql
    assert insert_params[9] == 1
    assert insert_params[10:12] == (
        "sync:export-1",
        "2026-08-24T00:30:00+00:00",
    )

    deleted_connection = MatrixConnection(
        Step("pg_advisory_xact_lock"),
        Step("coalesce_fingerprint=%s"),
        Step("SELECT COUNT(*)", [(0, 0)]),
        Step("kind='job' AND id=%s FOR UPDATE", []),
    )
    with pytest.raises(ExportSourceChangedError):
        repository(deleted_connection).enqueue_pcap_export_job(
            queued, capacity=1, per_principal_limit=1
        )
    assert deleted_connection.rollbacks == 1


def test_postgres_claim_uses_skip_locked_and_attempt_token_cas_updates() -> None:
    queued = job()
    claim_connection = MatrixConnection(
        Step("FOR UPDATE SKIP LOCKED LIMIT 1", [(queued["id"], json.dumps(queued))]),
        Step("WHERE export_id=%s AND status='QUEUED'", rowcount=1),
    )
    claimed = repository(claim_connection).claim_pcap_export_job(
        now=datetime(2026, 8, 24, tzinfo=UTC), lease_seconds=120
    )
    assert claimed is not None and claimed["status"] == "RUNNING" and claimed["attempt"] == 1
    assert isinstance(claimed["lease_token"], str) and claimed["lease_token"]

    running = dict(claimed)
    progress_connection = MatrixConnection(
        Step("WHERE export_id=%s FOR UPDATE", [row(running)]),
        Step("AND attempt=%s AND lease_token=%s", rowcount=1),
    )
    assert repository(progress_connection).progress_pcap_export_job(
        queued["id"],
        attempt=1,
        lease_token=claimed["lease_token"],
        progress={"percent": 140, "scanned_packet_count": 7, "unbounded": 99},
    )
    saved = json.loads(progress_connection.calls[1][1][6])
    assert saved["progress"]["percent"] == 99
    assert saved["progress"]["scanned_packet_count"] == 7
    assert "unbounded" not in saved["progress"]

    stale_connection = MatrixConnection(Step("WHERE export_id=%s FOR UPDATE", [row(running)]))
    assert not repository(stale_connection).heartbeat_pcap_export_job(
        queued["id"], attempt=1, lease_token="stale", lease_seconds=120
    )
    assert stale_connection.commits == 1


def test_postgres_cancellation_completion_race_keeps_cancelled_winner_sticky() -> None:
    running = {**job(), "status": "RUNNING", "attempt": 1, "lease_token": "token"}
    cancel_connection = MatrixConnection(
        Step("WHERE export_id=%s FOR UPDATE", [row(running)]),
        Step("status IN ('QUEUED','RUNNING')", rowcount=1),
    )
    cancelled = repository(cancel_connection).cancel_pcap_export_job("export-1", reason="operator")
    assert cancelled["status"] == "RUNNING" and cancelled["cancellation_requested"] is True

    completion_connection = MatrixConnection(
        Step("WHERE export_id=%s FOR UPDATE", [row(cancelled)]),
        Step("AND attempt=%s AND lease_token=%s", rowcount=1),
    )
    assert not repository(completion_connection).complete_pcap_export_job(
        "export-1", attempt=1, lease_token="token", artifact={"sha256": "b" * 64}
    )
    saved = json.loads(completion_connection.calls[1][1][6])
    assert saved["status"] == "CANCELLED"
    assert "sha256" not in saved


def test_postgres_completion_consumes_staged_cleanup_intent_atomically(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    running = {
        **job(),
        "status": "RUNNING",
        "attempt": 1,
        "lease_token": "token",
        "source_generation": "generation",
        "source_manifest": [{"id": "source"}],
    }
    object_key = "exports/export-1/winner.pcap"
    artifact = {
        "id": "export-1",
        "status": "COMPLETED",
        "published": False,
        "attempt": 1,
        "lease_token": "token",
        "object_key": object_key,
        "size_bytes": 3,
        "sha256": hashlib.sha256(b"abc").hexdigest(),
    }
    cleanup_id = PostgresRepository._pcap_cleanup_id("publication:export-1", object_key)
    staged = {
        "export_id": "export-1",
        "state": "STAGED",
        "attempt": 1,
        "lease_token": "token",
        "object_key": object_key,
    }
    monkeypatch.setattr(
        "c2hunter_controller.production._pcap_export_snapshot",
        lambda *_args, **_kwargs: {
            "source_generation": "generation",
            "source_manifest": [{"id": "source"}],
        },
    )
    connection = MatrixConnection(
        Step("WHERE export_id=%s FOR UPDATE", [row(running)]),
        Step("kind='job' AND id=%s FOR UPDATE", [(1,)]),
        Step("kind='export' AND id=%s FOR UPDATE", [(json.dumps(artifact),)]),
        Step(
            "kind='pcap_export_cleanup' AND data->>'object_key'=%s FOR UPDATE",
            [(cleanup_id, json.dumps(staged))],
        ),
        Step("UPDATE controller_objects SET data=%s::jsonb", rowcount=1),
        Step("data->>'state'='STAGED'", rowcount=1),
        Step("AND attempt=%s AND lease_token=%s", rowcount=1),
    )

    assert repository(connection).complete_pcap_export_job(
        "export-1", attempt=1, lease_token="token", artifact=dict(artifact)
    )
    assert connection.calls[3][1] == (object_key,)
    owner, key, expected = connection.calls[5][1]
    assert (owner, key) == (cleanup_id, object_key) and json.loads(expected) == staged
    assert connection.commits == 1

    duplicate_connection = MatrixConnection(
        Step("WHERE export_id=%s FOR UPDATE", [row(running)]),
        Step("kind='job' AND id=%s FOR UPDATE", [(1,)]),
        Step("kind='export' AND id=%s FOR UPDATE", [(json.dumps(artifact),)]),
        Step(
            "kind='pcap_export_cleanup' AND data->>'object_key'=%s FOR UPDATE",
            [
                (cleanup_id, json.dumps(staged)),
                ("duplicate", json.dumps({"object_key": object_key, "state": "DELETING"})),
            ],
        ),
    )
    assert not repository(duplicate_connection).complete_pcap_export_job(
        "export-1", attempt=1, lease_token="token", artifact=dict(artifact)
    )
    assert duplicate_connection.commits == 1


def test_postgres_unsuccessful_completion_preserves_artifact_failure() -> None:
    running = {**job(), "status": "RUNNING", "attempt": 1, "lease_token": "token"}
    connection = MatrixConnection(
        Step("WHERE export_id=%s FOR UPDATE", [row(running)]),
        Step("AND attempt=%s AND lease_token=%s", rowcount=1),
    )
    assert repository(connection).complete_pcap_export_job(
        "export-1",
        attempt=1,
        lease_token="token",
        artifact={
            "status": "FAILED",
            "error_code": "PCAP_NO_MATCH",
            "error": "No packets matched",
            "matched_packet_count": 0,
            "published": True,
        },
    )
    saved = json.loads(connection.calls[1][1][6])
    assert saved["status"] == "FAILED"
    assert saved["error_code"] == "PCAP_NO_MATCH"
    assert saved["progress"]["percent"] < 100


def test_postgres_shared_facade_serializes_complete_transactions() -> None:
    class ConcurrentConnection(MatrixConnection):
        def __init__(self) -> None:
            super().__init__(
                Step("SELECT data FROM pcap_export_jobs", [row(job())]),
                Step("SELECT status,COUNT(*)", [("QUEUED", 1)]),
            )
            self.owner: int | None = None
            self.interleaved = False
            self.first_cursor = threading.Event()
            self.release_first = threading.Event()
            self.cursor_count = 0

        def cursor(self) -> MatrixCursor:
            ident = threading.get_ident()
            if self.owner not in {None, ident}:
                self.interleaved = True
            self.owner = ident
            self.cursor_count += 1
            if self.cursor_count == 1:
                self.first_cursor.set()
                assert self.release_first.wait(5)
            return super().cursor()

        def commit(self) -> None:
            super().commit()
            self.owner = None

        def rollback(self) -> None:
            super().rollback()
            self.owner = None

    connection = ConcurrentConnection()
    repo = repository(connection)
    errors: list[BaseException] = []

    def invoke(operation: Any) -> None:
        try:
            operation()
        except BaseException as exc:
            errors.append(exc)

    first = threading.Thread(target=invoke, args=(lambda: repo.get_pcap_export_job("export-1"),))
    second = threading.Thread(target=invoke, args=(repo.count_pcap_export_jobs_by_status,))
    first.start()
    assert connection.first_cursor.wait(5)
    second.start()
    connection.release_first.set()
    threads = [first, second]
    for thread in threads:
        thread.join()
    assert errors == []
    assert connection.interleaved is False


def test_postgres_retry_recovery_source_generation_and_parent_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    running = {**job(), "status": "RUNNING", "attempt": 1, "lease_token": "token"}
    retry_connection = MatrixConnection(
        Step("WHERE export_id=%s FOR UPDATE", [row(running)]),
        Step("AND attempt=%s AND lease_token=%s", rowcount=1),
    )
    assert repository(retry_connection).retry_pcap_export_job(
        "export-1",
        attempt=1,
        lease_token="token",
        transient=True,
        error_code="PCAP_EXPORT_STORAGE_ERROR",
        error="temporary",
        retry_base_seconds=5,
    )
    assert json.loads(retry_connection.calls[1][1][6])["status"] == "QUEUED"

    expired = {
        **running,
        "attempt": 3,
        "max_attempts": 3,
        "lease_expires_at": "2026-08-23T00:00:00+00:00",
    }
    recovery_connection = MatrixConnection(
        Step("lease_expires_at<=%s FOR UPDATE SKIP LOCKED", [("export-1", json.dumps(expired))]),
        Step("WHERE export_id=%s AND status='RUNNING'", rowcount=1),
    )
    assert (
        repository(recovery_connection).recover_pcap_export_jobs(
            now=datetime(2026, 8, 24, tzinfo=UTC)
        )
        == 1
    )
    assert json.loads(recovery_connection.calls[1][1][3])["status"] == "FAILED"

    active_connection = MatrixConnection(Step("parent_job_id=%s", [(1,)]))
    assert repository(active_connection).has_active_pcap_exports("analysis-1") is True

    validation_repo = repository(MatrixConnection())
    snapshot = {
        "source_generation": "a" * 64,
        "source_manifest": [{"id": "s", "sha256": "b" * 64}],
    }
    monkeypatch.setattr(validation_repo, "snapshot_pcap_export_source", lambda *_args: snapshot)
    assert validation_repo.validate_pcap_export_source(
        {
            **job(),
            "canonical_request": {"job_id": "analysis-1"},
            "effective_limits": {},
            **snapshot,
        }
    )
    assert not validation_repo.validate_pcap_export_source(
        {
            **job(),
            "canonical_request": {"job_id": "analysis-1"},
            "effective_limits": {},
            "source_generation": "c" * 64,
            "source_manifest": snapshot["source_manifest"],
        }
    )


def _compensation_owners(key: str) -> tuple[dict[str, Any], str, dict[str, Any]]:
    attempt = {"object_key": key, "attempt": 1, "lease_token": "token"}
    return (
        {**attempt, "id": "export-1", "published": False},
        PostgresRepository._pcap_cleanup_id("publication:export-1", key),
        {**attempt, "export_id": "export-1", "state": "STAGED"},
    )


def _compensation_locks(
    stored: dict[str, Any] | None, intents: list[tuple[str, dict[str, Any]]]
) -> list[Step]:
    return [
        Step(
            "data->>'object_key',parent_job_id FROM pcap_export_jobs WHERE export_id=%s FOR UPDATE"
        ),
        Step(
            "SELECT data FROM controller_objects WHERE kind='export' AND id=%s "
            "AND data->'object_key'=to_jsonb(%s::text) FOR UPDATE",
            [({**stored, "job_id": "analysis-1"},)] if stored is not None else [],
        ),
        Step(
            "SELECT id,data FROM controller_objects WHERE kind='pcap_export_cleanup' "
            "AND (data->>'object_key'=%s OR id=ANY(%s)) ORDER BY id FOR UPDATE",
            intents,
        ),
    ]


def _committed_claim(*, worker: bool = False) -> Step:
    generation = "data->>'cleanup_claim'=%s" if worker else "NOT (data ? 'cleanup_claim')"
    return Step(
        "SELECT 1 FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s "
        "AND data->>'object_key'=%s AND data->>'state'='DELETING' AND " + generation,
        [(1,)],
    )


def _compensation_connection(
    key: str, *, duplicate_only: bool = False, failure: str | None = None
) -> MatrixConnection:
    stored, owner, intent = _compensation_owners(key)
    steps = _compensation_locks(None if duplicate_only else stored, [(owner, intent)])
    steps.append(
        Step(
            "UPDATE controller_objects SET data=jsonb_set(data,'{state}','\"READY\"'::jsonb) "
            "WHERE kind='pcap_export_cleanup' AND id=%s AND data @> %s::jsonb",
            rowcount=int(failure != "ready"),
        )
    )
    if failure == "ready":
        return MatrixConnection(*steps)
    if not duplicate_only:
        steps.append(
            Step(
                "DELETE FROM controller_objects WHERE kind='export' "
                "AND id=%s AND data @> %s::jsonb",
                rowcount=int(failure != "artifact"),
            )
        )
    if failure == "artifact":
        return MatrixConnection(*steps)
    steps.append(
        Step(
            "UPDATE controller_objects SET data=jsonb_set(data,'{state}','\"DELETING\"'::jsonb) "
            "WHERE kind='pcap_export_cleanup' AND id=%s "
            "AND data->>'object_key'=%s AND data->>'state'='READY'",
            rowcount=int(failure != "claim"),
        )
    )
    if failure != "claim":
        steps.append(_committed_claim())
    if failure not in ("claim", "delete"):
        steps.append(
            Step(
                "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s "
                "AND data->>'object_key'=%s AND data->>'state'='DELETING'",
                error=RuntimeError("forced compensation ack outage") if failure == "ack" else None,
            )
        )
    return MatrixConnection(*steps)


def _assert_compensation_claim(
    connection: MatrixConnection, key: str, *, duplicate_only: bool = False
) -> None:
    stored, owner, intent = _compensation_owners(key)
    retention = PostgresRepository._pcap_cleanup_id("retention:export-1", key)
    ids = [owner, retention]
    if not duplicate_only:
        ids.append(PostgresRepository._pcap_cleanup_id("job-delete:analysis-1:export-1", key))
    assert not connection.steps
    assert [params for _, params in connection.calls[:3]] == [
        ("export-1",),
        ("export-1", key),
        (key, ids),
    ]
    ready_id, ready_guard = connection.calls[3][1]
    assert ready_id == owner
    assert json.loads(ready_guard) == intent
    if not duplicate_only:
        export_id, artifact_guard = connection.calls[4][1]
        assert export_id == "export-1"
        assert json.loads(artifact_guard) == stored
    claim_sql, claim_params = connection.calls[4 if duplicate_only else 5]
    assert PostgresRepository._CLEANUP_UNREFERENCED in claim_sql
    assert claim_params == (owner, key)


@pytest.mark.parametrize("failure", ["ready", "artifact"])
def test_postgres_compensation_stops_on_lost_ownership(failure: str) -> None:
    key = "exports/attempt.pcap"
    connection = _compensation_connection(key, failure=failure)
    deleted: list[str] = []
    repo = repository(connection, deleted)
    if failure == "ready":
        repo.compensate_pcap_export_artifact(
            "export-1", attempt=1, lease_token="token", artifact={"object_key": key}
        )
        assert connection.commits == 1
    else:
        with pytest.raises(ExportQueueStorageError, match="compensation failed") as caught:
            repo.compensate_pcap_export_artifact(
                "export-1", attempt=1, lease_token="token", artifact={"object_key": key}
            )
        assert "lost artifact ownership" in str(caught.value.__cause__)
        assert connection.rollbacks == 1
        assert connection.commits == 0
    assert not connection.steps
    assert deleted == []


@pytest.mark.parametrize("failure", ["claim", "delete", "ack"])
def test_postgres_compensation_leaves_guarded_retries(failure: str) -> None:
    key = "exports/failed-compensation.pcap"
    owner = PostgresRepository._pcap_cleanup_id("publication:export-1", key)
    connection = _compensation_connection(key, failure=failure)
    deleted: list[str] = []

    def record_delete(object_key: str) -> None:
        assert connection.info.transaction_status == TS.IDLE
        assert connection.commits == 2
        deleted.append(object_key)
        if failure == "delete":
            raise RuntimeError("forced compensation delete outage")

    repo = repository(connection)
    repo.blob_store = cast(MinioBlobStore, SimpleNamespace(delete=record_delete))

    def compensate() -> None:
        repo.compensate_pcap_export_artifact(
            "export-1", attempt=1, lease_token="token", artifact={"object_key": key}
        )

    if failure == "claim":
        compensate()
        assert deleted == []
    else:
        with pytest.raises(ExportQueueStorageError, match="compensation failed") as caught:
            compensate()
        assert str(caught.value.__cause__) == f"forced compensation {failure} outage"
        assert deleted == [key]
    _assert_compensation_claim(connection, key)
    assert connection.commits == 2
    assert connection.rollbacks == int(failure == "ack")
    if failure == "ack":
        assert connection.calls[6][1] == connection.calls[7][1] == (owner, key)
        assert connection.calls[7][0].startswith("DELETE")

    retry = MatrixConnection(
        Step("WHERE kind='pcap_export_expiry' AND jsonb_typeof(data)='object' ORDER BY"),
        Step("IN ('READY','DELETING')", [("pcap_export_cleanup", owner, key, False)]),
        Step("SET data=jsonb_set(data,'{state}','\"DELETING\"'::jsonb)"),
        Step("SELECT id,CASE WHEN data->>'state'='HELD'"),
        _committed_claim(worker=True),
        Step("data->>'object_key'=%s AND data->>'state'='DELETING'"),
    )
    retried: list[str] = []
    assert repository(retry, retried).cleanup_pcap_export_orphans(
        now=datetime(2026, 8, 24, tzinfo=UTC), max_age_seconds=60, limit=1
    ) == [key]
    assert not retry.steps
    assert retried == [key]
    claim = retry.calls[2][1][0]
    assert claim and "data->>'cleanup_claim'=%s" in retry.calls[5][0]
    assert retry.calls[4][1] == retry.calls[5][1] == (owner, key, claim)
    assert PostgresRepository._CLEANUP_UNREFERENCED in retry.calls[4][0]


@pytest.mark.parametrize(
    "change",
    [
        {"state": "HELD"},
        {"state": "READY"},
        {"state": "DELETING"},
        {"state": "UPLOADING"},
        {"object_key": "exports/other.pcap"},
        {"object_key": None},
        {"export_id": "export-2"},
        {"attempt": True},
        {"attempt": 2},
        {"lease_token": "other"},
    ],
)
def test_postgres_delayed_compensation_cannot_adopt_another_intent(change: dict[str, Any]) -> None:
    key = "exports/attempt.pcap"
    _, owner, intent = _compensation_owners(key)
    connection = MatrixConnection(*_compensation_locks(None, [(owner, {**intent, **change})]))
    deleted: list[str] = []
    repository(connection, deleted).compensate_pcap_export_artifact(
        "export-1", attempt=1, lease_token="token", artifact={"object_key": key}
    )
    assert not connection.steps
    assert connection.commits == 1
    assert deleted == []


@pytest.mark.parametrize(
    "case", ["no-intent", "wrong-id", "sibling", "retention", "published", "lease", "attempt", "id"]
)
def test_postgres_compensation_requires_sole_matching_owner(case: str) -> None:
    key = "exports/attempt.pcap"
    stored, owner, intent = _compensation_owners(key)
    intents = [(owner, intent)]
    if case == "no-intent":
        intents.clear()
    elif case == "wrong-id":
        intents = [(PostgresRepository._pcap_cleanup_id("publication:export-2", key), intent)]
    elif case == "sibling":
        intents.append(("sibling", {"state": "HELD", "object_key": key}))
    elif case == "retention":
        retention = PostgresRepository._pcap_cleanup_id("retention:export-1", key)
        intents.append((retention, {"state": "HELD", "object_key": "exports/other.pcap"}))
    else:
        stored.update(
            {
                "published": {"published": True},
                "lease": {"lease_token": "new-token"},
                "attempt": {"attempt": 2},
                "id": {"id": "export-2"},
            }[case]
        )
    connection = MatrixConnection(*_compensation_locks(stored, intents))
    deleted: list[str] = []
    repository(connection, deleted).compensate_pcap_export_artifact(
        "export-1", attempt=1, lease_token="token", artifact={"object_key": key}
    )
    assert not connection.steps
    assert connection.commits == 1
    assert deleted == []


@pytest.mark.parametrize("key", [None, 123, "", "captures/other", "exports/../other"])
def test_postgres_compensation_rejects_invalid_object_key(key: object) -> None:
    connection = MatrixConnection()
    deleted: list[str] = []
    repository(connection, deleted).compensate_pcap_export_artifact(
        "export-1", attempt=1, lease_token="token", artifact={"object_key": key}
    )
    assert not connection.calls
    assert not deleted


def test_postgres_compensation_never_mutates_winner_reservations() -> None:
    deleted: list[str] = []
    winner_connection = MatrixConnection(
        Step(
            "data->>'object_key',parent_job_id FROM pcap_export_jobs WHERE export_id=%s FOR UPDATE",
            [("exports/winner.pcap", "analysis-1")],
        ),
    )
    repository(winner_connection, deleted).compensate_pcap_export_artifact(
        "export-1",
        attempt=1,
        lease_token="token",
        artifact={"object_key": "exports/winner.pcap"},
    )
    assert deleted == []
    # Not even a stale-looking reservation belongs to a delayed worker after publication.
    assert not winner_connection.steps
    assert [params for _, params in winner_connection.calls] == [("export-1",)]
    assert winner_connection.commits == 1


def test_postgres_guarded_compensation_and_bounded_orphan_cleanup() -> None:
    deleted: list[str] = []
    for key, duplicate_only in [
        ("exports/attempt-loser.pcap", False),
        ("exports/duplicate-only.pcap", True),
    ]:
        connection = _compensation_connection(key, duplicate_only=duplicate_only)
        repository(connection, deleted).compensate_pcap_export_artifact(
            "export-1", attempt=1, lease_token="token", artifact={"object_key": key}
        )
        assert deleted[-1] == key
        assert connection.commits == 3
        _assert_compensation_claim(connection, key, duplicate_only=duplicate_only)
        owner = PostgresRepository._pcap_cleanup_id("publication:export-1", key)
        assert connection.calls[-1][1] == (owner, key)

    orphan_connection = MatrixConnection(
        Step("WHERE kind='pcap_export_expiry' AND jsonb_typeof(data)='object' ORDER BY"),
        Step(
            "FOR UPDATE OF target SKIP LOCKED LIMIT %s",
            [("export", "loser", "exports/loser.pcap", False)],
        ),
        Step("SELECT 'pcap_export_cleanup',%s,%s::jsonb || jsonb_build_object("),
        Step("data->>'published'='false'", rowcount=1),
        Step("SELECT id,CASE WHEN data->>'state'='HELD'"),
        _committed_claim(worker=True),
        Step("kind='pcap_export_cleanup' AND id=%s", rowcount=1),
    )
    removed = repository(orphan_connection, deleted).cleanup_pcap_export_orphans(
        now=datetime(2026, 8, 24, tzinfo=UTC), max_age_seconds=60, limit=1
    )
    assert removed == ["exports/loser.pcap"]
    assert deleted == [
        "exports/attempt-loser.pcap",
        "exports/duplicate-only.pcap",
        "exports/loser.pcap",
    ]
    _, (selection, limits), (claim, params), _, _, check, ack = orphan_connection.calls
    assert check[1] == ack[1] and PostgresRepository._CLEANUP_UNREFERENCED in check[0]
    assert limits[0] == limits[1] == params[2] and limits[2] == 1
    pending, aged = selection.split("UNION ALL")
    assert "kind='pcap_export_cleanup'" in pending and "cleanup_attempted_at" in pending
    assert "FROM controller_objects AS artifact" in aged
    assert "FROM controller_objects AS artifact" in claim
    assert "'cleanup_attempted_at',clock_timestamp()" in claim
    assert "active.status='RUNNING'" in pending
    assert "lifecycle.data->>'object_key'=controller_objects.data->>'object_key'" in pending
    assert "lifecycle.status" not in pending
    assert "capture.object_key=controller_objects.data->>'object_key'" in pending
    for sql in (pending, aged, claim):
        assert "FROM pcap_capture_source_versions AS capture" in sql
    assert PostgresRepository._TAKE_STAGED in claim
    assert params[-3:] == ("loser", "exports/loser.pcap", "loser")


@pytest.mark.parametrize("failure", [None, "claim", "delete", "ack"])
def test_postgres_cleanup_ids_and_acknowledgements_are_bound_to_object_keys(
    failure: str | None,
) -> None:
    stale_key = "exports/export-1/stale-attempt.pcap"
    completed_key = "exports/export-1/completed.pcap"
    stale_id = PostgresRepository._pcap_cleanup_id("publication:export-1", stale_key)

    def fail_stale_delete(object_key: str) -> None:
        assert object_key == stale_key
        raise RuntimeError("forced stale-attempt cleanup outage")

    stale_connection = MatrixConnection(
        Step("WHERE kind='pcap_export_expiry' AND jsonb_typeof(data)='object' ORDER BY"),
        Step("kind='pcap_export_cleanup'", [("pcap_export_cleanup", stale_id, stale_key, False)]),
        Step("SET data=jsonb_set", rowcount=1),
        Step("SELECT id,CASE WHEN data->>'state'='HELD'"),
        _committed_claim(worker=True),
    )
    stale_repository = PostgresRepository(
        "postgresql://matrix.invalid/controller",
        cast(MinioBlobStore, SimpleNamespace(delete=fail_stale_delete)),
    )
    stale_repository._connection = stale_connection
    assert (
        stale_repository.cleanup_pcap_export_orphans(
            now=datetime(2026, 8, 24, tzinfo=UTC), max_age_seconds=60, limit=1
        )
        == []
    )

    completed = {
        **job("export-1"),
        "status": "COMPLETED",
        "completed_at": datetime(2026, 8, 22, tzinfo=UTC).isoformat(),
        "size_bytes": 4,
        "object_key": completed_key,
    }
    retention_connection = MatrixConnection(
        Step(
            "ORDER BY completed_at,export_id FOR UPDATE",
            [("export-1", "analysis-1", "COMPLETED", completed)],
        ),
        Step("kind='export' AND id=ANY(%s) ORDER BY id FOR UPDATE", [("export-1", completed)]),
        Step("FROM pcap_offset_index_jobs WHERE object_key=ANY(%s)"),
        Step("(data->>'object_key'=ANY(%s) OR id=ANY(%s)) ORDER BY id FOR UPDATE"),
        Step("VALUES('pcap_export_cleanup',%s,%s::jsonb) ON CONFLICT(kind,id) DO NOTHING"),
        Step("DELETE FROM controller_objects WHERE kind='export' AND id=ANY(%s)", rowcount=1),
        Step("DELETE FROM pcap_export_jobs WHERE export_id=ANY(%s)", rowcount=1),
        Step("data->>'object_key'=%s AND data->>'state'='READY'", rowcount=int(failure != "claim")),
    )
    if failure != "claim":
        retention_connection.steps.append(_committed_claim())
    if failure not in ("claim", "delete"):
        retention_connection.steps.append(
            Step(
                "data->>'object_key'=%s AND data->>'state'='DELETING'",
                error=RuntimeError("ack outage") if failure == "ack" else None,
            )
        )
    deleted: list[str] = []
    repo = repository(retention_connection, deleted)

    def record_delete(key: str) -> None:
        assert retention_connection.info.transaction_status == TS.IDLE
        assert retention_connection.commits == 2
        deleted.append(key)
        if failure == "delete":
            raise RuntimeError("delete outage")

    repo.blob_store = cast(MinioBlobStore, SimpleNamespace(delete=record_delete))
    assert repo.retain_pcap_export_jobs(
        now=datetime(2026, 8, 24, tzinfo=UTC),
        max_age_seconds=60,
        max_count=10,
        max_artifact_bytes=100,
    ) == ["export-1"]

    insert_params = retention_connection.calls[4][1]
    claim_sql, claim_params = retention_connection.calls[7]
    assert insert_params[0] == repo._pcap_cleanup_id("retention:export-1", completed_key)
    assert json.loads(insert_params[1])["state"] == "READY"
    assert "kind='pcap_export_cleanup' AND id=%s" in claim_sql
    assert repo._CLEANUP_UNREFERENCED in claim_sql
    assert claim_params == (insert_params[0], completed_key)
    assert insert_params[0] != "export-1"
    assert stale_key not in str(insert_params)
    assert completed_key in str(insert_params)
    assert not retention_connection.steps
    assert retention_connection.commits == (3 if failure is None else 2)
    assert retention_connection.rollbacks == int(failure == "ack")
    if failure in ("claim", "delete"):
        assert len(retention_connection.calls) == (8 if failure == "claim" else 9)
        assert not retention_connection.calls[-1][0].startswith("DELETE")
        assert deleted == ([] if failure == "claim" else [completed_key])
        return
    check_sql, check_params = retention_connection.calls[8]
    assert repo._CLEANUP_UNREFERENCED in check_sql and check_params == claim_params
    ack_sql, acknowledge_params = retention_connection.calls[9]
    assert "kind='pcap_export_cleanup' AND id=%s" in ack_sql
    assert acknowledge_params == (insert_params[0], completed_key)
    assert deleted == [completed_key]


def test_postgres_publication_persists_cleanup_intent_before_upload_and_retries_failure() -> None:
    events: list[str] = []

    class OrderedCursor(MatrixCursor):
        def execute(self, query: str, params: Any = None) -> None:
            label = "cleanup" if "VALUES('pcap_export_cleanup'" in query else "other"
            events.append(f"sql:{label}")
            super().execute(query, params)

    class OrderedConnection(MatrixConnection):
        def cursor(self) -> MatrixCursor:
            return OrderedCursor(self)

    class FailingBlobStore:
        object_key = ""

        def put_stream(
            self,
            key: str,
            _chunks: Any,
            *,
            size_hint: int,
            content_type: str,
            defer_cleanup: bool,
        ) -> Any:
            assert defer_cleanup
            assert size_hint == 3
            assert content_type == "application/vnd.tcpdump.pcap"
            self.object_key = key
            events.append("upload")
            return SimpleNamespace(size_bytes=3, sha256=hashlib.sha256(b"abc").hexdigest())

        def delete(self, key: str) -> None:
            assert key == self.object_key
            events.append("delete-failed")
            raise RuntimeError("forced publication cleanup outage")

    connection = OrderedConnection(
        Step("FROM pcap_export_jobs WHERE export_id=%s FOR UPDATE"),
        Step("kind='export' AND id=%s FOR UPDATE"),
        Step("VALUES('pcap_export_cleanup'"),
        Step("FROM pcap_export_jobs WHERE export_id=%s FOR UPDATE"),
        Step("kind='job' AND id=%s FOR UPDATE", error=RuntimeError("forced publication outage")),
        Step("SET data=jsonb_set", rowcount=1),
        _committed_claim(),
    )
    blob_store = FailingBlobStore()
    publication_repository = PostgresRepository(
        "postgresql://matrix.invalid/controller", cast(MinioBlobStore, blob_store)
    )
    publication_repository._connection = connection

    with pytest.raises(ArtifactStorageError, match="publication failed"):
        publication_repository.save_export_stream(
            {"id": "export-1", "job_id": "analysis-1", "capture_format": "PCAP"},
            iter((b"abc",)),
            size_hint=3,
        )

    cleanup_params = connection.calls[2][1]
    cleanup_id, cleanup_payload = cleanup_params
    assert events[:4] == ["sql:other", "sql:other", "sql:cleanup", "upload"]
    assert events[-1] == "delete-failed" and not connection.steps
    assert blob_store.object_key in str(cleanup_payload)
    decoded_cleanup = json.loads(str(cleanup_payload))
    assert decoded_cleanup["export_id"] == "export-1"
    assert decoded_cleanup["attempt"] == -1
    assert "lease_token" in decoded_cleanup
    assert not any(
        query.startswith("DELETE") and "kind='pcap_export_cleanup'" in query
        for query, _params in connection.calls
    )

    retry_connection = MatrixConnection(
        Step("WHERE kind='pcap_export_expiry' AND jsonb_typeof(data)='object' ORDER BY"),
        Step(
            "kind='pcap_export_cleanup'",
            [("pcap_export_cleanup", cleanup_id, blob_store.object_key, False)],
        ),
        Step("SET data=jsonb_set", rowcount=1),
        Step("SELECT id,CASE WHEN data->>'state'='HELD'"),
        _committed_claim(worker=True),
        Step("kind='pcap_export_cleanup' AND id=%s", rowcount=1),
    )
    retried: list[str] = []
    removed = repository(retry_connection, retried).cleanup_pcap_export_orphans(
        now=datetime(2026, 8, 24, tzinfo=UTC), max_age_seconds=60, limit=1
    )
    assert removed == [blob_store.object_key]
    assert retried == [blob_store.object_key]
    claim = retry_connection.calls[2][1][0]
    assert claim and "data->>'cleanup_claim'=%s" in retry_connection.calls[5][0]
    assert retry_connection.calls[4][1] == retry_connection.calls[5][1]
    assert retry_connection.calls[5][1] == (cleanup_id, blob_store.object_key, claim)


def test_postgres_cleanup_claim_blocks_late_artifact_publication() -> None:
    deleted: list[str] = []

    class BlobStore:
        def put_stream(self, key: str, chunks: Any, **_kwargs: Any) -> Any:
            content = b"".join(chunks)
            return SimpleNamespace(
                size_bytes=len(content), sha256=hashlib.sha256(content).hexdigest()
            )

        def delete(self, key: str) -> None:
            deleted.append(key)

    connection = MatrixConnection(
        Step("FROM pcap_export_jobs WHERE export_id=%s FOR UPDATE"),
        Step("kind='export' AND id=%s FOR UPDATE"),
        Step("VALUES('pcap_export_cleanup'"),
        Step("FROM pcap_export_jobs WHERE export_id=%s FOR UPDATE"),
        Step("kind='job' AND id=%s FOR UPDATE", [(1,)]),
        Step("kind='export' AND id=%s FOR UPDATE"),
        Step("VALUES('export'"),
        Step("INSERT INTO audit_events"),
        Step("SET data=jsonb_set", rowcount=0),
        Step("SET data=jsonb_set", rowcount=0),
        Step(
            "(controller_objects.data - 'cleanup_claim' - 'cleanup_attempted_at')=%s::jsonb",
            rowcount=1,
        ),
        Step("DELETE FROM controller_objects WHERE kind='pcap_export_expiry' AND id=%s"),
        Step("AND data @> %s::jsonb", rowcount=1),
        _committed_claim(),
        Step("kind='pcap_export_cleanup' AND id=%s", rowcount=1),
    )
    repo = PostgresRepository(
        "postgresql://matrix.invalid/controller", cast(MinioBlobStore, BlobStore())
    )
    repo._connection = connection

    with pytest.raises(ArtifactStorageError, match="publication failed"):
        repo.save_export_stream(
            {
                "id": "export-1",
                "job_id": "analysis-1",
                "capture_format": "PCAP",
                "published": False,
                "attempt": 1,
                "lease_token": "token",
            },
            iter((b"abc",)),
            size_hint=3,
        )

    assert len(deleted) == 1
    owner, original = connection.calls[9][1]
    intent = json.loads(original)
    retry_owner, ready, prior, expired = connection.calls[10][1]
    assert (retry_owner, prior) == (owner, original) == connection.calls[2][1]
    assert json.loads(expired) == dict(intent, state="DELETING", expired_upload=True)
    assert json.loads(ready) == dict(intent, state="READY")
    assert connection.calls[11][1] == (owner, intent["object_key"], "export-1")
    assert connection.calls[12][1] == (owner, ready)
    assert repo._CLEANUP_UNREFERENCED in connection.calls[12][0]
    assert repo._CLEANUP_UNREFERENCED in connection.calls[13][0]
    assert connection.calls[13][1] == connection.calls[14][1]
    assert "data->>'state'='DELETING'" in connection.calls[14][0]
    assert "NOT (data ? 'cleanup_claim')" in connection.calls[14][0]


def test_postgres_retry_reconciles_crashed_unpublished_attempt_before_upload() -> None:
    old_key = "exports/export-1/old-attempt.pcap"
    old = {
        "id": "export-1",
        "job_id": "analysis-1",
        "capture_format": "PCAP",
        "published": False,
        "attempt": 1,
        "lease_token": "old-token",
        "object_key": old_key,
    }
    events: list[str] = []

    class BlobStore:
        def put_stream(self, key: str, chunks: Any, **_kwargs: Any) -> Any:
            events.append("upload")
            content = b"".join(chunks)
            return SimpleNamespace(
                size_bytes=len(content), sha256=hashlib.sha256(content).hexdigest()
            )

        def delete(self, _key: str) -> None:
            raise AssertionError("retry must leave prior object to durable cleanup")

    running = [("RUNNING", "analysis-1", 2, "new-token", None)]
    connection = MatrixConnection(
        Step("FROM pcap_export_jobs WHERE export_id=%s FOR UPDATE", running),
        Step("kind='export' AND id=%s FOR UPDATE", [(json.dumps(old),)]),
        Step("AND controller_objects.data->>'state'='STAGED'"),
        Step("kind='export' AND id=%s", rowcount=1),
        Step("VALUES('pcap_export_cleanup'"),
        Step("FROM pcap_export_jobs WHERE export_id=%s FOR UPDATE", running),
        Step("kind='job' AND id=%s FOR UPDATE", [(1,)]),
        Step("kind='export' AND id=%s FOR UPDATE"),
        Step("VALUES('export'"),
        Step("INSERT INTO audit_events"),
        Step("SET data=jsonb_set", rowcount=1),
    )
    repo = PostgresRepository(
        "postgresql://matrix.invalid/controller", cast(MinioBlobStore, BlobStore())
    )
    repo._connection = connection

    stored = repo.save_export_stream(
        {
            "id": "export-1",
            "job_id": "analysis-1",
            "capture_format": "PCAP",
            "published": False,
            "attempt": 2,
            "lease_token": "new-token",
        },
        iter((b"abc",)),
        size_hint=3,
    )

    assert stored is not None and stored["attempt"] == 2
    assert events == ["upload"]
    assert "FROM pcap_export_jobs WHERE data->>'object_key'=%s" in connection.calls[2][0]
    old_cleanup_params = connection.calls[2][1]
    new_cleanup_params = connection.calls[4][1]
    assert old_cleanup_params[0] != new_cleanup_params[0]
    assert old_key in str(old_cleanup_params[1])


def test_postgres_delete_uses_admission_export_then_source_lock_order() -> None:
    connection = MatrixConnection(
        Step("pg_advisory_xact_lock"),
        Step("status IN ('QUEUED','RUNNING') FOR UPDATE", [(1,)]),
    )

    assert repository(connection).delete_job("source-1") is False
    assert "pcap_export_jobs" in connection.calls[1][0]
    assert "source_job_id=%s" in connection.calls[1][0]
    assert "provenance_job_ids" in connection.calls[1][0]
    assert all("kind='job'" not in query for query, _params in connection.calls)


@pytest.mark.parametrize("failed_copy", [False, True])
def test_postgres_retention_applies_age_count_bytes_and_deletes_artifacts(
    caplog: pytest.LogCaptureFixture, failed_copy: bool
) -> None:
    now = datetime(2026, 8, 24, tzinfo=UTC)
    jobs = [
        {
            **job("old"),
            "status": "COMPLETED",
            "completed_at": (now - timedelta(days=2)).isoformat(),
            "size_bytes": 4,
            "object_key": "exports/old.pcap",
        },
        {
            **job("middle"),
            "status": "COMPLETED",
            "completed_at": (now - timedelta(minutes=2)).isoformat(),
            "size_bytes": 6,
            "object_key": "exports/middle.pcap",
        },
        {
            **job("new"),
            "status": "COMPLETED",
            "completed_at": (now - timedelta(minutes=1)).isoformat(),
            "size_bytes": 6,
            "object_key": "exports/new.pcap",
        },
    ]
    timestamp = (now - timedelta(days=3)).isoformat()
    protected = [
        dict(jobs[0], id=name, object_key=f"exports/{name}.pcap", completed_at=timestamp)
        for name in ("changed", "held", "mismatch", "occupied", "shared")
    ]
    changed = PostgresRepository._pcap_cleanup_id("retention:changed", "exports/changed.pcap")
    held = PostgresRepository._pcap_cleanup_id("retention:held", "exports/held.pcap")
    occupied = PostgresRepository._pcap_cleanup_id("publication:occupied", "exports/occupied.pcap")
    reservations = [(occupied, None), (changed, "exports/other.pcap"), (held, "exports/held.pcap")]
    insert = "VALUES('pcap_export_cleanup',%s,%s::jsonb) ON CONFLICT(kind,id) DO NOTHING"
    promote = "data->>'state'='STAGED' AND data->'export_id'=to_jsonb(%s::text)"
    if failed_copy:
        jobs[1].update(status="FAILED", published=False, attempt=1, lease_token=None)
        owner = PostgresRepository._pcap_cleanup_id("publication:middle", "exports/middle.pcap")
        reservations.append((owner, "exports/middle.pcap"))
    terminal = protected + jobs
    artifacts = {item["id"]: dict(item) for item in terminal[:-1]}
    artifacts["mismatch"]["object_key"] = "exports/different.pcap"
    if failed_copy:
        artifacts["middle"]["lease_token"] = "attempt-1"
    connection = MatrixConnection(
        Step(
            "ORDER BY completed_at,export_id FOR UPDATE",
            [(item["id"], item["job_id"], item["status"], item) for item in terminal],
        ),
        Step("kind='export' AND id=ANY(%s) ORDER BY id FOR UPDATE", sorted(artifacts.items())),
        Step("FROM pcap_offset_index_jobs WHERE object_key=ANY(%s)", [("exports/shared.pcap",)]),
        Step(
            "(data->>'object_key'=ANY(%s) OR id=ANY(%s)) ORDER BY id FOR UPDATE",
            sorted(reservations),
        ),
        Step(insert),
        Step(promote if failed_copy else insert),
        Step("DELETE FROM controller_objects WHERE kind='export' AND id=ANY(%s)", rowcount=2),
        Step("DELETE FROM pcap_export_jobs WHERE export_id=ANY(%s)", rowcount=2),
        Step("data->>'object_key'=%s AND data->>'state'='READY'", rowcount=1),
        _committed_claim(),
        Step("data->>'object_key'=%s AND data->>'state'='DELETING'", rowcount=1),
        Step("data->>'object_key'=%s AND data->>'state'='READY'", rowcount=1),
        _committed_claim(),
        Step("data->>'object_key'=%s AND data->>'state'='DELETING'", rowcount=1),
    )
    deleted: list[str] = []
    removed = repository(connection, deleted).retain_pcap_export_jobs(
        now=now, max_age_seconds=3600, max_count=2, max_artifact_bytes=6
    )
    assert removed == ["old", "middle"]
    assert deleted == ["exports/old.pcap", "exports/middle.pcap"]
    assert {changed, held, occupied} <= set(connection.calls[3][1][1])
    if failed_copy:
        assert connection.calls[5][1] == (owner, "exports/middle.pcap", "middle", "1", "attempt-1")
        assert connection.calls[11][1] == connection.calls[13][1] == (owner, "exports/middle.pcap")
        assert connection.calls[12][1] == connection.calls[13][1]
    assert connection.calls[6][1] == connection.calls[7][1] == (removed,)
    assert not connection.steps and connection.commits == 5
    for item in protected:
        assert f"retention held for {item['id']}:" in caplog.text


def test_postgres_outages_rollback_and_raise_typed_storage_errors() -> None:
    connection = MatrixConnection(Step("WHERE export_id=%s", error=RuntimeError("private outage")))
    with pytest.raises(ExportQueueStorageError, match="storage unavailable") as caught:
        repository(connection).get_pcap_export_job("secret-export-id")
    assert "secret-export-id" not in str(caught.value)
    assert connection.rollbacks == 1

    commit_connection = MatrixConnection(
        Step("WHERE export_id=%s", [row(job())]), fail_commit=True, fail_rollback=True
    )
    with pytest.raises(ExportQueueStorageError):
        repository(commit_connection).get_pcap_export_job("export-1")


def test_postgres_matrix_uses_parameterized_sql_for_runtime_values() -> None:
    connection = MatrixConnection(Step("WHERE export_id=%s", [row(job())]))
    repository(connection).get_pcap_export_job("literal-secret-id")
    query, params = connection.calls[0]
    assert "literal-secret-id" not in query
    assert params == ("literal-secret-id",)
