"""Offline manual-review storage: synthetic jobs, no service dependencies."""

import gc
import hashlib
import json
import sqlite3
import sys
import tracemalloc
import weakref
from collections.abc import Iterator
from contextlib import closing, contextmanager
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from psycopg.pq import TransactionStatus as TS

from c2hunter_controller import _discovery_storage as store
from c2hunter_controller import historical_baseline as baseline
from c2hunter_controller import historical_read as history
from c2hunter_controller.app import create_app
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from tests.test_analysis_job_api import payload, synthetic_flows
from tests.test_c2_discovery_queue import HEADERS, JOBS
from tests.test_discovery_api import _settings
from tests.test_pcap_posting_index_postgres import (
    ScriptedConnection,
    ScriptedCursor,
    _runtime_repository,
)

JOB = "review"
KIND = "c2-manual-review-v1"
PAYLOAD = '{"note":"é","items":[]}'.encode()


def _job() -> dict[str, Any]:
    return {
        "id": JOB,
        "parent_job_id": None,
        "status": "COMPLETED",
        "analysis": {"module": "c2"},
        "flow_records": [{"ports": [80]}, {"ports": [443]}],
    }


def _seed(repo: Any) -> None:
    repo.save_job(_job())
    repo.save_candidates(JOB, [{"id": "first", "score": 31, "details": [1]}])


def test_memory_reads_a_detached_complete_source() -> None:
    repo = MemoryRepository()
    _seed(repo)
    source = store.read_review(repo, JOB)
    assert source.saved is None
    row = _job()
    flows = row.pop("flow_records")
    candidates = [(0, {"id": "first", "score": 31, "details": [1]})]
    expected = json.dumps([[row], flows, candidates], sort_keys=True, separators=(",", ":"))
    assert source.binding == hashlib.sha256(expected.encode()).hexdigest()
    source.acquired.flows[0]["ports"].clear()
    source.acquired.metadata[0]["analysis"].clear()
    source.acquired.candidates[0][1]["details"].clear()
    again = store.read_review(repo, JOB)
    assert again.binding == source.binding
    assert again.acquired.metadata == [row]
    assert again.acquired.flows == flows
    assert again.acquired.candidates == candidates


@pytest.mark.parametrize(
    ("case", "code"),
    [
        ("missing", "NOT_FOUND"),
        ("unknown", "UNAVAILABLE"),
        ("bad_id", "INVALID"),
        ("partial", "INVALID"),
        ("flows", "LIMIT"),
        ("candidates", "LIMIT"),
    ],
)
def test_closed_acquisition_failures(case: str, code: str) -> None:
    repo = MemoryRepository()
    if case != "missing":
        _seed(repo)
    if case == "partial":
        repo.jobs[JOB]["status"] = "PARTIALLY_COMPLETED"
    if case == "flows":
        repo.jobs[JOB]["flow_records"] = [{}] * 8193
    if case == "candidates":
        repo.candidates[JOB] = [{}] * 2049
    with pytest.raises(ValueError) as caught:
        store.read_review(
            object() if case == "unknown" else repo, "\x00" if case == "bad_id" else JOB
        )
    assert getattr(caught.value, "code", None) == code
    assert isinstance(caught.value, store.ReviewError)
    assert str(caught.value) == code


def test_memory_single_immutable_publication() -> None:
    repo = MemoryRepository()
    _seed(repo)
    token = store.read_review(repo, JOB).binding
    with pytest.raises(store.ReviewError, match="^CONFLICT$"):
        store.publish_review(repo, JOB, binding="0" * 64, payload=PAYLOAD)
    assert store.read_review(repo, JOB).saved is None
    for _ in range(2):
        assert store.publish_review(repo, JOB, binding=token, payload=PAYLOAD) == PAYLOAD
    with pytest.raises(store.ReviewError, match="^CONFLICT$"):
        store.publish_review(repo, JOB, binding=token, payload=b"{}")
    assert store.read_review(repo, JOB).saved == PAYLOAD


@pytest.mark.parametrize(
    ("value", "code"),
    [
        pytest.param(b"", "INVALID", id="empty"),
        pytest.param(bytearray(PAYLOAD), "INVALID", id="mutable"),
        pytest.param(b"x" * 262145, "LIMIT", id="over"),
        pytest.param(None, "INVALID", id="bad-binding"),
    ],
)
def test_reject_before_publication(value: Any, code: str) -> None:
    repo = MemoryRepository()
    _seed(repo)
    token = store.read_review(repo, JOB).binding
    with pytest.raises(store.ReviewError, match=f"^{code}$"):
        if value is None:
            store.publish_review(repo, JOB, binding="", payload=PAYLOAD)
        else:
            store.publish_review(repo, JOB, binding=token, payload=value)
    assert store.read_review(repo, JOB).saved is None
    full = b'"' + b"a" * 262142 + b'"'
    assert store.publish_review(repo, JOB, binding=token, payload=full) == full
    assert store.read_review(repo, JOB).saved == full


@pytest.mark.parametrize("cause", ["ancestor", "flows", "candidate", "partial", "failed"])
def test_source_drift_prevents_replay(cause: str) -> None:
    repo = MemoryRepository()
    _seed(repo)
    repo.save_job(dict(_job(), id="ancestor"))
    repo.save_job(dict(_job(), parent_job_id="ancestor"))
    token = store.read_review(repo, JOB).binding
    store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
    if cause == "ancestor":
        repo.jobs["ancestor"]["version"] = 2
    elif cause == "flows":
        repo.jobs[JOB]["flow_records"].reverse()
    elif cause == "candidate":
        repo.candidates[JOB][0]["score"] += 1
    else:
        repo.jobs[JOB]["status"] = "PARTIALLY_COMPLETED" if cause == "partial" else "FAILED"
    with pytest.raises(store.ReviewError, match="^CONFLICT$"):
        store.read_review(repo, JOB)
    with pytest.raises(store.ReviewError, match="^CONFLICT$"):
        store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)


@pytest.mark.parametrize("damage", ["digest", "trailing", "oversize"])
def test_corrupt_record_is_never_replayed_or_replaced(damage: str) -> None:
    repo = MemoryRepository()
    _seed(repo)
    token = store.read_review(repo, JOB).binding
    store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
    raw = repo._manual_reviews[JOB]
    digest = hashlib.sha256(PAYLOAD).hexdigest()
    assert isinstance(raw, str) and digest in raw and token in raw
    if damage == "digest":
        damaged = raw.replace(digest, "a" * 64)
    elif damage == "trailing":
        damaged = raw + "!"
    else:
        damaged = "a" * 400000
    repo._manual_reviews[JOB] = damaged
    code = "LIMIT" if damage == "oversize" else "INVALID"
    with pytest.raises(store.ReviewError, match=f"^{code}$"):
        store.read_review(repo, JOB)
    with pytest.raises(store.ReviewError, match=f"^{code}$"):
        store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
    assert repo._manual_reviews[JOB] == damaged


def test_memory_delete_does_not_let_a_reused_id_inherit_a_review() -> None:
    repo = MemoryRepository()
    _seed(repo)
    token = store.read_review(repo, JOB).binding
    store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
    assert repo.delete_job(JOB)
    assert JOB not in repo._manual_reviews
    with pytest.raises(store.ReviewError, match="^NOT_FOUND$"):
        store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
    _seed(repo)
    assert store.read_review(repo, JOB).saved is None


def test_sqlite_durable_compare_publish_replay(tmp_path: Path) -> None:
    path = tmp_path / "review.sqlite"
    with closing(SQLiteRepository(path)) as repo:
        _seed(repo)
        db = repo.connection
        trace: list[str] = []
        db.set_trace_callback(trace.append)
        first = store.read_review(repo, JOB)
        assert not db.in_transaction and first.saved is None
        assert trace[0] == "BEGIN"
        first.acquired.flows.clear()
        db.execute("UPDATE candidate_records SET position=4 WHERE job_id=?", (JOB,))
        db.commit()
        trace.clear()
        with pytest.raises(store.ReviewError, match="^CONFLICT$"):
            store.publish_review(repo, JOB, binding=first.binding, payload=PAYLOAD)
        assert trace[0] == "BEGIN IMMEDIATE" and not db.in_transaction
        current = store.read_review(repo, JOB)
        assert current.binding != first.binding and current.saved is None
        assert current.acquired.candidates[0][0] == 4 and len(current.acquired.flows) == 2
        assert store.publish_review(repo, JOB, binding=current.binding, payload=PAYLOAD) == PAYLOAD
        assert not db.in_transaction
    with closing(SQLiteRepository(path)) as reopened:
        assert store.read_review(reopened, JOB).saved == PAYLOAD
        changes = reopened.connection.total_changes
        store.publish_review(reopened, JOB, binding=current.binding, payload=PAYLOAD)
        with pytest.raises(store.ReviewError, match="^CONFLICT$"):
            store.publish_review(reopened, JOB, binding=current.binding, payload=b"{}")
        assert reopened.connection.total_changes == changes
        assert not reopened.connection.in_transaction
        reopened.save_job(dict(_job(), version=2))
        with pytest.raises(store.ReviewError, match="^CONFLICT$"):
            store.read_review(reopened, JOB)
        assert not reopened.connection.in_transaction


def _review_job(client: TestClient) -> str:
    flows = [
        dict(row, destination_ip=f"203.0.113.{i}") for i in range(1, 7) for row in synthetic_flows()
    ]
    data = payload(flows=flows)
    analysis = data["analysis"]
    assert isinstance(analysis, dict)
    analysis["c2_policy_version"] = "service-v1"
    created = client.post(JOBS, json=data)
    assert created.status_code == 201 and created.json()["candidate_count"] == 6
    key: str = created.json()["id"]
    return key


def _writer_result(peer: sqlite3.Connection) -> str:
    try:
        with peer:
            peer.execute("BEGIN IMMEDIATE")
            peer.execute("UPDATE witness SET n=n+1")
    except sqlite3.Error as exc:
        return exc.sqlite_errorname
    return "COMMITTED"


def _change_prefix(repo: SQLiteRepository, client: TestClient, key: str, lane: str) -> str:
    # Each stream is longer than a review batch, leaving an unfinished SELECT.
    if lane == "flow":
        job = repo.get_job(key)
        assert job is not None and len(job["flow_records"]) > 8
        dense = {"cells": [{"n": 0}] * 5000}
        assert len(json.dumps(dense)) < history.ROW_BYTES
        assert history._expanded_size([dense] * 4) > store._IMAGE_BYTES
        job["flow_records"][:4] = [dense] * 4
        repo.save_job(job)
        return "LIMIT"
    candidate = repo.get_candidates(key)[0]["id"]
    edit = {"exclude_reason": "Reviewed in lab\nSecond line"}
    assert client.patch(f"/api/v1/candidates/{candidate}", json=edit).status_code == 200
    assert repo.get_candidates(key)[0]["exclude_reason"] == edit["exclude_reason"]
    return "INVALID"


@pytest.mark.parametrize("lane", ["candidate", "flow"])
@pytest.mark.parametrize("operation", ["GET", "POST", "read", "publish"])
@pytest.mark.parametrize("saved", [False, True], ids=["fresh", "drift"])
def test_sqlite_review_failure_releases_unread_rows_before_gc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lane: str, operation: str, saved: bool
) -> None:
    path = tmp_path / "unread.sqlite"
    config = _settings(api_auth_required=True, ai_analysis_enabled=False)
    with (
        closing(SQLiteRepository(path)) as repo,
        closing(sqlite3.connect(path, timeout=0)) as peer,
        TestClient(create_app(config, repo), headers=HEADERS) as client,
    ):
        repo.upsert_sensor({"sensor_id": "s1"})
        key = _review_job(client)
        url = f"{JOBS}/{key}/discovery-queue"
        if saved:
            assert client.post(url).status_code == 200
        if lane == "flow":
            monkeypatch.setattr(store, "_IMAGE_BYTES", 4 * 1024 * 1024)
        binding = store.read_review(repo, key).binding
        query = "SELECT CAST(data AS BLOB) FROM objects WHERE kind=? AND id=?"
        original = peer.execute(query, (KIND, key)).fetchone()
        assert (original is not None) == saved
        failure = _change_prefix(repo, client, key, lane)
        expected = "CONFLICT" if saved else failure
        assert peer.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        with peer:
            peer.execute("CREATE TABLE witness(n INTEGER)")
            peer.execute("INSERT INTO witness VALUES(0)")
        # A rolled-back transaction can still leave an unfinished SELECT in a traceback.
        enabled = gc.isenabled()
        gc.disable()
        try:
            if operation in {"GET", "POST"}:
                result = client.request(operation, url)
                assert result.status_code == (413 if expected == "LIMIT" else 409)
                assert result.json()["error"]["code"] == f"REVIEW_{expected}"
            else:
                with pytest.raises(store.ReviewError) as held:
                    if operation == "read":
                        store.read_review(repo, key)
                    else:
                        store.publish_review(repo, key, binding=binding, payload=PAYLOAD)
                assert held.value.code == expected
            assert not repo.connection.in_transaction
            assert _writer_result(peer) == "COMMITTED"
            assert repo.connection.execute("SELECT n FROM witness").fetchone() == (1,)
            assert peer.execute(query, (KIND, key)).fetchone() == original
        finally:
            if enabled:
                gc.enable()


@pytest.mark.parametrize("lane", ["flow", "candidate"])
def test_sqlite_stream_leaves_transaction_cursor_reusable(lane: str) -> None:
    read = history._sqlite_flows if lane == "flow" else history._sqlite_candidates
    with closing(SQLiteRepository(":memory:")) as repo, closing(repo.connection.cursor()) as cursor:
        _seed(repo)
        db = repo.connection
        expected = read(db, JOB)
        assert expected
        assert cursor.execute("BEGIN IMMEDIATE") is cursor
        cursor.execute("INSERT INTO objects VALUES('caller','key','{}')")
        query = "SELECT data FROM objects WHERE kind='caller'"
        try:
            assert read(cursor, JOB) == expected
            assert db.in_transaction
            assert cursor.execute(query).fetchone() == ("{}",)
        finally:
            db.rollback()
        assert cursor.execute(query).fetchone() is None


@pytest.mark.parametrize("lane", ["flow", "candidate"])
def test_sqlite_borrowed_stream_releases_unread_rows_on_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lane: str
) -> None:
    read = history._sqlite_flows if lane == "flow" else history._sqlite_candidates
    primary = history.HistoricalReadError()
    transferred = []

    def observe(raw: bytes) -> str:
        if b'"id"' in raw:
            transferred.append(True)
        return raw.decode()

    def refuse(raw: str, *, max_bytes: int) -> dict[str, Any]:
        raise primary

    path = tmp_path / "borrowed.sqlite"
    with (
        closing(SQLiteRepository(path)) as repo,
        closing(sqlite3.connect(path, timeout=0)) as peer,
        closing(repo.connection.cursor()) as cursor,
    ):
        rows = [{"id": str(i)} for i in range(history.BATCH + 1)]
        repo.save_job(dict(_job(), flow_records=rows))
        repo.save_candidates(JOB, rows)
        assert peer.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        with peer:
            peer.execute("CREATE TABLE witness(n INTEGER)")
            peer.execute("INSERT INTO witness VALUES(0)")
        db = repo.connection
        db.text_factory = observe
        monkeypatch.setattr(history, "_decode", refuse)
        cursor.execute("BEGIN IMMEDIATE")
        cursor.execute("UPDATE witness SET n=10")
        try:
            with pytest.raises(history.HistoricalReadError) as caught:
                read(cursor, JOB)
            assert caught.value is primary and len(transferred) == history.BATCH
            assert db.in_transaction and db.execute("SELECT n FROM witness").fetchone() == (10,)
        finally:
            db.rollback()
        # Reusing the cursor before the independent COMMIT would hide a pinned SELECT.
        assert _writer_result(peer) == "COMMITTED"
        assert cursor.execute("SELECT n FROM witness").fetchone() == (1,)


@pytest.mark.parametrize("lane", ["flow", "candidate"])
def test_sqlite_stream_close_failure_does_not_replace_decode_failure(
    lane: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    closed = []
    primary = history.HistoricalReadError("BASELINE_SOURCE_LIMIT")

    class Cursor(sqlite3.Cursor):
        def close(self) -> None:
            super().close()
            closed.append(True)
            raise sqlite3.OperationalError("close failed")

    class Connection:
        def execute(self, query: str, args: tuple[Any, ...]) -> sqlite3.Cursor:
            return repo.connection.cursor(factory=Cursor).execute(query, args)

    def refuse(raw: str, *, max_bytes: int) -> dict[str, Any]:
        raise primary

    read = history._sqlite_flows if lane == "flow" else history._sqlite_candidates
    with closing(SQLiteRepository(":memory:")) as repo:
        _seed(repo)
        with repo.connection:
            repo.connection.execute("BEGIN")
            with monkeypatch.context() as patch:
                patch.setattr(history, "_decode", refuse)
                with pytest.raises((history.HistoricalReadError, sqlite3.Error)) as caught:
                    read(Connection(), JOB)
            assert closed == [True] and repo.connection.in_transaction
            assert caught.value is primary
            with pytest.raises(sqlite3.OperationalError, match="^close failed$"):
                read(Connection(), JOB)
            assert closed == [True, True] and repo.connection.in_transaction


def test_sqlite_record_meter_runs_before_transfer(tmp_path: Path) -> None:
    with closing(SQLiteRepository(tmp_path / "bounded.sqlite")) as repo:
        _seed(repo)
        db = repo.connection
        token = store.read_review(repo, JOB).binding
        db.execute("INSERT INTO objects(kind,id,data) VALUES(?,?,?)", (KIND, JOB, "é" * 180000))
        db.commit()
        trace: list[str] = []
        db.set_trace_callback(trace.append)
        for operation in (store.read_review, store.publish_review):
            with pytest.raises(store.ReviewError, match="^LIMIT$"):
                if operation is store.read_review:
                    store.read_review(repo, JOB)
                else:
                    store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
            assert not db.in_transaction
        statements = [stmt.lower() for stmt in trace if KIND in stmt]
        assert statements and all("length(cast(data as blob))" in stmt for stmt in statements)


@pytest.mark.parametrize("op", ["read", "publish", "delete"])
def test_sqlite_never_takes_custody_of_a_caller_transaction(op: str) -> None:
    with closing(SQLiteRepository(":memory:")) as repo:
        _seed(repo)
        db = repo.connection
        token = store.read_review(repo, JOB).binding
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT INTO objects VALUES('caller','key','{}')")
        try:
            if op == "delete":
                with pytest.raises(sqlite3.OperationalError):
                    repo.delete_job(JOB)
            else:
                with pytest.raises((store.ReviewError, sqlite3.Error)) as caught:
                    if op == "read":
                        store.read_review(repo, JOB)
                    else:
                        store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
                assert isinstance(caught.value, store.ReviewError)
                assert caught.value.code == "UNAVAILABLE"
            assert db.in_transaction
            assert db.execute("SELECT data FROM objects WHERE kind='caller'").fetchone() == ("{}",)
        finally:
            db.rollback()
        assert store.read_review(repo, JOB).saved is None
        assert db.execute("SELECT data FROM objects WHERE kind='caller'").fetchone() is None


@pytest.mark.parametrize("ignored", [True, False])
def test_sqlite_acknowledges_only_a_committed_insert(tmp_path: Path, ignored: bool) -> None:
    path = tmp_path / "fault.sqlite"
    with (
        closing(SQLiteRepository(path)) as repo,
        closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as observer,
    ):
        _seed(repo)
        db = repo.connection
        token = store.read_review(repo, JOB).binding
        db.execute(
            "CREATE TEMP TRIGGER fault BEFORE INSERT ON objects "
            "WHEN NEW.kind='c2-manual-review-v1' BEGIN SELECT RAISE(IGNORE); END"
            if ignored
            else "CREATE TEMP TRIGGER fault AFTER INSERT ON objects "
            "WHEN NEW.kind='c2-manual-review-v1' BEGIN SELECT RAISE(ABORT,'private'); END"
        )
        with pytest.raises((store.ReviewError, sqlite3.Error)) as caught:
            store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
        assert isinstance(caught.value, store.ReviewError)
        assert str(caught.value) == "UNAVAILABLE"
        assert not db.in_transaction
        query = "SELECT data FROM objects WHERE kind=? AND id=?"
        assert observer.execute(query, (KIND, JOB)).fetchone() is None
        db.execute("DROP TRIGGER fault")
        store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
        raw = observer.execute(query, (KIND, JOB)).fetchone()[0]
        assert hashlib.sha256(PAYLOAD).hexdigest() in raw and token in raw


def test_sqlite_delete_and_review_have_one_commit(tmp_path: Path) -> None:
    path = tmp_path / "delete.sqlite"
    with (
        closing(SQLiteRepository(path)) as repo,
        closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as observer,
    ):
        _seed(repo)
        token = store.read_review(repo, JOB).binding
        store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
        db = repo.connection
        db.execute(
            "CREATE TEMP TRIGGER fault AFTER DELETE ON objects "
            "WHEN OLD.kind='c2-manual-review-v1' BEGIN SELECT RAISE(ABORT,'fault'); END"
        )
        with pytest.raises(sqlite3.IntegrityError, match="fault"):
            repo.delete_job(JOB)
        assert not db.in_transaction
        sql = "SELECT kind FROM objects WHERE id=? AND kind IN ('job',?) ORDER BY kind"
        assert observer.execute(sql, (JOB, KIND)).fetchall() == [(KIND,), ("job",)]
        assert store.read_review(repo, JOB).saved == PAYLOAD
        db.execute("DROP TRIGGER fault")
        assert repo.delete_job(JOB)
        assert observer.execute(sql, (JOB, KIND)).fetchall() == []
        with pytest.raises(store.ReviewError, match="^NOT_FOUND$"):
            store.read_review(repo, JOB)
        assert not db.in_transaction


class _PG(ScriptedConnection):
    """Existing offline driver model, extended for historical named cursors."""

    def __init__(self) -> None:
        super().__init__(self._respond)
        job = _job()
        self.flows = [(json.dumps(row),) for row in job.pop("flow_records")]
        self.candidates: list[tuple[int, str, str]] = []
        self.metadata = json.dumps(dict(job, mode="LIVE"))
        self.review: str | None = None
        self.names: list[str] = []

    def cursor(self, name: str | None = None) -> ScriptedCursor:
        if name:
            self.names.append(name)
        return super().cursor()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        assert self.info.transaction_status == TS.IDLE and not self.autocommit
        old = self.review
        self.info.transaction_status = TS.INTRANS
        try:
            yield
        except BaseException:
            self.review = old
            self.rollback()
            raise
        self.commit()

    def _respond(self, sql: str, args: Any) -> tuple[list[tuple[Any, ...]], int]:
        if sql.startswith("SELECT data FROM controller_objects WHERE kind='job'"):
            return [(json.loads(self.metadata),)], 1
        if sql.startswith("DELETE FROM controller_objects WHERE kind='c2-manual-review-v1'"):
            assert args == (JOB,) and self.info.transaction_status == TS.INTRANS
            self.review = None
            return [], 1
        if sql.startswith("DELETE FROM controller_objects WHERE kind='job'"):
            return [], 1
        if sql.startswith("SELECT octet_length(data::text)"):
            return [(len(self.metadata),)], 1
        if sql.startswith("SELECT data::text FROM controller_objects WHERE kind='job'"):
            return [(self.metadata,)], 1
        if sql.startswith("SELECT id FROM controller_objects WHERE kind='job'"):
            return [(JOB,)], 1
        if sql.startswith("SELECT chunk_no"):
            return [(0,)], 1
        if sql.startswith("SELECT COALESCE(sum(jsonb_array_length"):
            return [(len(self.flows),)], 1
        if sql.startswith("SELECT COALESCE(sum(octet_length"):
            return [(len(json.dumps(self.flows)),)], 1
        if sql.startswith("SELECT count(*) FROM job_flow_record_chunks"):
            return [(0,)], 1
        if sql.startswith("SELECT COALESCE(max(octet_length"):
            return [(max(len(raw.encode()) for (raw,) in self.flows), 0)], 1
        if sql.startswith("SELECT j.value::text"):
            return self.flows, len(self.flows)
        return self._respond_candidates_and_review(sql, args)

    def _respond_candidates_and_review(
        self, sql: str, args: Any
    ) -> tuple[list[tuple[Any, ...]], int]:
        if sql.startswith("SELECT count(*),COALESCE(sum(octet_length"):
            lengths = [len(raw.encode()) for _, _, raw in self.candidates]
            return [(len(lengths), sum(lengths), max(lengths, default=0))], 1
        if sql.startswith("SELECT position,") and "FROM candidate_records" in sql:
            return list(self.candidates), len(self.candidates)
        if (
            sql.startswith("SELECT 1 FROM candidate_records")
            and "octet_length(candidate_id)" in sql
        ):
            assert args == (JOB, history.ROW_BYTES)
            if any(len(key.encode()) > args[1] for _, key, _ in self.candidates):
                return [(1,)], 1
            return [], 0
        if sql.startswith("SELECT CASE WHEN octet_length(data::text)"):
            assert args[1:] == (KIND, JOB)
            if self.review is None:
                return [], 0
            return [(self.review if len(self.review) <= args[0] else None,)], 1
        if "VALUES('pcap_export_cleanup'" in sql:
            return [], 1
        if sql.startswith("UPDATE controller_objects SET data=jsonb_set"):
            assert self.autocommit and args[1] == f"captures/{JOB}.pcap"
            return [], 1
        if sql.startswith("SELECT 1 FROM controller_objects WHERE kind='pcap_export_cleanup'"):
            assert self.autocommit and args[1] == f"captures/{JOB}.pcap"
            assert "data->>'state'='DELETING'" in sql and "NOT (data ? 'cleanup_claim')" in sql
            return [(1,)], 1
        if sql.startswith("INSERT INTO controller_objects"):
            assert args[:2] == (KIND, JOB) and self.review is None
            self.review = json.dumps(json.loads(args[2]))
            return [], 1
        return [], 0


def test_postgres_fenced_publication_and_replay_offline() -> None:
    db = _PG()
    repo = _runtime_repository(db)
    first = store.read_review(repo, JOB)
    assert first.saved is None and first.acquired.flows == _job()["flow_records"]
    assert db.names == ["h4_flows", "h4_candidates"]
    assert db.info.transaction_status == TS.IDLE
    db.calls.clear()
    store.publish_review(repo, JOB, binding=first.binding, payload=PAYLOAD)
    sql = [stmt for stmt, _ in db.calls]
    assert sql[0] == "SET LOCAL lock_timeout='5s'"
    lock = next(i for i, stmt in enumerate(sql) if stmt.endswith("FOR UPDATE"))
    meter = next(i for i, stmt in enumerate(sql) if "CASE WHEN octet_length" in stmt)
    assert 0 < lock < meter and sql[-1].startswith("INSERT INTO controller_objects")
    assert db.commits == 2 and db.review is not None
    assert store.read_review(repo, JOB).saved == PAYLOAD
    with pytest.raises(store.ReviewError, match="^CONFLICT$"):
        store.publish_review(repo, JOB, binding=first.binding, payload=b"{}")
    assert db.rollbacks == 1 and db.info.transaction_status == TS.IDLE
    db.review = "a" * 400000
    with pytest.raises(store.ReviewError, match="^LIMIT$"):
        store.read_review(repo, JOB)
    assert db.rollbacks == 2 and db.info.transaction_status == TS.IDLE


def test_postgres_deletion_follows_job_lock_and_preserves_caller_work() -> None:
    db = _PG()
    repo = _runtime_repository(db)
    first = store.read_review(repo, JOB)
    store.publish_review(repo, JOB, binding=first.binding, payload=PAYLOAD)
    db.calls.clear()
    db.info.transaction_status = TS.INTRANS
    with pytest.raises(store.ReviewError, match="^UNAVAILABLE$"):
        store.read_review(repo, JOB)
    with pytest.raises(store.ReviewError, match="^UNAVAILABLE$"):
        store.publish_review(repo, JOB, binding=first.binding, payload=PAYLOAD)
    with pytest.raises(RuntimeError, match="idle"):
        repo.delete_job(JOB)
    assert not db.calls and db.commits == 2 and db.rollbacks == 0
    assert db.info.transaction_status == TS.INTRANS
    db.rollback()
    assert repo.delete_job(JOB)
    assert db.review is None and db.commits == 3 and db.info.transaction_status == TS.IDLE
    queries = [sql for sql, _ in db.calls]
    lock = next(i for i, sql in enumerate(queries) if "kind='job' AND id=%s FOR UPDATE" in sql)
    review = next(i for i, sql in enumerate(queries) if KIND in sql)
    job = queries.index("DELETE FROM controller_objects WHERE kind='job' AND id=%s")
    assert lock < review < job


def test_dense_ancestor_chain_rejected_before_copy(monkeypatch: pytest.MonkeyPatch) -> None:
    # Each node fits the historical single-cell meter; expanded together these would
    # consume the space reserved for reacquisition. Charge repeated values in full.
    repo = MemoryRepository()
    _seed(repo)
    for i in range(12):
        key = JOB if i == 0 else str(i)
        parent = str(i + 1) if i < 11 else None
        repo.jobs[key] = dict(_job(), id=key, parent_job_id=parent, extra=[[]] * 46000)
    copied = []

    def observe(row: Any) -> Any:
        copied.append(True)
        return row

    monkeypatch.setattr(store, "deepcopy", observe)
    with pytest.raises(store.ReviewError, match="^LIMIT$"):
        store.read_review(repo, JOB)
    assert not copied


def test_saved_source_expansion_is_conflict_not_a_new_limit() -> None:
    repo = MemoryRepository()
    _seed(repo)
    token = store.read_review(repo, JOB).binding
    store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
    saved = repo._manual_reviews[JOB]
    original = repo.jobs[JOB]
    for index in range(6):
        key = JOB if not index else str(index)
        parent = str(index + 1) if index < 5 else None
        repo.jobs[key] = dict(original, id=key, parent_job_id=parent, extra=[{}] * 60000)
    with pytest.raises(store.ReviewError, match="^CONFLICT$"):
        store.read_review(repo, JOB)
    with pytest.raises(store.ReviewError, match="^CONFLICT$"):
        store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
    assert repo._manual_reviews[JOB] == saved
    repo.jobs[JOB] = original
    assert store.read_review(repo, JOB).saved == PAYLOAD


class _LineagePG(_PG):
    def __init__(self, nodes: list[dict[str, Any]]) -> None:
        super().__init__()
        self.nodes = {node["id"]: json.dumps(node) for node in nodes}
        self.reads: list[str] = []
        self.locks: list[str] = []

    def _respond(self, sql: str, args: Any) -> tuple[list[tuple[Any, ...]], int]:
        if "FROM controller_objects WHERE kind='job'" in sql:
            key = args[0]
            if key not in self.nodes:
                return [], 0
            raw = self.nodes[key]
            if sql.startswith("SELECT octet_length"):
                return [(len(raw.encode()),)], 1
            if sql.startswith("SELECT data::text"):
                self.reads.append(key)
                return [(raw,)], 1
            if sql.endswith("FOR UPDATE"):
                self.locks.append(key)
                return [(key,)], 1
        return super()._respond(sql, args)


def _lineage(length: int) -> list[dict[str, Any]]:
    row = _job()
    del row["flow_records"]
    return [
        dict(row, id=JOB if not i else str(i), parent_job_id=str(i + 1) if i + 1 < length else None)
        for i in range(length)
    ]


@pytest.mark.parametrize("backend", ["memory", "sqlite", "postgres"])
def test_expansion_stops_lineage_before_next_cell(
    backend: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    nodes = _lineage(6)
    for node in nodes:
        node["extra"] = [{"n": 0}] * 25000
        assert len(json.dumps(node)) <= history.METADATA_BYTES
    reads: list[str] = []
    if backend == "postgres":
        db = _LineagePG(nodes)
        with pytest.raises(store.ReviewError, match="^LIMIT$"):
            store.read_review(_runtime_repository(db), JOB)
        assert not db.locks and db.info.transaction_status == TS.IDLE
        reads = db.reads
    elif backend == "sqlite":
        with closing(SQLiteRepository(":memory:")) as sql:
            _seed(sql)
            for node in nodes:
                sql.save_job_metadata(node)
            trace: list[str] = []
            sql.connection.set_trace_callback(trace.append)
            with pytest.raises(store.ReviewError, match="^LIMIT$"):
                store.read_review(sql, JOB)
            assert not sql.connection.in_transaction
            reads = [stmt for stmt in trace if stmt.startswith("SELECT data FROM objects")]
    else:
        memory = MemoryRepository()
        for node in nodes:
            memory.jobs[node["id"]] = dict(node, flow_records=[])
        original = history._metadata

        def observe(raw: dict[str, Any]) -> dict[str, Any]:
            reads.append(raw["id"])
            return original(raw)

        monkeypatch.setattr(history, "_metadata", observe)
        with pytest.raises(store.ReviewError, match="^LIMIT$"):
            store.read_review(memory, JOB)
    # Three cells fit the 24 MiB image. Decode at most the first overflow.
    assert len(reads) == 4


def test_sqlite_saved_dense_lineage_drift_rolls_back_without_replacement() -> None:
    with closing(SQLiteRepository(":memory:")) as repo:
        _seed(repo)
        nodes = _lineage(16)
        for node in reversed(nodes):
            repo.save_job_metadata(node)
        token = store.read_review(repo, JOB).binding
        store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
        db = repo.connection
        query = "SELECT data FROM objects WHERE kind=? AND id=?"
        saved = db.execute(query, (KIND, JOB)).fetchone()
        assert saved is not None
        for node in nodes[1:]:
            repo.save_job_metadata(dict(node, extra=[{"n": 0}] * 25000))
        trace: list[str] = []
        db.set_trace_callback(trace.append)
        for write in (False, True):
            trace.clear()
            with pytest.raises(store.ReviewError, match="^CONFLICT$"):
                if write:
                    store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
                else:
                    store.read_review(repo, JOB)
            assert trace[0] == ("BEGIN IMMEDIATE" if write else "BEGIN")
            assert len([stmt for stmt in trace if stmt.startswith("SELECT data FROM objects")]) == 5
            assert not db.in_transaction and db.execute(query, (KIND, JOB)).fetchone() == saved


def test_literal_nan_is_invalid_even_before_sqlite_storage() -> None:
    # SQLite's indexed JSON expressions can reject this spelling at UPDATE.
    raw = json.dumps(_lineage(1)[0])[:-1] + ',"extra":NaN}'
    for decoder in (history._decode, history._review_metadata):
        with pytest.raises(ValueError, match="^BASELINE_SOURCE_INVALID$"):
            decoder(raw)


@pytest.mark.parametrize("extra", ['{"k":1,"k":2}', "1e999", "9223372036854775808"])
def test_plain_review_metadata_keeps_historical_validation(extra: str) -> None:
    with closing(SQLiteRepository(":memory:")) as repo:
        _seed(repo)
        raw = json.dumps(_lineage(1)[0])[:-1] + ',"extra":' + extra + "}"
        db = repo.connection
        db.execute("UPDATE objects SET data=? WHERE kind='job'", (raw,))
        db.commit()
        with pytest.raises(store.ReviewError, match="^INVALID$"):
            store.read_review(repo, JOB)
        assert not db.in_transaction


def test_postgres_locked_reread_replaces_each_discovery_cell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nodes = _lineage(6)
    db = _LineagePG(nodes)
    keys = list(db.nodes)
    original = history._pg_metadata

    class Tracked(dict[str, Any]):
        pass

    discovered: list[weakref.ReferenceType[Tracked]] = []
    live = []

    def observed(cursor: Any, key: str, **kwargs: Any) -> dict[str, Any] | None:
        if db.locks:
            live.append(sum(ref() is not None for ref in discovered))
            return original(cursor, key, **kwargs)
        value = original(cursor, key, **kwargs)
        assert value is not None
        tracked = Tracked(value)
        discovered.append(weakref.ref(tracked))
        return tracked

    monkeypatch.setattr(history, "_pg_metadata", observed)
    assert store.read_review(_runtime_repository(db), JOB).acquired.metadata == nodes
    assert db.reads == keys * 2 and db.locks == sorted(keys)
    assert live == list(range(len(keys), 0, -1))


def test_postgres_equal_locked_values_are_remetered_before_next_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Python equality does not imply equal object sizes. Exercise a tight budget
    # so a change of numeric representation alone crosses the image limit.
    monkeypatch.setattr(store, "_IMAGE_BYTES", 415000)
    nodes = _lineage(2)
    nodes[0]["extra"] = [1.0] * 12000
    db = _LineagePG(nodes)
    assert store.read_review(_runtime_repository(db), JOB).acquired.metadata == nodes

    class Changed(_LineagePG):
        def _respond(self, sql: str, args: Any) -> tuple[list[tuple[Any, ...]], int]:
            if sql.endswith("FOR UPDATE"):
                self.nodes[JOB] = json.dumps(dict(nodes[0], extra=[1] * 12000))
            return super()._respond(sql, args)

    changed = Changed(nodes)
    with pytest.raises(store.ReviewError, match="^LIMIT$"):
        store.read_review(_runtime_repository(changed), JOB)
    assert changed.reads == [JOB, "1", JOB]
    assert changed.locks == ["1", JOB] and changed.rollbacks == 1 and not changed.names


@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
@pytest.mark.parametrize("axis", ["flow", "candidate"])
def test_sql_expansion_budget_spans_lanes_and_stops_at_overflow(
    monkeypatch: pytest.MonkeyPatch, backend: str, axis: str
) -> None:
    extra: list[dict[str, Any]] = [{}] * 350
    job = dict(_job(), extra=extra)
    job["flow_records"] = [{"extra": extra}]
    candidates = [{"id": "first", "extra": extra}]
    # Each lane individually fits. Never decode an invalid tail after crossing
    # the cumulative limit at the first row of the indicated lane.
    if axis == "flow":
        job["flow_records"].append({"tail": "\x01"})
        monkeypatch.setattr(store, "_IMAGE_BYTES", 40000)
    else:
        candidates.append({"id": "tail", "tail": "\x01"})
        monkeypatch.setattr(store, "_IMAGE_BYTES", 65000)
    if backend == "sqlite":
        with closing(SQLiteRepository(":memory:")) as sql:
            sql.save_job(job)
            sql.save_candidates(JOB, candidates)
            with pytest.raises(store.ReviewError, match="^LIMIT$"):
                store.read_review(sql, JOB)
            assert not sql.connection.in_transaction
    else:
        db = _PG()
        db.flows = [(json.dumps(row),) for row in job.pop("flow_records")]
        db.metadata = json.dumps(job)
        db.candidates = [(i, str(row["id"]), json.dumps(row)) for i, row in enumerate(candidates)]
        with pytest.raises(store.ReviewError, match="^LIMIT$"):
            store.read_review(_runtime_repository(db), JOB)
        assert db.names == (["h4_flows"] if axis == "flow" else ["h4_flows", "h4_candidates"])
        assert db.rollbacks == 1 and db.info.transaction_status == TS.IDLE


@pytest.mark.parametrize("write", [False, True], ids=["read", "publish"])
def test_borrowed_flow_overflow_precedes_a_malformed_tail_like_sql(
    monkeypatch: pytest.MonkeyPatch, write: bool
) -> None:
    monkeypatch.setattr(store, "_IMAGE_BYTES", 40000)
    cells: list[dict[str, Any]] = [{}] * 350
    flows: list[dict[str, Any]] = [{"step": 0}, {"step": 1}, {"step": 2, "tail": "valid"}]
    job = dict(_lineage(1)[0], extra=cells)
    memory = MemoryRepository()
    memory.jobs[JOB] = dict(job, flow_records=flows)
    pg = _PG()
    pg.metadata = json.dumps(job)
    postgres = _runtime_repository(pg)
    with closing(SQLiteRepository(":memory:")) as sql:

        def persist() -> None:
            sql.save_job(dict(job, flow_records=flows))
            pg.flows = [(json.dumps(row),) for row in flows]

        persist()
        control = store.read_review(memory, JOB)
        assert control.acquired.flows == flows
        assert control == store.read_review(sql, JOB) == store.read_review(postgres, JOB)
        flows[2]["tail"] = "line\nbreak"
        persist()
        for repo in (sql, postgres, memory):
            with pytest.raises(store.ReviewError, match="^INVALID$"):
                store.read_review(repo, JOB)

        # Individually valid metadata and flow cells overflow together on step 1.
        flows[1]["cells"] = cells
        persist()
        assert history._expanded_size((job, flows[0])) < store._IMAGE_BYTES
        assert history._expanded_size((job, flows[0], flows[1])) > store._IMAGE_BYTES
        validated: list[int] = []
        charged: list[int] = []
        validate = baseline._validate_original
        size = history._expanded_size

        def observe_validation(value: object, **kwargs: Any) -> int:
            if any(value is row for row in flows):
                validated.append(id(value))
            return validate(value, **kwargs)

        def observe_size(value: object) -> int:
            if any(value is row for row in flows):
                charged.append(id(value))
            return size(value)

        monkeypatch.setattr(baseline, "_validate_original", observe_validation)
        monkeypatch.setattr(history, "_expanded_size", observe_size)
        monkeypatch.setattr(store, "deepcopy", lambda _: pytest.fail("premature detach"))
        for repo in (sql, postgres, memory):
            with pytest.raises(store.ReviewError) as caught:
                if write:
                    store.publish_review(repo, JOB, binding=control.binding, payload=PAYLOAD)
                else:
                    store.read_review(repo, JOB)
            assert caught.value.code == "LIMIT"
        assert validated == charged == [id(flows[0]), id(flows[1])]
        assert not memory._manual_reviews and pg.review is None
        assert not sql.connection.in_transaction and pg.info.transaction_status == TS.IDLE


@pytest.mark.parametrize("limit", [40000, 65000])
def test_inline_expansion_charged_after_metadata_and_flows_before_tail(
    monkeypatch: pytest.MonkeyPatch, limit: int
) -> None:
    repo = MemoryRepository()
    extra: list[dict[str, Any]] = [{}] * 350
    repo.jobs[JOB] = dict(_job(), extra=extra, flow_records=[{"extra": extra}])
    repo.candidates[JOB] = [{"id": "first", "extra": tuple(extra)}, {"id": "invalid\x01"}]
    monkeypatch.setattr(store, "_IMAGE_BYTES", limit)
    converted = []
    loads = json.loads

    def observe(raw: str, **kwargs: Any) -> Any:
        converted.append(len(raw))
        return loads(raw, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(json, "loads", observe)
        with pytest.raises(store.ReviewError, match="^LIMIT$"):
            store.read_review(repo, JOB)
    assert len(converted) <= (0 if limit == 40000 else 1)
    assert not repo._manual_reviews


def test_inline_row_limit_precedes_scalar_encoding(monkeypatch: pytest.MonkeyPatch) -> None:
    repo = MemoryRepository()
    _seed(repo)
    over = "🙂" * (history.ROW_BYTES + 1)
    repo.candidates[JOB][0]["extra"] = over
    encoded = []
    dumps = json.dumps

    def observe(value: Any, **kwargs: Any) -> str:
        if value is over:
            encoded.append(True)
        return dumps(value, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(json, "dumps", observe)
        with pytest.raises(store.ReviewError, match="^LIMIT$"):
            store.read_review(repo, JOB)
    assert not encoded


def test_sqlite_wide_raw_batch_fits_scratch_before_first_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # One non-BMP character can widen the whole transferred string to four
    # bytes per character. A historical 128-row fetch need not fit in scratch.
    monkeypatch.setattr(store, "_IMAGE_BYTES", 10000)
    row = {"wide": "🙂" + "a" * 60000}
    transferred: list[int] = []

    def observe(raw: bytes) -> str:
        text = raw.decode()
        if '"wide"' in text:
            transferred.append(sys.getsizeof(text))
        return text

    with closing(SQLiteRepository(":memory:")) as repo:
        _seed(repo)
        db = repo.connection
        db.execute(
            "UPDATE job_flow_records SET data=? WHERE job_id=?",
            (json.dumps([row] * 80, ensure_ascii=False), JOB),
        )
        db.commit()
        db.text_factory = observe
        with pytest.raises(store.ReviewError, match="^LIMIT$"):
            store.read_review(repo, JOB)
        assert not db.in_transaction
    assert 0 < sum(transferred) <= 2 * 1024 * 1024


def test_postgres_review_fetches_small_batches_only(monkeypatch: pytest.MonkeyPatch) -> None:
    db = _PG()
    db.candidates = [(i, str(i), json.dumps({"id": str(i)})) for i in range(130)]
    db.flows *= 65
    repo = _runtime_repository(db)
    batches: list[int] = []
    original = ScriptedCursor.fetchmany

    def observe(cursor: ScriptedCursor, size: int) -> list[tuple[Any, ...]]:
        if db.names:
            batches.append(size)
        return original(cursor, size)

    monkeypatch.setattr(ScriptedCursor, "fetchmany", observe)
    acquired = store.read_review(repo, JOB).acquired
    assert len(acquired.flows) == len(acquired.candidates) == 130
    assert batches and max(batches) * history.ROW_BYTES * 2 * 4 <= 2 * 1024 * 1024
    db.names.clear()
    batches.clear()
    with db.transaction(), db.cursor() as cursor:
        assert history._postgres_acquire(cursor, JOB, "COMPARISON") == acquired
    assert max(batches) == history.BATCH == 128


@pytest.mark.parametrize("field", ["position", "candidate_id"])
def test_sqlite_candidate_columns_bounded_before_transfer(field: str) -> None:
    transferred = []

    def observe(raw: bytes) -> str:
        if len(raw) > history.ROW_BYTES:
            transferred.append(len(raw))
        return raw.decode()

    with closing(SQLiteRepository(":memory:")) as repo:
        _seed(repo)
        db = repo.connection
        db.execute(
            "UPDATE candidate_records SET position=?"
            if field == "position"
            else "UPDATE candidate_records SET candidate_id=?",
            ("x" * (history.ROW_BYTES + 1),),
        )
        db.commit()
        db.text_factory = observe
        expected = "INVALID" if field == "position" else "LIMIT"
        with pytest.raises(store.ReviewError, match=f"^{expected}$"):
            store.read_review(repo, JOB)
        assert not transferred and not db.in_transaction


def test_postgres_candidate_key_bounded_before_named_cursor() -> None:
    db = _PG()
    db.candidates = [(0, "x" * (history.ROW_BYTES + 1), '{"id":"first"}')]
    with pytest.raises(store.ReviewError, match="^LIMIT$"):
        store.read_review(_runtime_repository(db), JOB)
    assert db.names == ["h4_flows"] and db.rollbacks == 1


def test_dense_overflow_cell_leaves_room_for_error_handling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Model a nearly exhausted image; reserve 4 MiB of the 16 MiB scratch for
    # the saved object, transaction and publication. Measure acquisition only.
    monkeypatch.setattr(store, "_IMAGE_BYTES", 1024)
    raw = json.dumps(
        dict(_lineage(1)[0], wide="🙂", extra=[{"": {}}] * 32600),
        separators=(",", ":"),
        ensure_ascii=False,
    )
    assert len(raw.encode()) <= history.METADATA_BYTES
    with closing(SQLiteRepository(":memory:")) as repo:
        _seed(repo)
        db = repo.connection
        db.execute("UPDATE objects SET data=? WHERE kind='job'", (raw,))
        db.commit()
        own = not tracemalloc.is_tracing()
        if own:
            tracemalloc.start()
        try:
            prior = tracemalloc.get_traced_memory()[1]
            with pytest.raises(store.ReviewError, match="^LIMIT$"):
                store.read_review(repo, JOB)
            peak = tracemalloc.get_traced_memory()[1] - prior
        finally:
            if own:
                tracemalloc.stop()
        assert not db.in_transaction
    assert peak <= 12 * 1024 * 1024


def test_detached_memory_list_growth_is_charged_before_copying_next_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = MemoryRepository()
    # Deepcopy appends each item, so the copied singletons have more capacity
    # than the original exact-length lists. Shared immutable scalars count too.
    rows = [{"extra": [[0] for _ in range(2000)]}, {"tail": True}]
    repo.jobs[JOB] = dict(_job(), flow_records=rows)
    monkeypatch.setattr(store, "_IMAGE_BYTES", 220000)
    copied_tail = []

    def observe(row: Any) -> Any:
        if "tail" in row:
            copied_tail.append(True)
        return deepcopy(row)

    monkeypatch.setattr(store, "deepcopy", observe)
    with pytest.raises(store.ReviewError, match="^LIMIT$"):
        store.read_review(repo, JOB)
    assert not copied_tail


@pytest.mark.parametrize("backend", ["memory", "sqlite", "postgres"])
@pytest.mark.parametrize("case", ["exact", "over", "cycle", "bad_id", "missing"])
def test_real_lineage_depth_limit_is_review_only(backend: str, case: str) -> None:
    nodes = _lineage(17 if case == "over" else 16)
    if case == "cycle":
        nodes[-1]["parent_job_id"] = JOB
    elif case == "bad_id":
        nodes[-1]["parent_job_id"] = "x" * 201
    elif case == "missing":
        nodes.pop()

    def check(repo: Any) -> None:
        if case == "exact":
            assert len(store.read_review(repo, JOB).acquired.metadata) == 16
        else:
            expected = "LIMIT" if case == "over" else "INVALID"
            with pytest.raises(store.ReviewError, match=f"^{expected}$"):
                store.read_review(repo, JOB)

    if backend == "postgres":
        db = _LineagePG(nodes)
        check(_runtime_repository(db))
        assert db.info.transaction_status == TS.IDLE
        if case == "over":
            assert len(db.reads) == 16 and not db.locks
            with db.transaction(), db.cursor() as cursor:
                with pytest.raises(history.HistoricalReadError, match="LINEAGE_INVALID$"):
                    history._postgres_acquire(cursor, JOB, "COMPARISON")
    elif backend == "sqlite":
        with closing(SQLiteRepository(":memory:")) as sql:
            _seed(sql)
            for node in nodes:
                sql.save_job_metadata(node)
            check(sql)
            assert not sql.connection.in_transaction
            if case == "over":
                with sql.connection:
                    sql.connection.execute("BEGIN")
                    with pytest.raises(history.HistoricalReadError, match="LINEAGE_INVALID$"):
                        history._sqlite_acquire(sql.connection, JOB, "COMPARISON")
    else:
        memory = MemoryRepository()
        for node in nodes:
            memory.jobs[node["id"]] = dict(node, flow_records=[])
        check(memory)
        if case == "over":
            with memory._lock, pytest.raises(history.HistoricalReadError, match="LINEAGE_INVALID$"):
                history._memory_acquire(memory.jobs, memory.candidates, JOB, "COMPARISON")


@pytest.mark.parametrize("invalid", [None, "é" * 180000], ids=["null", "wide"])
def test_invalid_memory_slot_is_not_free(invalid: Any) -> None:
    repo = MemoryRepository()
    _seed(repo)
    token = store.read_review(repo, JOB).binding
    repo._manual_reviews[JOB] = invalid
    code = "INVALID" if invalid is None else "LIMIT"
    with pytest.raises(store.ReviewError, match=f"^{code}$"):
        store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
    assert repo._manual_reviews[JOB] is invalid


def test_postgres_postcommit_ack_cannot_finish_new_caller_transaction() -> None:
    db = _PG()
    # Exercise ACK with a retained legacy upload, not an unfulfilled request.
    db.metadata = json.dumps(
        dict(json.loads(db.metadata), mode="PCAP_UPLOAD", source={"packet_bytes_retained": True})
    )
    repo: Any = _runtime_repository(db)
    first = store.read_review(repo, JOB)
    store.publish_review(repo, JOB, binding=first.binding, payload=PAYLOAD)
    called = []

    class LocalBlobs:
        def delete(self, key: str) -> None:
            called.append(key)
            db.cursor().execute("SELECT 'caller'")

    repo.blob_store = LocalBlobs()
    assert repo.delete_job(JOB)
    assert called and db.review is None
    assert called == [f"captures/{JOB}.pcap"]
    assert db.info.transaction_status == TS.INTRANS
    assert db.calls[-1][0] == "SELECT 'caller'"
    assert db.commits == 3 and db.rollbacks == 0
    db.rollback()


@pytest.mark.parametrize("blocked", [KIND, "job"])
def test_sqlite_silently_skipped_delete_does_not_split_the_pair(blocked: str) -> None:
    with closing(SQLiteRepository(":memory:")) as repo:
        _seed(repo)
        token = store.read_review(repo, JOB).binding
        store.publish_review(repo, JOB, binding=token, payload=PAYLOAD)
        db = repo.connection
        db.execute(
            "CREATE TEMP TRIGGER veto BEFORE DELETE ON objects "
            "WHEN OLD.kind='job' BEGIN SELECT RAISE(IGNORE); END"
            if blocked == "job"
            else "CREATE TEMP TRIGGER veto BEFORE DELETE ON objects "
            "WHEN OLD.kind='c2-manual-review-v1' BEGIN SELECT RAISE(IGNORE); END"
        )
        with pytest.raises(sqlite3.IntegrityError):
            repo.delete_job(JOB)
        assert not db.in_transaction
        assert store.read_review(repo, JOB).saved == PAYLOAD
