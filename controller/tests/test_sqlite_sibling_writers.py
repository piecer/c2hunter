"""A failed sibling must not turn the next standalone write into borrowed work."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from test_pcap_offset_index_live import _pcap, _save

from c2hunter_controller.pcap_export_store import ExportQueueStorageError
from c2hunter_controller.pcap_offset_index_queue import IndexAdmission
from c2hunter_controller.repositories import SQLiteRepository

# Reject the last write where possible: e.g. after a blob or a queue row changed.
_INTENT = "UPDATE ON objects WHEN NEW.kind='sensor_pcap'"
_DELETE_EXPORT = "DELETE ON objects WHEN OLD.kind='export'"
_ABORT_AT = {
    "allowlist": "DELETE ON objects WHEN OLD.kind='allowlist'",
    "audit": "INSERT ON audit_events",
    "preset": "DELETE ON objects WHEN OLD.kind='detector_weight_preset'",
    "claim": "INSERT ON objects WHEN NEW.kind='candidate-misp-action'",
    "capture": "UPDATE ON pcap_capture_source_versions",
    "orphans": _DELETE_EXPORT,
    "compensate": _DELETE_EXPORT,
    "live-admit": _INTENT,
    "live-defer": _INTENT,
    "live-claim": "UPDATE ON pcap_offset_index_jobs",
    "live-heartbeat": "UPDATE ON pcap_offset_index_jobs",
    "live-complete": _INTENT,
    "live-fail": _INTENT,
    "live-recover": _INTENT,
    "live-cleanup": "DELETE ON pcap_offset_index_jobs",
}


@pytest.fixture(scope="module")
def empty_database(tmp_path_factory: pytest.TempPathFactory) -> bytes:
    # Pay for schema creation once, never share a live database between cases.
    path = tmp_path_factory.mktemp("schema") / "empty.db"
    SQLiteRepository(path).close()
    return path.read_bytes()


@pytest.fixture
def path(tmp_path: Path, empty_database: bytes) -> Path:
    database = tmp_path / "siblings.db"
    database.write_bytes(empty_database)
    return database


def _live_writer(repo: SQLiteRepository, name: str) -> Callable[[], object]:
    _save(repo, _pcap())
    segment = "segment-1"

    def admit() -> IndexAdmission:
        capacity = 0 if name == "live-defer" else 1
        return repo.admit_live_segment_index(segment, capacity=capacity, max_attempts=1)

    if name in {"live-admit", "live-defer"}:
        return admit
    assert admit() is IndexAdmission.QUEUED
    now = datetime.now(UTC) + timedelta(seconds=1)
    if name == "live-claim":
        return lambda: repo.claim_live_segment_index(now=now, lease_seconds=10)
    task = repo.claim_live_segment_index(now=now, lease_seconds=10)
    assert task is not None and task.lease_token is not None
    token = task.lease_token
    if name == "live-heartbeat":
        return lambda: repo.heartbeat_live_segment_index(
            segment, attempt=task.attempt, lease_token=token, now=now, lease_seconds=20
        )
    if name == "live-fail":
        return lambda: repo.fail_live_segment_index(
            segment,
            attempt=task.attempt,
            lease_token=token,
            transient=False,
            error_code="TEST",
            now=now,
            retry_base_seconds=1,
        )
    if name == "live-recover":
        return lambda: repo.recover_live_segment_indexes(now=now + timedelta(seconds=11))

    def complete() -> bool:
        return repo.complete_live_segment_index(
            segment, attempt=task.attempt, lease_token=token, now=now
        )

    if name == "live-complete":
        return complete
    assert name == "live-cleanup" and complete()
    return lambda: repo.cleanup_terminal_live_segment_indexes(before=now, limit=1)


def _prepare(repo: SQLiteRepository, name: str) -> Callable[[], object]:
    repo.save_job({"id": "job", "status": "CREATED"})
    repo.save_payload_signature({"id": "signature"})
    if name.startswith("live-"):
        return _live_writer(repo, name)
    if name == "allowlist":
        repo.save_allowlist({"id": "entry"})
        return lambda: repo.delete_allowlist("entry")
    if name == "audit":
        return lambda: repo.append_audit_event("test", "job", {})
    if name == "preset":
        repo.save_detector_weight_preset({"id": "preset"})
        return lambda: repo.delete_detector_weight_preset("preset")
    if name == "claim":
        return lambda: repo.claim_candidate_misp_action({"id": "action"})
    if name == "capture":
        repo.save_job_capture("job", b"original")
        return lambda: repo.save_job_capture("job", b"replacement")
    export = {
        "id": "export",
        "job_id": "job",
        "attempt": 1,
        "lease_token": "lease",
        "created_at": "2020-01-01T00:00:00+00:00",
        "published": False,
        "object_key": "key",
    }
    assert repo.save_export(export, b"report") is not None
    if name == "compensate":
        return lambda: repo.compensate_pcap_export_artifact(
            "export", attempt=1, lease_token="lease", artifact=export
        )
    assert name == "orphans"
    return lambda: repo.cleanup_pcap_export_orphans(
        now=datetime.now(UTC), max_age_seconds=1, limit=1
    )


type Snapshot = tuple[list[tuple[object, ...]], ...]


def _rows(db: sqlite3.Connection) -> Snapshot:
    return tuple(
        db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
        for table in (
            "objects",
            "audit_events",
            "job_capture_blobs",
            "pcap_capture_source_versions",
            "pcap_offset_index_jobs",
            "export_blobs",
        )
    )


def _durable(path: Path) -> Snapshot:
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=0)) as reader:
        return _rows(reader)


def _reject(db: sqlite3.Connection, name: str) -> None:
    db.execute(
        f"CREATE TEMP TRIGGER reject AFTER {_ABORT_AT[name]} "
        "BEGIN SELECT RAISE(ABORT,'sibling rejected'); END"
    )


def _failure(name: str, write: Callable[[], object]) -> sqlite3.Error:
    if name in {"orphans", "compensate"}:
        with pytest.raises(ExportQueueStorageError) as wrapped:
            write()
        cause = wrapped.value.__cause__
        assert isinstance(cause, sqlite3.Error)
        return cause
    with pytest.raises(sqlite3.Error) as failure:
        write()
    return failure.value


def _lock_free(repo: SQLiteRepository) -> bool:
    if not repo._lock.acquire(blocking=False):
        return False
    repo._lock.release()
    return True


def _fault(
    repo: SQLiteRepository, path: Path, name: str, write: Callable[[], object], fault: str
) -> None:
    db = repo.connection
    db.execute("PRAGMA busy_timeout=0")
    assert db.execute("PRAGMA journal_mode").fetchone() == ("delete",)
    assert not db.in_transaction
    with closing(sqlite3.connect(path, timeout=0)) as peer, ThreadPoolExecutor(1) as pool:
        if fault == "abort":
            _reject(db, name)
        elif fault == "writer-busy":
            peer.execute("BEGIN IMMEDIATE")
        else:
            peer.execute("BEGIN")
            assert peer.execute("SELECT id FROM objects").fetchall()
        finishes: list[tuple[str, bool]] = []

        def trace(sql: str) -> None:
            if sql in {"COMMIT", "ROLLBACK"}:
                finishes.append((sql, pool.submit(_lock_free, repo).result(timeout=5)))

        db.set_trace_callback(trace)
        try:
            error = _failure(name, write)
        finally:
            db.set_trace_callback(None)
            peer.rollback()
        assert pool.submit(_lock_free, repo).result(timeout=5)
        if fault == "abort":
            assert error.sqlite_errorcode == sqlite3.SQLITE_CONSTRAINT_TRIGGER
            db.execute("DROP TRIGGER reject")
        else:
            assert error.sqlite_errorcode == sqlite3.SQLITE_BUSY
        # A busy explicit BEGIN did not acquire a transaction. Implicit DML did.
        expected = [] if (name, fault) == ("compensate", "writer-busy") else [("ROLLBACK", False)]
        if fault == "commit-busy":
            expected.insert(0, ("COMMIT", False))
        assert finishes == expected
        peer.execute("BEGIN IMMEDIATE")
        peer.rollback()


@pytest.mark.parametrize("name", _ABORT_AT)
@pytest.mark.parametrize("fault", ["abort", "writer-busy", "commit-busy"])
def test_failed_sibling_releases_writer(path: Path, name: str, fault: str) -> None:
    with closing(SQLiteRepository(path)) as repo:
        write = _prepare(repo, name)
        before = _durable(path)
        _fault(repo, path, name, write, fault)
        assert _durable(path) == before
        assert not repo.connection.in_transaction and _rows(repo.connection) == before

        # These operations intentionally borrow an active transaction. A leaked
        # transaction would acknowledge them without persisting their changes.
        if name == "allowlist":
            repo.save_payload_signature({"id": "signature", "version": 2})
            assert _durable(path) == _rows(repo.connection) != before
            assert repo.delete_payload_signature("signature")
        else:
            repo.save_job_metadata({"id": "job", "status": "RUNNING"})
        after = _durable(path)
        assert after == _rows(repo.connection) != before
        assert not repo.connection.in_transaction
        write()
        retried = _durable(path)
        assert retried == _rows(repo.connection) != after
        assert not repo.connection.in_transaction
    assert _durable(path) == retried


@pytest.mark.parametrize("name", [name for name in _ABORT_AT if name != "compensate"])
@pytest.mark.parametrize("failure", [False, True])
def test_sibling_borrows_real_transaction(path: Path, name: str, failure: bool) -> None:
    with closing(SQLiteRepository(path)) as repo:
        write = _prepare(repo, name)
        db = repo.connection
        before = _durable(path)
        if failure:
            _reject(db, name)
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT INTO objects VALUES('private','caller','{}')")
        private = _rows(db)
        if failure:
            assert _failure(name, write).sqlite_errorcode == sqlite3.SQLITE_CONSTRAINT_TRIGGER
            assert _rows(db) == private  # No partial blob, task or export deletion.
        else:
            write()
            assert _rows(db) != private
        assert db.in_transaction and _durable(path) == before
        if failure:
            db.commit()
        else:
            db.rollback()
        expected = private if failure else before
        assert _durable(path) == expected
    assert _durable(path) == expected


def test_compensation_keeps_explicit_begin_ownership(path: Path) -> None:
    with closing(SQLiteRepository(path)) as repo:
        compensate = _prepare(repo, "compensate")
        db = repo.connection
        before = _durable(path)
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT INTO objects VALUES('private','caller','{}')")
        private = _rows(db)
        assert "within a transaction" in str(_failure("compensate", compensate))
        assert db.in_transaction and _rows(db) == private and _durable(path) == before
        db.rollback()
        compensate()
        assert _durable(path) == _rows(db) != before


def test_compensation_preserves_keyless_published_winner(path: Path) -> None:
    with closing(SQLiteRepository(path)) as repo:
        repo.save_job({"id": "job"})
        artifact = repo.save_export(
            {"id": "export", "job_id": "job", "attempt": 1, "lease_token": "lease"}, b"report"
        )
        assert artifact is not None
        with repo.connection as db:
            db.execute(
                "INSERT INTO pcap_export_jobs(export_id,principal_scope,request_fingerprint,"
                "coalesce_fingerprint,status,queued_at,data) "
                "VALUES('export','local','req','key','COMPLETED','2026-01-01',?)",
                (json.dumps({**artifact, "status": "COMPLETED"}),),
            )
        before = _durable(path)
        repo.compensate_pcap_export_artifact(
            "export", attempt=1, lease_token="lease", artifact=artifact
        )
        assert not db.in_transaction and _durable(path) == before
    assert _durable(path) == before
