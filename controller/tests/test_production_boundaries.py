"""Storage adapter wiring without a PostgreSQL or MinIO service."""

import sys
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from c2hunter_controller import production


def test_minio_store_is_reexported_from_its_adapter():
    assert production.MinioBlobStore.__module__ == "c2hunter_controller.minio_blob_store"
    from c2hunter_controller import minio_blob_store

    assert production.MinioBlobStore is minio_blob_store.MinioBlobStore
    assert production.logger is minio_blob_store.logger
    assert production._is_missing_object_error is minio_blob_store._is_missing_object_error


def test_capture_source_is_resolved_after_get_object(monkeypatch):
    events = []
    failure = RuntimeError("construction failed")

    def construct(stream, version_id, *, release_conn):
        assert stream is response and version_id == "etag:version"
        assert release_conn is response.release_conn
        events.append("construct")
        raise failure

    response = SimpleNamespace(
        headers={"ETag": '"version"'},
        close=lambda: events.append("close"),
        release_conn=lambda: events.append("release"),
    )

    def get_object(bucket, key):
        events.append((bucket, key))
        monkeypatch.setattr(production, "CaptureSource", construct)
        return response

    def client(address, *, access_key, secret_key, secure):
        assert (address, access_key, secret_key, secure) == ("storage.invalid", "", "", True)
        return SimpleNamespace(get_object=get_object)

    monkeypatch.setitem(sys.modules, "minio", SimpleNamespace(Minio=client))
    store = production.MinioBlobStore("https://storage.invalid", "", "", "bucket")
    with pytest.raises(RuntimeError) as raised:
        store.open("capture")
    assert raised.value is failure
    assert events == [("bucket", "capture"), "construct", "close", "release"]


def test_migrations_are_separate_from_runtime_connection_management():
    repository = production.PostgresRepository
    for method in (
        repository.initialize_schema,
        repository._initialize_schema,
        repository._migrate_legacy_candidates,
        repository._ensure_candidate_query_indexes,
    ):
        assert method.__module__ == "c2hunter_controller._postgres_schema"
    assert repository.connection.fget.__module__ == production.__name__
    assert repository._shared_cursor.__module__ == production.__name__


def test_migration_uses_late_hooks_and_leaves_runtime_connection_alone(monkeypatch):
    from c2hunter_controller import postgres_index_maintenance

    events = []
    queries = []
    rows = iter([[], [("a",), ("z",)]])
    recorded_cursor = SimpleNamespace(
        execute=queries.append, fetchone=lambda: (True,), fetchall=lambda: next(rows)
    )
    owned = SimpleNamespace(
        cursor=lambda: nullcontext(recorded_cursor),
        commit=lambda: events.append("commit"),
        rollback=lambda: events.append("rollback"),
        close=lambda: events.append("close"),
    )
    runtime = SimpleNamespace(closed=False)
    blob = production.MinioBlobStore.__new__(production.MinioBlobStore)
    repository = production.PostgresRepository("unused", blob)
    repository._connection = runtime

    def connect(url, *, autocommit):
        assert (url, autocommit) == ("unused", False)
        monkeypatch.setattr(repository, "_migrate_legacy_candidates", legacy)
        return owned

    def legacy(cursor, job_ids):
        assert cursor is recorded_cursor and job_ids == ["a", "z"]
        events.append("legacy")
        monkeypatch.setattr(repository, "_ensure_candidate_query_indexes", indexes)

    def indexes(connection):
        assert connection is owned
        events.append("indexes")
        monkeypatch.setattr(production.historical_sql, "initialize_postgres", historical)

    def historical(connection):
        assert connection is owned
        events.append("historical")
        monkeypatch.setattr(postgres_index_maintenance, "remove_redundant_indexes", maintain)

    def maintain(cursor, *, lock_timeout_seconds):
        assert cursor is recorded_cursor and lock_timeout_seconds == 12
        events.append("maintain")
        monkeypatch.setattr(production.postgres_schema, "verify_layout", verify)

    def verify(cursor):
        assert cursor is recorded_cursor
        assert not any("INSERT INTO controller_schema_version" in query for query in queries)
        events.append("verify")

    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(connect=connect))
    repository.initialize_schema(lock_timeout_seconds=12)
    assert events == [
        "rollback",  # Session lock survives the probe transaction.
        "commit",  # Clear readiness before any migration work.
        "commit",  # Release DDL locks before fencing parents.
        "legacy",
        "commit",
        "indexes",
        "historical",
        "maintain",
        "verify",
        "commit",
        "close",
    ]
    assert queries[-1] == "INSERT INTO controller_schema_version(version) VALUES (1)"
    assert repository.connection is runtime
    assert not runtime.closed
