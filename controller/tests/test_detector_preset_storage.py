"""Preset compatibility, real SQLite rollback, and PG driver-boundary contracts."""

import importlib
import importlib.util
import json
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path

import psycopg
import pytest
from psycopg.pq import TransactionStatus

from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from tests import test_postgres_historical_ownership as ownership

pg = ownership.pg


def preset(identifier, *, default=False):
    return {"id": identifier, "name": identifier, "is_default": default, "weights": {"dns": 3}}


@pytest.fixture(params=["memory", "sqlite"])
def repository(request, tmp_path):
    repo = (
        MemoryRepository()
        if request.param == "memory"
        else SQLiteRepository(tmp_path / "presets.sqlite")
    )
    yield repo
    repo.close()


def test_crud_default_order_and_detached_values(repository):
    repo = repository
    first = preset("first", default=True)
    saved = repo.save_detector_weight_preset(first)
    first["weights"]["dns"] = 99
    saved["weights"]["dns"] = 100
    assert repo.get_detector_weight_preset("first") == preset("first", default=True)
    repo.save_detector_weight_preset(preset("second", default=True))
    assert [p["id"] for p in repo.list_detector_weight_presets()] == ["first", "second"]
    assert not repo.get_detector_weight_preset("first")["is_default"]
    updates = {"weights": {"dns": 7}}
    changed = repo.update_detector_weight_preset("first", updates, set_as_default=True)
    assert changed == {**preset("first", default=True), **updates}
    updates["weights"]["dns"] = 101
    changed["weights"]["dns"] = 102
    fetched = repo.get_detector_weight_preset("first")
    assert fetched["weights"] == {"dns": 7}
    fetched["weights"]["dns"] = 103
    listed = repo.list_detector_weight_presets()
    listed[0]["weights"]["dns"] = 104
    assert repo.get_detector_weight_preset("first")["weights"] == {"dns": 7}
    selected = repo.set_default_detector_weight_preset("second")
    selected["weights"]["dns"] = 105
    assert repo.get_detector_weight_preset("second") == preset("second", default=True)
    repo.save_detector_weight_preset(preset("first"))
    assert [p["id"] for p in repo.list_detector_weight_presets()] == ["first", "second"]
    before = repo.list_detector_weight_presets()
    assert repo.get_detector_weight_preset("missing") is None
    assert repo.update_detector_weight_preset("missing", {}, set_as_default=True) is None
    assert repo.set_default_detector_weight_preset("missing") is None
    assert repo.delete_detector_weight_preset("missing") is False
    assert repo.list_detector_weight_presets() == before
    assert repo.delete_detector_weight_preset("second") is True
    assert repo.list_detector_weight_presets() == [preset("first")]


def test_explicit_default_field_retains_backend_update_precedence(repository):
    repository.save_detector_weight_preset(preset("first", default=True))
    repository.save_detector_weight_preset(preset("second"))
    selected = repository.update_detector_weight_preset(
        "second", {"is_default": False}, set_as_default=True
    )
    # Existing SQLite applies updates after its default flag, unlike Memory/PG.
    assert selected["is_default"] is isinstance(repository, MemoryRepository)
    assert not repository.get_detector_weight_preset("first")["is_default"]


def raw_presets(path):
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as reader:
        return reader.execute(
            "SELECT id,data FROM objects WHERE kind='detector_weight_preset' ORDER BY id"
        ).fetchall()


def invoke(repo, operation):
    if operation == "save":
        return repo.save_detector_weight_preset(preset("third", default=True))
    if operation == "update":
        return repo.update_detector_weight_preset(
            "second", {"name": "changed"}, set_as_default=True
        )
    return repo.set_default_detector_weight_preset("second")


@pytest.mark.parametrize("operation", ["save", "update", "set-default"])
@pytest.mark.parametrize("fault", ["trigger", "serialize"])
def test_sqlite_failed_switch_is_atomic_visible_to_raw_reader_and_reusable(
    tmp_path, monkeypatch, operation, fault
):
    path = tmp_path / "rollback.sqlite"
    repo = SQLiteRepository(path)
    try:
        repo.save_detector_weight_preset(preset("first", default=True))
        repo.save_detector_weight_preset(preset("second"))
        before = raw_presets(path)
        serialize = repo._serialize
        calls = []
        failure = RuntimeError("preset serialization rejected")

        def fail_late(value):
            calls.append(value["id"])
            if len(calls) == 2:
                raise failure
            return serialize(value)

        if fault == "trigger":
            event = "INSERT" if operation == "save" else "UPDATE"
            target = "third" if operation == "save" else "second"
            repo.connection.execute(
                f"CREATE TEMP TRIGGER reject_preset BEFORE {event} ON objects "
                f"WHEN NEW.kind='detector_weight_preset' AND NEW.id='{target}' "
                "BEGIN SELECT RAISE(ABORT, 'preset trigger rejected'); END"
            )
            error = sqlite3.IntegrityError
        else:
            monkeypatch.setattr(repo, "_serialize", fail_late)
            error = RuntimeError
        with pytest.raises(error) as raised:
            invoke(repo, operation)
        if fault == "serialize":
            assert raised.value is failure
            assert len(calls) == 2  # A preceding write was already executed.
        else:
            assert "preset trigger rejected" in str(raised.value)
        # Observe before any writer read, cleanup, close, or repository initializer.
        assert raw_presets(path) == before
        assert not repo.connection.in_transaction
        if fault == "trigger":
            repo.connection.execute("DROP TRIGGER reject_preset")
        else:
            monkeypatch.setattr(repo, "_serialize", serialize)
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(invoke, repo, operation).result(timeout=5)
        assert result["is_default"]
        assert not repo.connection.in_transaction
        durable = [json.loads(raw) for _, raw in raw_presets(path)]
        assert [p["id"] for p in durable if p["is_default"]] == [result["id"]]
        reopened = SQLiteRepository(path)
        try:
            assert reopened.get_detector_weight_preset(result["id"]) == result
        finally:
            reopened.close()
    finally:
        repo.close()


@pytest.mark.parametrize("operation", ["update", "set-default"])
def test_sqlite_missing_preset_does_not_finish_existing_transaction(tmp_path, operation):
    repo = SQLiteRepository(tmp_path / "missing.sqlite")
    try:
        repo.connection.execute("INSERT INTO objects VALUES('probe','pending','{}')")
        if operation == "update":
            assert repo.update_detector_weight_preset("missing", {}) is None
        else:
            assert repo.set_default_detector_weight_preset("missing") is None
        assert repo.connection.in_transaction
        repo.connection.rollback()
    finally:
        repo.close()


def test_sqlite_delete_failure_releases_writer(tmp_path: Path) -> None:
    repo = SQLiteRepository(tmp_path / "delete.sqlite")
    try:
        repo.save_detector_weight_preset(preset("first"))
        repo.connection.execute(
            "CREATE TEMP TRIGGER reject_delete BEFORE DELETE ON objects "
            "BEGIN SELECT RAISE(ABORT, 'delete rejected'); END"
        )
        with pytest.raises(sqlite3.IntegrityError, match="delete rejected"):
            repo.delete_detector_weight_preset("first")
        assert not repo.connection.in_transaction
        assert raw_presets(tmp_path / "delete.sqlite")
        repo.connection.execute("DROP TRIGGER reject_delete")
        assert repo.delete_detector_weight_preset("first")
        assert not raw_presets(tmp_path / "delete.sqlite")
    finally:
        repo.close()


def lock_is_available_to_other_thread(lock):
    result = []

    def probe():
        acquired = lock.acquire(blocking=False)
        result.append(acquired)
        if acquired:
            lock.release()

    thread = threading.Thread(target=probe)
    thread.start()
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert len(result) == 1
    return result[0]


def test_lock_probe_distinguishes_held_reentrant_lock():
    lock = threading.RLock()
    assert lock_is_available_to_other_thread(lock)
    with lock:
        assert not lock_is_available_to_other_thread(lock)


def test_save_copy_holds_memory_and_sqlite_facade_lock(repository):
    observed = []

    class Observed(dict):
        def __deepcopy__(self, memo):
            observed.append(lock_is_available_to_other_thread(repository._lock))
            return deepcopy(dict(self), memo)

    repository.save_detector_weight_preset(Observed(preset("first")))
    assert observed == ([False, False] if isinstance(repository, MemoryRepository) else [False])


def test_sqlite_public_get_list_and_serializer_are_looked_up_at_call_time(tmp_path, monkeypatch):
    repo = SQLiteRepository(tmp_path / "seams.sqlite")
    try:
        repo.save_detector_weight_preset(preset("first"))
        calls = []
        get, listed, serialize = (
            repo.get_detector_weight_preset,
            repo.list_detector_weight_presets,
            repo._serialize,
        )

        def observed_get(identifier):
            calls.append("get")
            return get(identifier)

        def observed_list():
            calls.append("list")
            return listed()

        def observed_serialize(value):
            calls.append("serialize")
            return serialize(value)

        monkeypatch.setattr(repo, "get_detector_weight_preset", observed_get)
        monkeypatch.setattr(repo, "list_detector_weight_presets", observed_list)
        monkeypatch.setattr(repo, "_serialize", observed_serialize)
        selected = repo.set_default_detector_weight_preset("first")
        assert selected is not None and selected["is_default"]
        assert calls == ["get", "list", "serialize"]
    finally:
        repo.close()


@pytest.mark.parametrize("operation", ["save", "update", "set-default", "delete"])
@pytest.mark.parametrize("default", [False, True])
def test_postgres_driver_sql_order_audit_commit_and_dynamic_advisory_key(pg, operation, default):
    repo, conn = pg
    repo._DETECTOR_PRESET_ADVISORY_LOCK = 112738
    conn.rows = {"SELECT id,data": [("first", preset("first")), ("second", preset("second"))]}
    statements = []
    execute = conn.execute

    def observed(statement, parameters=()):
        statements.append((statement, parameters))
        return execute(statement, parameters)

    conn.execute = observed
    if operation == "save":
        assert repo.save_detector_weight_preset(preset("third", default=default))["id"] == "third"
    elif operation == "update":
        assert repo.update_detector_weight_preset("first", {}, set_as_default=default)
    elif operation == "delete":
        assert repo.delete_detector_weight_preset("first")
    else:
        assert repo.set_default_detector_weight_preset("first")["is_default"]
    assert [event[0] for event in conn.events] == ["commit"]
    assert conn.info.transaction_status == TransactionStatus.IDLE
    locks = [params for query, params in statements if "pg_advisory_xact_lock" in query]
    expected_lock = operation == "set-default" or (default and operation in {"save", "update"})
    assert locks == ([(112738,)] if expected_lock else [])
    if expected_lock:
        assert "pg_advisory_xact_lock" in statements[0][0]
    if operation in {"update", "set-default"} or (operation == "save" and default):
        assert any("FOR UPDATE" in query for query, _ in statements)
        assert sum("UPDATE controller_objects" in query for query, _ in statements) == 2
    audits = [query for query, _ in statements if "INSERT INTO audit_events" in query]
    assert len(audits) == (1 if operation in {"save", "update"} else 0)
    if audits:
        assert statements[-1][0] == audits[0]


@pytest.mark.parametrize("operation", ["update", "set-default"])
def test_postgres_driver_missing_commits_without_writes_or_audit(pg, operation):
    repo, conn = pg
    if operation == "update":
        assert repo.update_detector_weight_preset("missing", {}, set_as_default=True) is None
    else:
        assert repo.set_default_detector_weight_preset("missing") is None
    assert [event[0] for event in conn.events] == ["commit"]
    assert not any("UPDATE controller_objects" in q or "INSERT" in q for q in conn.queries)


@pytest.mark.parametrize("operation", ["save", "update"])
def test_postgres_driver_audit_failure_rolls_back_once_and_reuses(pg, operation):
    repo, conn = pg
    conn.rows = {"SELECT id,data": [("second", preset("second"))]}
    conn.failure_on = "INSERT INTO audit_events"
    with pytest.raises(psycopg.OperationalError, match="synthetic driver failure"):
        invoke(repo, operation)
    assert [event[0] for event in conn.events] == ["rollback"]
    assert conn.info.transaction_status == TransactionStatus.IDLE
    conn.failure_on = None
    with ThreadPoolExecutor(max_workers=1) as pool:
        assert pool.submit(invoke, repo, operation).result(timeout=5)


def test_postgres_save_copy_occurs_after_commit_outside_lock(pg):
    repo, conn = pg
    observed = []
    failure = RuntimeError("copy failed after durable save")

    class Uncopyable(dict):
        def __deepcopy__(self, memo):
            observed.append(lock_is_available_to_other_thread(repo._lock))
            assert [event[0] for event in conn.events] == ["commit"]
            raise failure

    with pytest.raises(RuntimeError) as raised:
        repo.save_detector_weight_preset(Uncopyable(preset("first")))
    assert raised.value is failure
    assert observed == [True]
    assert [event[0] for event in conn.events] == ["commit"]


@pytest.mark.parametrize(
    "operation,arguments,keywords",
    [
        ("save", ({"id": "delegated"},), {}),
        ("get", ("delegated",), {}),
        ("update", ("delegated", {"name": "changed"}), {"set_as_default": True}),
        ("list", (), {}),
        ("delete", ("delegated",), {}),
        ("set_default", ("delegated",), {}),
    ],
)
def test_memory_facade_delegates_to_preset_boundary_under_original_lock(
    monkeypatch, operation, arguments, keywords
):
    name = "c2hunter_controller._detector_preset_storage"
    assert importlib.util.find_spec(name) is not None, "preset storage boundary is missing"
    storage = importlib.import_module(name)
    repo = MemoryRepository()
    result = object()
    observed = []

    def helper(owner, *args, **kwargs):
        assert owner is repo
        assert not lock_is_available_to_other_thread(repo._lock)
        observed.append((args, kwargs))
        return result

    helper_name = f"memory_{operation}"
    assert hasattr(storage, helper_name), f"missing helper {helper_name}"
    monkeypatch.setattr(storage, helper_name, helper)
    suffix = "detector_weight_presets" if operation == "list" else "detector_weight_preset"
    assert getattr(repo, f"{operation}_{suffix}")(*arguments, **keywords) is result
    assert observed == [(arguments, keywords)]


@pytest.mark.parametrize(
    "operation,arguments,keywords",
    [
        ("save", ({"id": "delegated"},), {}),
        ("update", ("delegated", {"name": "changed"}), {"set_as_default": True}),
        ("delete", ("delegated",), {}),
        ("set_default", ("delegated",), {}),
    ],
)
def test_sqlite_facade_delegates_to_preset_boundary_under_original_lock(
    tmp_path, monkeypatch, operation, arguments, keywords
):
    storage = importlib.import_module("c2hunter_controller._detector_preset_storage")
    repo = SQLiteRepository(tmp_path / "boundary.sqlite")
    result = object()
    observed = []

    def helper(owner, *args, **kwargs):
        assert owner is repo
        assert not lock_is_available_to_other_thread(repo._lock)
        observed.append((args, kwargs))
        return result

    try:
        helper_name = f"sqlite_{operation}"
        assert hasattr(storage, helper_name), f"missing helper {helper_name}"
        monkeypatch.setattr(storage, helper_name, helper)
        assert (
            getattr(repo, f"{operation}_detector_weight_preset")(*arguments, **keywords) is result
        )
        assert observed == [(arguments, keywords)]
    finally:
        repo.close()


@pytest.mark.parametrize(
    "operation,arguments,keywords",
    [
        ("save", ({"id": "delegated"},), {}),
        ("update", ("delegated", {"name": "changed"}), {"set_as_default": True}),
        ("delete", ("delegated",), {}),
        ("set_default", ("delegated",), {}),
    ],
)
def test_postgres_facade_captures_connection_before_lock_and_delegates_under_lock(
    pg, monkeypatch, operation, arguments, keywords
):
    storage = importlib.import_module("c2hunter_controller._detector_preset_storage")
    repo, conn = pg
    result = object()
    observed = []

    def capture(owner):
        assert owner is repo
        assert lock_is_available_to_other_thread(repo._lock)
        observed.append("capture")
        return conn

    def helper(owner, connection, *args, **kwargs):
        assert owner is repo and connection is conn
        assert not lock_is_available_to_other_thread(repo._lock)
        observed.append((args, kwargs))
        return result

    helper_name = f"postgres_{operation}"
    assert hasattr(storage, helper_name), f"missing helper {helper_name}"
    monkeypatch.setattr(storage, helper_name, helper)
    monkeypatch.setattr(type(repo), "connection", property(capture))
    actual = getattr(repo, f"{operation}_detector_weight_preset")(*arguments, **keywords)
    if operation == "save":
        assert actual == arguments[0] and actual is not arguments[0]
    else:
        assert actual is result
    assert observed == ["capture", (arguments, keywords)]
