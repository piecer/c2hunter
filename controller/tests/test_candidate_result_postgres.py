"""Native PostgreSQL candidate-result contracts in invocation-owned schemas."""

import importlib
import inspect
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import psycopg
import pytest
from psycopg.pq import TransactionStatus as TS
from test_candidate_result_storage import (
    METHODS,
    MODULE,
    QUERY,
    READERS,
    available_to_peer,
    page,
    read_result,
    seed,
)

from c2hunter_controller import production
from c2hunter_controller.production import PostgresRepository
from c2hunter_controller.repositories import Repository
from tests import test_postgres_schema_lifecycle as lifecycle
from tests.test_candidate_workflow_postgres import ObservedConnection, ObservedCursor, state

database = lifecycle.database


@pytest.fixture
def stored(database):
    expected = os.environ.get("CANDIDATE_RESULT_SOURCE_ROOT")
    if expected:
        assert Path(production.__file__).resolve().is_relative_to(Path(expected).resolve())
    dsn, control = database
    repository = lifecycle.repository(dsn)
    repository.initialize_schema()
    try:
        seed(repository)
        observed = ObservedConnection(repository.connection)
        repository._connection = observed
        yield repository, observed, control, dsn
    finally:
        repository.close()


def test_postgres_result_signature_and_static_contract():
    for method in METHODS:
        assert inspect.signature(getattr(PostgresRepository, method)) == inspect.signature(
            getattr(Repository, method)
        )
    assert isinstance(
        inspect.getattr_static(PostgresRepository, "_candidate_query_parts"), staticmethod
    )


@pytest.mark.parametrize("method", [*METHODS, "_candidate_query_parts"])
def test_postgres_facade_delegates_result_body(stored, monkeypatch, method):
    storage = importlib.import_module(MODULE)
    helper = "postgres_" + method.lstrip("_")
    assert hasattr(storage, helper), helper
    repository, _, _, _ = stored
    failure = RuntimeError("reached extracted PostgreSQL result body")

    def reached(*args, **kwargs):
        if method != "_candidate_query_parts":
            assert args[0] is repository
        free = method in {
            "query_candidates",
            "query_candidate_page",
            "query_candidate_refs",
            "_candidate_query_parts",
        }
        assert available_to_peer(repository._lock) is free
        raise failure

    monkeypatch.setattr(storage, helper, reached)
    args, kwargs = METHODS.get(method, ((0, None, True), {}))
    with pytest.raises(RuntimeError) as caught:
        getattr(repository, method)(*args, **kwargs)
    assert caught.value is failure


def test_postgres_result_values_replacement_groups_and_indexed_filters(stored):
    repository, connection, control, _ = stored
    values = [
        {"id": "z", "score": 80, "candidate_ip": "1", "last_seen": "1", "nested": []},
        {"id": "a", "score": 50, "candidate_ip": "1", "last_seen": "2"},
        {"id": "b", "score": 50, "candidate_ip": "2", "last_seen": "2"},
        {"id": "hidden", "score": 90, "excluded": True, "severity": "HIGH"},
    ]
    repository.save_candidates("job", values)
    assert repository.get_candidates("job") == values
    assert repository.get_candidate("old") is None
    assert repository.get_candidates("missing") == []
    assert repository.get_candidate("missing") is None
    assert repository.query_candidates(severity="HIGH", include_suppressed=True) == [
        ("job", values[3])
    ]
    assert page(repository, include_suppressed=False) == (
        [("job", {**values[1], "occurrence_count": 2, "duplicate_count": 1}), ("job", values[2])],
        2,
    )
    assert repository.query_candidate_refs(**QUERY) == [
        (v["id"], v.get("excluded", False)) for v in values
    ]
    assert repository.query_candidates() == [("job", value) for value in values[:3]]
    assert page(repository, severity="HIGH") == ([("job", values[3])], 1)
    assert page(repository, severity="HIGH", include_suppressed=False) == ([], 0)
    values[0]["nested"].append("mutated")
    assert repository.get_candidate("z")[1]["nested"] == []
    returned = repository.get_candidates("job")
    returned[0]["nested"].append("mutated")
    assert repository.get_candidate("z")[1]["nested"] == []
    before = state(control)
    with pytest.raises(ValueError, match="^candidate parent job not found$"):
        repository.save_candidates("missing", [])
    assert state(control) == before
    repository.save_job({"id": "other"})
    with pytest.raises(psycopg.errors.UniqueViolation):
        repository.save_candidates("other", [{"id": "a"}])
    assert repository.get_candidates("other") == []
    repository.save_candidates("job", [])
    assert repository.list_candidate_sets() == {}
    assert connection.info.transaction_status == TS.IDLE


@pytest.mark.parametrize("reader", READERS)
@pytest.mark.parametrize("borrowed", [False, True], ids=["owned", "borrowed"])
@pytest.mark.parametrize("fail", [False, True], ids=["success", "native-error"])
def test_postgres_native_reader_transaction_ownership(stored, monkeypatch, reader, borrowed, fail):
    repository, connection, control, _ = stored
    before = state(control)
    expected = read_result(repository, reader)
    connection.finishes.clear()
    if borrowed:
        connection.execute("BEGIN")
        connection.execute(
            "INSERT INTO controller_objects(kind,id,data) VALUES('probe','borrowed','{}'::jsonb)"
        )
    fired = []
    original = ObservedCursor.execute

    def execute(cursor, query, parameters=()):
        if fail and "candidate_records" in str(query):
            fired.append("native-division-by-zero")
            cursor.native.execute("SELECT 1/0")
        return original(cursor, query, parameters)

    with monkeypatch.context() as scoped:
        scoped.setattr(ObservedCursor, "execute", execute)
        if fail:
            with pytest.raises(psycopg.errors.DivisionByZero):
                read_result(repository, reader)
        else:
            assert read_result(repository, reader) == expected
    assert fired == (["native-division-by-zero"] if fail else [])
    assert state(control) == before
    if borrowed:
        assert connection.finishes == []
        assert connection.info.transaction_status == (TS.INERROR if fail else TS.INTRANS)
        connection.rollback()
    else:
        assert connection.finishes == ["rollback" if fail else "commit"]
        assert connection.info.transaction_status == TS.IDLE
    assert read_result(repository, reader) == expected


@pytest.mark.parametrize("fault", ["serialize", "insert", "audit-json", "audit-sql", "commit"])
def test_postgres_native_late_save_failure_is_atomic(stored, monkeypatch, fault):
    repository, connection, control, _ = stored
    before = state(control)
    original = repository._json
    failure = RuntimeError("late candidate JSON failure")
    fired = []

    def encode(value):
        if (fault == "serialize" and isinstance(value, dict) and value.get("id") == "bad") or (
            fault == "audit-json" and isinstance(value, list)
        ):
            fired.append(fault)
            assert not available_to_peer(repository._lock)
            assert state(control) == before
            count = connection.execute("SELECT count(*) FROM candidate_records").fetchone()[0]
            assert count == (0 if fault == "serialize" else 2)
            raise failure
        return original(value)

    try:
        if fault in {"serialize", "audit-json"}:
            monkeypatch.setattr(repository, "_json", encode)
        elif fault == "insert":
            control.execute(
                "CREATE FUNCTION reject_candidate() RETURNS trigger LANGUAGE plpgsql AS $$ "
                "BEGIN IF NEW.candidate_id='bad' THEN RAISE EXCEPTION 'late insert'; END IF; "
                "RETURN NEW; END $$"
            )
            control.execute(
                "CREATE TRIGGER reject_candidate BEFORE INSERT ON candidate_records "
                "FOR EACH ROW EXECUTE FUNCTION reject_candidate()"
            )
        elif fault == "audit-sql":
            control.execute(
                "CREATE FUNCTION reject_audit() RETURNS trigger LANGUAGE plpgsql AS $$ "
                "BEGIN IF NEW.kind='candidates' THEN RAISE EXCEPTION 'late audit'; END IF; "
                "RETURN NEW; END $$"
            )
            control.execute(
                "CREATE TRIGGER reject_audit BEFORE INSERT ON audit_events "
                "FOR EACH ROW EXECUTE FUNCTION reject_audit()"
            )
        else:
            control.execute("CREATE TABLE guard_parent(id integer PRIMARY KEY)")
            control.execute(
                "CREATE TABLE guard_child(id integer REFERENCES guard_parent(id) "
                "DEFERRABLE INITIALLY DEFERRED)"
            )
            control.execute(
                "CREATE FUNCTION reject_commit() RETURNS trigger LANGUAGE plpgsql AS $$ "
                "BEGIN IF NEW.kind='candidates' THEN INSERT INTO guard_child VALUES(1); END IF; "
                "RETURN NEW; END $$"
            )
            control.execute(
                "CREATE TRIGGER reject_commit AFTER INSERT ON audit_events "
                "FOR EACH ROW EXECUTE FUNCTION reject_commit()"
            )
        with pytest.raises((RuntimeError, psycopg.Error)) as caught:
            repository.save_candidates("job", [{"id": "new"}, {"id": "bad"}])
        assert state(control) == before
        assert connection.info.transaction_status == TS.IDLE
        assert connection.finishes == (
            ["commit", "rollback"] if fault == "commit" else ["rollback"]
        )
        if fault in {"serialize", "audit-json"}:
            assert caught.value is failure
            assert fired == [fault]
        elif fault == "commit":
            assert isinstance(caught.value, psycopg.errors.ForeignKeyViolation)
        else:
            assert ("late audit" if fault == "audit-sql" else "late insert") in str(caught.value)
    finally:
        monkeypatch.setattr(repository, "_json", original)
        if fault == "audit-sql":
            control.execute("DROP TRIGGER reject_audit ON audit_events")
        elif fault == "commit":
            control.execute("DROP TRIGGER reject_commit ON audit_events")
    with ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(repository.save_candidates, "job", [{"id": "reused"}]).result(5)
    assert control.execute("SELECT candidate_id FROM candidate_records").fetchall() == [("reused",)]


def test_postgres_capture_clock_json_and_copy_call_time_seams(stored, monkeypatch):
    repository, connection, control, _ = stored
    getter = PostgresRepository.connection.fget
    assert getter is not None
    captures = []

    def capture(self):
        captures.append(available_to_peer(self._lock))
        return getter(self)

    with monkeypatch.context() as scoped:
        scoped.setattr(PostgresRepository, "connection", property(capture))
        repository.save_candidates("job", [{"id": "new"}])
    assert captures == [True]
    clock = datetime(2026, 1, 2, tzinfo=UTC)
    events = []
    original_json = repository._json

    class Clock:
        @staticmethod
        def now(zone):
            assert zone is UTC
            events.append(("clock", available_to_peer(repository._lock)))
            return clock

    def encode(value):
        events.append(
            (
                "audit-json" if isinstance(value, list) else "row-json",
                available_to_peer(repository._lock),
            )
        )
        monkeypatch.setattr(production, "datetime", Clock)
        return original_json(value)

    monkeypatch.setattr(repository, "_json", encode)
    repository.save_candidates("job", [{"id": "new"}])
    assert events == [("row-json", False), ("clock", False), ("audit-json", False)]
    assert control.execute(
        "SELECT count(*) FROM audit_events WHERE kind='candidates' AND occurred_at=%s", (clock,)
    ).fetchone() == (1,)
    original_parts, original_copy = repository._candidate_query_parts, production.deepcopy
    copies = []

    def copy(value):
        copies.append(available_to_peer(repository._lock))
        return original_copy(value)

    def parts(*args):
        assert available_to_peer(repository._lock)
        monkeypatch.setattr(production, "deepcopy", copy)
        return original_parts(*args)

    monkeypatch.setattr(repository, "_candidate_query_parts", parts)
    assert page(repository)[1] == 1
    assert copies == [False]
    assert connection.info.transaction_status == TS.IDLE


@pytest.mark.parametrize("reader", ["query_candidate_page", "query_candidate_refs"])
def test_postgres_query_parts_and_sort_fail_before_cursor(stored, monkeypatch, reader):
    repository, connection, _, _ = stored
    calls = []
    original_parts = repository._candidate_query_parts
    original_shared = repository._shared_cursor

    def parts(*args):
        calls.append(("parts", available_to_peer(repository._lock), args))
        return original_parts(*args)

    def shared():
        calls.append(("cursor", available_to_peer(repository._lock)))
        return original_shared()

    monkeypatch.setattr(repository, "_candidate_query_parts", parts)
    monkeypatch.setattr(repository, "_shared_cursor", shared)
    if reader == "query_candidate_page":
        with pytest.raises(KeyError, match="unknown"):
            page(repository, sort="unknown")
        assert calls == [("parts", True, (0, None, True))]
        assert connection.finishes == []
        calls.clear()
    read_result(repository, reader)
    assert calls == [("parts", True, (0, None, True)), ("cursor", True)]


@pytest.mark.parametrize("reader", [name for name in READERS if name != "query_candidate_refs"])
def test_postgres_native_json_text_materializes_inside_shared_cursor(stored, monkeypatch, reader):
    from psycopg.types.json import set_json_loads

    repository, connection, _, _ = stored
    expected = read_result(repository, reader)
    original = production.json.loads
    observations = []

    def decode(*args, **kwargs):
        observations.append(available_to_peer(repository._lock))
        return original(*args, **kwargs)

    set_json_loads(
        lambda value: value if isinstance(value, str) else value.decode(), context=connection.native
    )
    with monkeypatch.context() as scoped:
        scoped.setattr(production.json, "loads", decode)
        assert read_result(repository, reader) == expected
    assert observations and not any(observations)
    assert connection.info.transaction_status == TS.IDLE


def test_postgres_nullable_timestamp_and_missing_score_are_not_memory_or_sqlite(stored):
    repository, _, _, _ = stored
    values = [
        {"id": "a", "candidate_ip": "same", "last_seen": None},
        {"id": "b", "candidate_ip": "same", "last_seen": "9"},
    ]
    repository.save_candidates("job", values)
    assert repository.query_candidates() == [("job", value) for value in values]
    assert page(repository) == (
        [("job", {**values[1], "occurrence_count": 2, "duplicate_count": 1})],
        1,
    )
    repository.save_candidates("job", [{"id": 7, "score": "20"}])
    assert repository.get_candidate("7") == ("job", {"id": 7, "score": "20"})


@pytest.mark.parametrize("reader", READERS)
@pytest.mark.parametrize("fail", [False, True], ids=["commit", "rollback"])
def test_postgres_native_save_fences_same_facade_readers(stored, monkeypatch, reader, fail):
    repository, connection, control, _ = stored
    before = state(control)
    old_result = read_result(repository, reader)
    real_lock, original = repository._lock, repository._json
    entered, release, attempted, settled = (threading.Event() for _ in range(4))
    threads = set()
    failure = RuntimeError("paused candidate replacement")

    class ObservedLock:
        def __enter__(self):
            if threading.get_ident() in threads:
                attempted.set()
                settled.set()
            return real_lock.__enter__()

        def __exit__(self, *args):
            return real_lock.__exit__(*args)

    def encode(value):
        if isinstance(value, dict) and value.get("id") == "new":
            entered.set()
            assert release.wait(10)
            if fail:
                raise failure
        return original(value)

    def read():
        threads.add(threading.get_ident())
        return read_result(repository, reader)

    try:
        with monkeypatch.context() as scoped:
            scoped.setattr(repository, "_lock", ObservedLock())
            scoped.setattr(repository, "_json", encode)
            with ThreadPoolExecutor(max_workers=2) as pool:
                writer = pool.submit(
                    repository.save_candidates, "job", [{"id": "new", "score": 90}]
                )
                try:
                    assert entered.wait(10)
                    assert state(control) == before
                    observer = pool.submit(read)
                    observer.add_done_callback(lambda _: settled.set())
                    assert settled.wait(5)
                    waited = attempted.is_set() and not observer.done()
                finally:
                    release.set()
                if fail:
                    with pytest.raises(RuntimeError) as caught:
                        writer.result(5)
                    assert caught.value is failure
                else:
                    writer.result(5)
                observed = observer.result(5)
        assert waited, "reader escaped the candidate save fence"
        assert connection.info.transaction_status == TS.IDLE
        assert observed == (old_result if fail else read_result(repository, reader))
        if fail:
            assert state(control) == before
        else:
            assert control.execute("SELECT candidate_id FROM candidate_records").fetchall() == [
                ("new",)
            ]
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(repository.save_candidates, "job", [{"id": "reused"}]).result(5)
        assert control.execute("SELECT candidate_id FROM candidate_records").fetchall() == [
            ("reused",)
        ]
    finally:
        release.set()


@pytest.mark.parametrize("finish", ["commit", "rollback"])
def test_postgres_native_parent_delete_fences_result_save(stored, finish):
    repository, connection, control, dsn = stored
    contender = lifecycle.repository(dsn)
    contender_connection = contender.connection
    started = threading.Event()

    def save():
        started.set()
        contender.save_candidates("job", [{"id": "contender"}])

    try:
        connection.execute("DELETE FROM controller_objects WHERE kind='job' AND id='job'")
        owner_pid = connection.info.backend_pid
        contender_pid = contender_connection.info.backend_pid
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(save)
            try:
                assert started.wait(5)
                deadline = time.monotonic() + 5
                while True:
                    blockers = control.execute(
                        "SELECT pg_blocking_pids(%s)", (contender_pid,)
                    ).fetchone()[0]
                    locks = control.execute(
                        "SELECT count(*) FROM pg_locks WHERE pid=%s AND NOT granted",
                        (contender_pid,),
                    ).fetchone()[0]
                    if owner_pid in blockers and locks:
                        break
                    assert time.monotonic() < deadline, "no native parent-lock wait observed"
                    time.sleep(0.01)
                assert not future.done()
                assert control.execute("SELECT candidate_id FROM candidate_records").fetchall() == [
                    ("old",)
                ]
            finally:
                getattr(connection, finish)()
            if finish == "commit":
                with pytest.raises(ValueError, match="^candidate parent job not found$"):
                    future.result(5)
                # Raw parent deletion deliberately does not imply job-delete policy.
                assert control.execute("SELECT candidate_id FROM candidate_records").fetchall() == [
                    ("old",)
                ]
            else:
                future.result(5)
                assert control.execute("SELECT candidate_id FROM candidate_records").fetchall() == [
                    ("contender",)
                ]
        assert contender_connection.info.transaction_status == TS.IDLE
    finally:
        connection.rollback()
        contender.close()
