"""Native PostgreSQL workflow gates; only explicitly owned random schemas."""

import importlib
import inspect
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy

import psycopg
import pytest
from psycopg.pq import TransactionStatus as TS

from c2hunter_controller.production import PostgresRepository
from c2hunter_controller.repositories import Repository
from tests import test_postgres_schema_lifecycle as lifecycle
from tests.test_candidate_workflow_extraction import (
    METHODS,
    MODULE,
    QUERY,
    SQL_METHODS,
    available_to_peer,
    decision,
    seed,
)

database = lifecycle.database


class ObservedCursor:
    def __init__(self, owner, native):
        self.owner = owner
        self.native = native

    def __getattr__(self, name):
        return getattr(self.native, name)

    def __enter__(self):
        self.native.__enter__()
        return self

    def __exit__(self, *args):
        return self.native.__exit__(*args)

    def execute(self, query, parameters=()):
        self.owner.queries.append((query, parameters))
        self.native.execute(query, parameters)
        return self


class ObservedConnection:
    """Observation only: every query and transaction reaches the native driver."""

    def __init__(self, native):
        self.native = native
        self.finishes = []
        self.queries = []

    def __getattr__(self, name):
        return getattr(self.native, name)

    def cursor(self):
        return ObservedCursor(self, self.native.cursor())

    def commit(self):
        self.finishes.append("commit")
        return self.native.commit()

    def rollback(self):
        self.finishes.append("rollback")
        return self.native.rollback()


@pytest.fixture
def stored(database):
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


def state(control):
    return {
        "candidates": control.execute(
            "SELECT candidate_id,job_id,position,score,severity,excluded,data "
            "FROM candidate_records ORDER BY candidate_id"
        ).fetchall(),
        "objects": control.execute(
            "SELECT kind,id,data FROM controller_objects ORDER BY kind,id"
        ).fetchall(),
        "audits": control.execute(
            "SELECT kind,object_id,occurred_at,data FROM audit_events "
            "ORDER BY kind,object_id,occurred_at"
        ).fetchall(),
    }


def invoke(repository, operation):
    if operation == "update":
        return repository.update_candidate("candidate", {"score": 70})
    if operation == "delete":
        return repository.delete_candidate("candidate")
    if operation == "claim":
        return repository.claim_candidate_misp_action(
            {"id": "claim", "candidate_id": "candidate", "created_at": "1"}
        )
    return repository.save_candidate_decision(decision("decision"))


def test_postgres_signatures_match_retained_protocol():
    for name in METHODS:
        assert inspect.signature(getattr(PostgresRepository, name)) == inspect.signature(
            getattr(Repository, name)
        )


@pytest.mark.parametrize("operation", ["update", "delete", "claim"])
def test_real_postgres_explicit_writer_captures_connection_before_facade_lock(
    stored, monkeypatch, operation
):
    repository, connection, _, _ = stored
    original = PostgresRepository.connection.fget
    assert original is not None
    observed = []

    def capture(self):
        observed.append(available_to_peer(self._lock))
        return original(self)

    with monkeypatch.context() as scoped:
        scoped.setattr(PostgresRepository, "connection", property(capture))
        assert invoke(repository, operation)
    assert observed == [True]
    assert connection.finishes == ["commit"]
    assert connection.info.transaction_status == TS.IDLE


def test_real_postgres_patch_precedence_missing_values_and_detachment(stored):
    repository, connection, control, _ = stored
    assert repository.update_candidate("candidate", {"score_adjustment": "2"})["score"] == 42
    updates = {
        "nested": {"changed": 3},
        "score_adjustment": 100,
        "score": 17,
        "exclude_reason": "review",
        "excluded": False,
    }
    changed = repository.update_candidate("candidate", updates)
    assert changed["nested"] == {"changed": 3}
    assert changed["score"] == 17
    assert changed["excluded"] is False
    assert changed["exclude_reason"] == "review"
    updates["nested"]["changed"] = 4
    changed["nested"]["changed"] = 5
    assert state(control)["candidates"][0][-1]["nested"] == {"changed": 3}
    before = state(control)
    connection.finishes.clear()
    assert repository.update_candidate("missing", {"id": "different"}) is None
    assert repository.delete_candidate("missing") is False
    assert connection.finishes == ["commit", "commit"]
    assert state(control) == before
    with pytest.raises(ValueError, match="^candidate identity is immutable$"):
        repository.update_candidate("candidate", {"job_id": "different"})
    assert connection.finishes == ["commit", "commit", "rollback"]
    assert connection.info.transaction_status == TS.IDLE


@pytest.mark.parametrize(
    "save,list_method,stamp",
    [
        ("save_candidate_decision", "list_candidate_decisions", "created_at"),
        ("save_candidate_action", "list_candidate_actions", "created_at"),
        ("save_candidate_ti_lookup", "list_candidate_ti_lookups", "fetched_at"),
        ("save_candidate_misp_action", "list_candidate_misp_actions", "created_at"),
    ],
)
def test_real_postgres_history_copies_id_order_and_late_list_lookup(
    stored, monkeypatch, save, list_method, stamp
):
    repository, connection, _, _ = stored
    for identity, timestamp in [("z", "1"), ("a", "2")]:
        value = {
            "id": identity,
            "candidate_id": "candidate",
            stamp: timestamp,
            "nested": {"value": 1},
        }
        expected = deepcopy(value)
        returned = getattr(repository, save)(value)
        value["nested"]["value"] = 2
        returned["nested"]["value"] = 3
        assert (
            next(
                item
                for item in getattr(repository, list_method)("candidate")
                if item["id"] == identity
            )
            == expected
        )
    calls = []
    original_list = repository._list

    def listed(kind):
        calls.append(kind)
        return original_list(kind)

    monkeypatch.setattr(repository, "_list", listed)
    result = getattr(repository, list_method)("candidate")
    assert [item["id"] for item in result] == ["a", "z"]
    assert len(calls) == 1
    result[0]["nested"]["value"] = 4
    assert getattr(repository, list_method)("candidate")[0]["nested"]["value"] == 1
    assert connection.info.transaction_status == TS.IDLE


@pytest.mark.parametrize("save", [name for name in METHODS if name.startswith("save_candidate_")])
def test_real_postgres_nested_put_audit_borrows_without_finishing(stored, monkeypatch, save):
    repository, connection, control, _ = stored
    before = state(control)
    original_audit = repository._audit
    observed = []
    repository.connection.execute("INSERT INTO controller_objects VALUES('probe','pending','{}')")

    def audit(*args):
        assert connection.info.transaction_status == TS.INTRANS
        original_audit(*args)
        observed.append(args[0])
        assert connection.finishes == []
        assert state(control) == before

    monkeypatch.setattr(repository, "_audit", audit)
    value = {"id": "borrowed", "candidate_id": "candidate", "created_at": "1", "fetched_at": "1"}
    assert getattr(repository, save)(value) == value
    assert len(observed) == 1
    assert connection.finishes == []
    assert connection.info.transaction_status == TS.INTRANS
    assert state(control) == before
    connection.rollback()
    assert state(control) == before
    assert connection.info.transaction_status == TS.IDLE


@pytest.mark.parametrize(
    "reader",
    [
        "list_candidate_decisions",
        "list_candidate_actions",
        "list_candidate_ti_lookups",
        "list_candidate_misp_actions",
        "list_candidate_workflow_records",
        "candidate_workflow_counts",
    ],
)
def test_real_postgres_workflow_reads_preserve_caller_transaction(stored, reader):
    repository, connection, control, _ = stored
    repository.save_candidate_decision(decision("current"))
    before = state(control)
    connection.finishes.clear()
    connection.execute("INSERT INTO controller_objects VALUES('probe','pending','{}')")
    if reader == "candidate_workflow_counts":
        assert repository.candidate_workflow_counts(**QUERY)["action_required"] == 1
    elif reader == "list_candidate_workflow_records":
        assert repository.list_candidate_workflow_records(["candidate", "candidate"])["decisions"]
    else:
        getattr(repository, reader)("candidate")
    assert connection.finishes == []
    assert connection.info.transaction_status == TS.INTRANS
    assert state(control) == before
    connection.rollback()
    assert state(control) == before


@pytest.mark.parametrize("fault", ["native-query", "python-materialization"])
def test_real_postgres_borrowed_read_failure_does_not_finish_owner(stored, monkeypatch, fault):
    repository, connection, control, _ = stored
    before = state(control)
    connection.execute("INSERT INTO controller_objects VALUES('probe','pending','{}')")
    if fault == "native-query":
        monkeypatch.setattr(
            repository,
            "_candidate_query_parts",
            lambda *args: (["missing_workflow_column >= %s"], [0]),
        )
        with pytest.raises(psycopg.errors.UndefinedColumn):
            repository.candidate_workflow_counts(**QUERY)
        assert connection.info.transaction_status == TS.INERROR
    else:
        connection.execute(
            "INSERT INTO controller_objects VALUES('candidate-decision','malformed','{}')"
        )
        with pytest.raises(KeyError, match="candidate_id"):
            repository.list_candidate_decisions("candidate")
        assert connection.info.transaction_status == TS.INTRANS
    assert connection.finishes == []
    assert state(control) == before
    connection.rollback()
    assert state(control) == before
    assert connection.info.transaction_status == TS.IDLE


def test_real_postgres_owned_read_failure_rolls_back(stored, monkeypatch):
    repository, connection, control, _ = stored
    before = state(control)
    monkeypatch.setattr(
        repository, "_candidate_query_parts", lambda *args: (["missing_workflow_column >= %s"], [0])
    )
    with pytest.raises(psycopg.errors.UndefinedColumn):
        repository.candidate_workflow_counts(**QUERY)
    assert connection.finishes == ["rollback"]
    assert connection.info.transaction_status == TS.IDLE
    assert state(control) == before


def test_real_postgres_empty_history_selection_does_not_acquire_or_finish(stored):
    repository, connection, _, _ = stored
    assert repository.list_candidate_workflow_records([]) == {
        "decisions": [],
        "actions": [],
        "lookups": [],
        "misp_actions": [],
    }
    assert connection.queries == []
    assert connection.finishes == []
    assert connection.info.transaction_status == TS.IDLE


def test_real_postgres_deferred_commit_failure_rolls_back_before_reuse(stored):
    repository, connection, control, _ = stored
    before = state(control)
    control.execute(
        "CREATE FUNCTION reject_commit() RETURNS trigger LANGUAGE plpgsql AS $$ "
        "BEGIN RAISE EXCEPTION 'workflow commit rejected'; END $$"
    )
    control.execute(
        "CREATE CONSTRAINT TRIGGER reject_commit AFTER UPDATE ON candidate_records "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_commit()"
    )
    with pytest.raises(psycopg.errors.RaiseException, match="workflow commit rejected"):
        repository.update_candidate("candidate", {"score": 70})
    assert state(control) == before
    assert connection.finishes == ["commit", "rollback"]
    assert connection.info.transaction_status == TS.IDLE
    control.execute("DROP TRIGGER reject_commit ON candidate_records")
    with ThreadPoolExecutor(max_workers=1) as executor:
        assert executor.submit(repository.update_candidate, "candidate", {"score": 70}).result(10)
    assert connection.finishes == ["commit", "rollback", "commit"]


@pytest.mark.parametrize("operation", ["update", "delete", "claim", "audit"])
def test_real_postgres_trigger_failure_is_atomic_and_reusable(stored, operation):
    repository, connection, control, _ = stored
    before = state(control)
    control.execute(
        "CREATE FUNCTION reject_workflow() RETURNS trigger LANGUAGE plpgsql AS $$ "
        "BEGIN RAISE EXCEPTION 'workflow rejected'; END $$"
    )
    table, event, condition = {
        "update": ("candidate_records", "UPDATE", ""),
        "delete": ("candidate_records", "DELETE", ""),
        "claim": ("controller_objects", "INSERT", "WHEN (NEW.kind='candidate-misp-action') "),
        "audit": ("audit_events", "INSERT", "WHEN (NEW.kind='candidate-decision') "),
    }[operation]
    control.execute(
        f"CREATE TRIGGER reject_workflow AFTER {event} ON {table} "
        f"FOR EACH ROW {condition}EXECUTE FUNCTION reject_workflow()"
    )
    with pytest.raises(psycopg.errors.RaiseException, match="workflow rejected"):
        invoke(repository, operation)
    assert state(control) == before
    assert connection.finishes == ["rollback"]
    assert connection.info.transaction_status == TS.IDLE
    control.execute(f"DROP TRIGGER reject_workflow ON {table}")
    with ThreadPoolExecutor(max_workers=1) as executor:
        assert executor.submit(invoke, repository, operation).result(10)
    assert connection.finishes == ["rollback", "commit"]
    assert connection.info.transaction_status == TS.IDLE
    assert state(control) != before


@pytest.mark.parametrize("operation", ["update", "claim", "audit"])
def test_real_postgres_late_json_failure_preserves_identity_and_durable_state(
    stored, monkeypatch, operation
):
    repository, connection, control, _ = stored
    before = state(control)
    failure = RuntimeError("json fault")
    observed = []

    def reject(value):
        observed.append(available_to_peer(repository._lock))
        raise failure

    with monkeypatch.context() as scoped:
        scoped.setattr(repository, "_json", reject)
        with pytest.raises(RuntimeError) as caught:
            invoke(repository, operation)
        assert caught.value is failure
    assert observed == [False]
    assert state(control) == before
    assert connection.finishes == ["rollback"]
    assert connection.info.transaction_status == TS.IDLE
    with ThreadPoolExecutor(max_workers=1) as executor:
        assert executor.submit(invoke, repository, operation).result(10)


@pytest.mark.parametrize("fail_return", [False, True])
def test_real_postgres_update_return_copy_remains_after_commit(stored, fail_return):
    repository, connection, control, _ = stored
    before = state(control)
    failure = RuntimeError("postcommit copy fault")
    observed = []

    class Value:
        def __deepcopy__(self, memo):
            observed.append(
                (connection.info.transaction_status, available_to_peer(repository._lock))
            )
            if len(observed) == 2:
                assert connection.finishes == ["commit"]
                assert state(control) != before
                if fail_return:
                    raise failure
            return self

        def __str__(self):
            return "value"

    if fail_return:
        with pytest.raises(RuntimeError) as caught:
            repository.update_candidate("candidate", {"extra": Value()})
        assert caught.value is failure
        assert connection.finishes == ["commit", "rollback"]
    else:
        assert repository.update_candidate("candidate", {"extra": Value()}) is not None
        assert connection.finishes == ["commit"]
    assert observed == [(TS.INTRANS, False), (TS.IDLE, False)]
    assert state(control)["candidates"][0][-1]["extra"] == "value"
    assert connection.info.transaction_status == TS.IDLE
    with ThreadPoolExecutor(max_workers=1) as executor:
        assert executor.submit(repository.update_candidate, "candidate", {"score": 80}).result(10)


def test_real_postgres_aggregate_keeps_sql_validation_and_call_time_query_seam(stored, monkeypatch):
    repository, connection, _, _ = stored
    repository.save_candidate_decision(
        decision("regex-only", verdict="FALSE_POSITIVE", stamp="2026-99-99T99:99:99+00:00")
    )
    original = repository._candidate_query_parts
    observed = []

    def parts(*args):
        observed.append(available_to_peer(repository._lock))
        return original(*args)

    def no_python_records(*args):
        pytest.fail("PostgreSQL aggregate was replaced with Python history hydration")

    monkeypatch.setattr(repository, "_candidate_query_parts", parts)
    monkeypatch.setattr(repository, "list_candidate_workflow_records", no_python_records)
    connection.queries.clear()
    assert repository.candidate_workflow_counts(**QUERY) == {
        "needs_review": 0,
        "in_review": 0,
        "action_required": 0,
        "action_in_progress": 0,
        "action_completed": 0,
        "false_positive": 1,
        "done": 1,
    }
    assert observed == [True]
    assert len(connection.queries) == 1
    assert "COUNT(*) FILTER" in connection.queries[0][0]
    assert connection.info.transaction_status == TS.IDLE


def test_real_postgres_parent_lock_helper_is_late_bound_and_noncommitting(stored, monkeypatch):
    repository, connection, _, _ = stored
    original = repository._lock_candidate_parent_first
    observed = []

    def locked(cursor, candidate_id):
        result = original(cursor, candidate_id)
        observed.append(result[0])
        assert connection.finishes == []
        assert connection.info.transaction_status == TS.INTRANS
        assert not available_to_peer(repository._lock)
        return result

    monkeypatch.setattr(repository, "_lock_candidate_parent_first", locked)
    repository.update_candidate("candidate", {"score": 71})
    assert observed == ["job"]
    assert connection.finishes == ["commit"]


def wait_for_transaction_lock(control, waiter_pid, owner_pid, future):
    deadline = time.monotonic() + 8
    poll = threading.Event()
    while time.monotonic() < deadline:
        rows = control.execute(
            "SELECT locktype,granted,pg_blocking_pids(pid) FROM pg_locks "
            "WHERE pid=%s AND NOT granted",
            (waiter_pid,),
        ).fetchall()
        if ("transactionid", False, [owner_pid]) in rows:
            return rows
        if future.done():
            future.result()
            pytest.fail("contender finished without waiting on the native claim transaction")
        poll.wait(0.01)  # Pacing only; native pg_locks is the actual oracle.
    pytest.fail("no native PostgreSQL transaction-lock wait observed")


def test_real_postgres_competing_claims_have_one_winner_after_engine_wait(stored, monkeypatch):
    first, first_connection, control, dsn = stored
    second = lifecycle.repository(dsn)
    entered, release = threading.Event(), threading.Event()
    original_commit = first_connection.commit
    action = {"id": "claim", "candidate_id": "candidate", "status": "PENDING", "created_at": "1"}

    def paused_commit():
        entered.set()
        assert release.wait(12), "claim owner was not released"
        return original_commit()

    try:
        for repository in (first, second):
            repository.connection.execute("SET statement_timeout='10s'")
            repository.connection.execute("SET lock_timeout='10s'")
            repository.connection.commit()
        first_connection.finishes.clear()
        owner_pid = first_connection.info.backend_pid
        waiter_pid = second.connection.info.backend_pid
        assert owner_pid != waiter_pid
        monkeypatch.setattr(first_connection, "commit", paused_commit)
        with ThreadPoolExecutor(max_workers=2) as executor:
            owner = executor.submit(first.claim_candidate_misp_action, action)
            try:
                assert entered.wait(8)
                contender = executor.submit(
                    second.claim_candidate_misp_action, {**action, "status": "CHANGED"}
                )
                assert wait_for_transaction_lock(control, waiter_pid, owner_pid, contender)
                assert (
                    control.execute(
                        "SELECT data FROM controller_objects WHERE kind='candidate-misp-action'"
                    ).fetchall()
                    == []
                )
                assert first_connection.finishes == []
            finally:
                release.set()
            assert owner.result(12) is True
            assert contender.result(12) is False
        assert control.execute(
            "SELECT data FROM controller_objects WHERE kind='candidate-misp-action'"
        ).fetchall() == [(action,)]
        assert first_connection.finishes == ["commit"]
        assert first_connection.info.transaction_status == TS.IDLE
        assert second.connection.info.transaction_status == TS.IDLE
    finally:
        release.set()
        second.close()


@pytest.mark.parametrize("method", SQL_METHODS)
def test_postgres_facade_uses_extracted_workflow_body(stored, monkeypatch, method):
    storage = importlib.import_module(MODULE)
    helper = "postgres_" + method
    assert hasattr(storage, helper), helper
    repository, _, _, _ = stored
    failure = RuntimeError("reached extracted PostgreSQL workflow body")

    def reached(*args, **kwargs):
        assert args[0] is repository
        raise failure

    monkeypatch.setattr(storage, helper, reached)
    with pytest.raises(RuntimeError) as caught:
        getattr(repository, method)(
            *SQL_METHODS[method], **(QUERY if method.endswith("counts") else {})
        )
    assert caught.value is failure
