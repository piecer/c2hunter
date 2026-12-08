"""Real PostgreSQL preset regressions, only in explicitly owned disposable schemas."""

import threading
import time
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest
from psycopg.pq import TransactionStatus

from tests import test_postgres_schema_lifecycle as lifecycle
from tests.test_detector_preset_storage import invoke, preset

# Reuse the established opt-in DSN and unique-schema ownership/cleanup fixture.
database = lifecycle.database


class ObservedConnection:
    """Count owner finishes while delegating all SQL to the native connection."""

    def __init__(self, native):
        self.native = native
        self.finishes = []

    def __getattr__(self, name):
        return getattr(self.native, name)

    def commit(self):
        self.finishes.append("commit")
        return self.native.commit()

    def rollback(self):
        self.finishes.append("rollback")
        return self.native.rollback()


@pytest.fixture
def stored(database):
    dsn, control = database
    repo = lifecycle.repository(dsn)
    repo.initialize_schema()
    try:
        repo.save_detector_weight_preset(preset("first", default=True))
        repo.save_detector_weight_preset(preset("second"))
        observed = ObservedConnection(repo.connection)
        repo._connection = observed
        yield repo, observed, control, dsn
    finally:
        repo.close()


def rows(control):
    return control.execute(
        "SELECT id,data FROM controller_objects WHERE kind='detector-weight-preset' ORDER BY id"
    ).fetchall()


def audits(control):
    return control.execute(
        "SELECT object_id,data FROM audit_events "
        "WHERE kind='detector-weight-preset' ORDER BY object_id,occurred_at"
    ).fetchall()


@pytest.mark.parametrize("operation", ["save", "update"])
def test_real_postgres_audit_trigger_rolls_back_objects_and_reuses(stored, operation):
    repo, connection, control, _ = stored
    original_rows, original_audits = rows(control), audits(control)
    control.execute(
        "CREATE FUNCTION reject_preset_audit() RETURNS trigger LANGUAGE plpgsql AS $$ "
        "BEGIN RAISE EXCEPTION 'preset audit rejected'; END $$"
    )
    control.execute(
        "CREATE TRIGGER reject_preset_audit BEFORE INSERT ON audit_events "
        "FOR EACH ROW WHEN (NEW.kind='detector-weight-preset') "
        "EXECUTE FUNCTION reject_preset_audit()"
    )
    with pytest.raises(psycopg.errors.RaiseException, match="preset audit rejected"):
        invoke(repo, operation)
    # The independent observer never initializes, commits, or rolls back the writer.
    assert rows(control) == original_rows
    assert audits(control) == original_audits
    assert connection.info.transaction_status == TransactionStatus.IDLE
    assert connection.finishes == ["rollback"]
    control.execute("DROP TRIGGER reject_preset_audit ON audit_events")
    with ThreadPoolExecutor(max_workers=1) as pool:
        result = pool.submit(invoke, repo, operation).result(timeout=10)
    assert connection.finishes == ["rollback", "commit"]
    assert connection.info.transaction_status == TransactionStatus.IDLE
    assert [p["id"] for _, p in rows(control) if p["is_default"]] == [result["id"]]
    assert len(audits(control)) == len(original_audits) + 1


@pytest.mark.parametrize("operation", ["save", "update"])
def test_real_postgres_audit_borrows_transaction_and_owner_commits_once(
    stored, monkeypatch, operation
):
    repo, connection, control, _ = stored
    original_rows, original_audits = rows(control), audits(control)
    audit = repo._audit
    observed = []

    def borrowed_audit(*args):
        assert connection.info.transaction_status == TransactionStatus.INTRANS
        audit(*args)
        observed.append(True)
        assert connection.finishes == []
        assert connection.info.transaction_status == TransactionStatus.INTRANS
        assert rows(control) == original_rows
        assert audits(control) == original_audits

    monkeypatch.setattr(repo, "_audit", borrowed_audit)
    result = invoke(repo, operation)
    assert observed == [True]
    assert connection.finishes == ["commit"]
    assert connection.info.transaction_status == TransactionStatus.IDLE
    assert [p["id"] for _, p in rows(control) if p["is_default"]] == [result["id"]]
    assert len(audits(control)) == len(original_audits) + 1


@pytest.mark.parametrize("operation", ["update", "set-default", "delete"])
def test_real_postgres_missing_presets_commit_without_changing_default(stored, operation):
    repo, connection, control, _ = stored
    before, audit_before = rows(control), audits(control)
    if operation == "update":
        assert repo.update_detector_weight_preset("missing", {}, set_as_default=True) is None
    elif operation == "set-default":
        assert repo.set_default_detector_weight_preset("missing") is None
    else:
        assert repo.delete_detector_weight_preset("missing") is False
    assert rows(control) == before
    assert audits(control) == audit_before
    assert connection.finishes == ["commit"]
    assert connection.info.transaction_status == TransactionStatus.IDLE


def observe_advisory_wait(control, waiter_pid, owner_pid, future):
    deadline = time.monotonic() + 8
    poll = threading.Event()
    while time.monotonic() < deadline:
        evidence = control.execute(
            "SELECT granted, pg_blocking_pids(pid) FROM pg_locks "
            "WHERE pid=%s AND locktype='advisory' AND classid=0 AND objid=112737",
            (waiter_pid,),
        ).fetchall()
        if (False, [owner_pid]) in evidence:
            return evidence
        if future.done():
            future.result()  # Propagate its original exception before the oracle failure.
            pytest.fail("second default writer completed without waiting on owner advisory lock")
        poll.wait(0.01)  # Poll pacing only: pg_locks is the actual contention oracle.
    pytest.fail("no bounded PostgreSQL advisory-lock contention evidence")


@pytest.mark.parametrize("operation", ["save", "update", "set-default"])
def test_real_postgres_two_repositories_serialize_default_switches(stored, monkeypatch, operation):
    first, first_connection, control, dsn = stored
    second = lifecycle.repository(dsn)
    entered, release = threading.Event(), threading.Event()
    first_audit = first._audit
    before = rows(control)

    def pause_owned_audit(*args):
        first_audit(*args)
        entered.set()
        assert release.wait(12), "default owner was not released"

    monkeypatch.setattr(first, "_audit", pause_owned_audit)
    try:
        # Server-side bounds also prevent executor cleanup hanging on a failed oracle.
        for repo in (first, second):
            repo.connection.execute("SET statement_timeout='10s'")
            repo.connection.execute("SET lock_timeout='10s'")
            repo.connection.commit()
        first_connection.finishes.clear()
        owner_pid = first.connection.info.backend_pid
        waiter_pid = second.connection.info.backend_pid
        assert owner_pid != waiter_pid
        with ThreadPoolExecutor(max_workers=2) as pool:
            owner = pool.submit(first.save_detector_weight_preset, preset("third", default=True))
            try:
                assert entered.wait(8), "first writer never reached its owned audit"
                granted = control.execute(
                    "SELECT granted FROM pg_locks WHERE pid=%s AND locktype='advisory' "
                    "AND classid=0 AND objid=112737",
                    (owner_pid,),
                ).fetchall()
                assert granted == [(True,)]
                assert first_connection.finishes == []
                if operation == "save":
                    contender = pool.submit(
                        second.save_detector_weight_preset, preset("fourth", default=True)
                    )
                elif operation == "update":
                    contender = pool.submit(
                        second.update_detector_weight_preset,
                        "second",
                        {"name": "contender"},
                        set_as_default=True,
                    )
                else:
                    contender = pool.submit(second.set_default_detector_weight_preset, "second")
                assert observe_advisory_wait(control, waiter_pid, owner_pid, contender)
                assert rows(control) == before
            finally:
                release.set()
            assert owner.result(timeout=12)["is_default"]
            winner = contender.result(timeout=12)
        assert winner is not None
        assert winner["is_default"]
        assert [p["id"] for _, p in rows(control) if p["is_default"]] == [winner["id"]]
        assert first_connection.finishes == ["commit"]
        assert first.connection.info.transaction_status == TransactionStatus.IDLE
        assert second.connection.info.transaction_status == TransactionStatus.IDLE
        assert (
            control.execute(
                "SELECT pid FROM pg_locks WHERE pid=ANY(%s) AND locktype='advisory' "
                "AND classid=0 AND objid=112737",
                ([owner_pid, waiter_pid],),
            ).fetchall()
            == []
        )
    finally:
        release.set()
        second.close()
