"""Candidate-workflow extraction contracts, with native SQLite witnesses."""

import importlib
import importlib.util
import inspect
import sqlite3
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path

import pytest

from c2hunter_controller.repositories import MemoryRepository, Repository, SQLiteRepository

MODULE = "c2hunter_controller._candidate_workflow_storage"
QUERY = {"minimum_score": 0, "severity": None, "include_suppressed": True}
METHODS = {
    "update_candidate": ("candidate", {"score": 70}),
    "delete_candidate": ("candidate",),
    "save_candidate_decision": ({"id": "decision"},),
    "list_candidate_decisions": (None,),
    "save_candidate_action": ({"id": "action"},),
    "list_candidate_actions": (None,),
    "save_candidate_ti_lookup": ({"id": "lookup"},),
    "list_candidate_ti_lookups": (None,),
    "save_candidate_misp_action": ({"id": "misp"},),
    "claim_candidate_misp_action": ({"id": "claim"},),
    "list_candidate_misp_actions": (None,),
    "list_candidate_workflow_records": (["candidate"],),
    "candidate_workflow_counts": (),
}


def seed(repository):
    repository.save_job({"id": "job", "status": "COMPLETED"})
    repository.save_candidates(
        "job",
        [{"id": "candidate", "score": 40, "nested": {"kept": 1, "changed": 2}}],
    )


def decision(identifier, *, verdict="CONFIRMED_C2", stamp="2026-01-01T00:00:00+00:00"):
    return {
        "id": identifier,
        "candidate_id": "candidate",
        "verdict": verdict,
        "confidence": "HIGH",
        "note": "reviewed",
        "created_by": "analyst",
        "created_at": stamp,
    }


def test_memory_mutation_order_detachment_and_missing_values():
    repository = MemoryRepository()
    seed(repository)
    updates = {
        "nested": {"changed": 3},
        "score_adjustment": 100,
        "score": 17,
        "exclude_reason": "review",
        "excluded": False,
    }
    changed = repository.update_candidate("candidate", updates)
    assert changed is not None
    assert changed["score"] == 17
    assert changed["excluded"] is False
    assert changed["exclude_reason"] == "review"
    assert changed["nested"] == {"kept": 1, "changed": 3}
    assert "score_adjustment" not in changed
    updates["nested"]["changed"] = 4
    changed["nested"]["changed"] = 5
    stored = repository.get_candidate("candidate")
    assert stored is not None
    assert stored[1]["nested"]["changed"] == 3
    with pytest.raises(ValueError, match="^candidate identity is immutable$"):
        repository.update_candidate("candidate", {"id": "different"})
    assert repository.update_candidate("missing", {"id": "different"}) is None
    assert repository.delete_candidate("missing") is False
    repository.save_candidate_decision(decision("retained"))
    assert repository.delete_candidate("candidate") is True
    assert repository.get_candidate("candidate") is None
    assert repository.list_candidate_decisions("candidate") == [decision("retained")]


@pytest.mark.parametrize(
    "save,list_method,stamp",
    [
        ("save_candidate_decision", "list_candidate_decisions", "created_at"),
        ("save_candidate_action", "list_candidate_actions", "created_at"),
        ("save_candidate_ti_lookup", "list_candidate_ti_lookups", "fetched_at"),
        ("save_candidate_misp_action", "list_candidate_misp_actions", "created_at"),
    ],
)
def test_memory_history_copy_timestamp_order_and_filter(save, list_method, stamp):
    repository = MemoryRepository()
    first = {"id": "a", "candidate_id": "candidate", stamp: "2", "nested": {"value": 1}}
    expected = deepcopy(first)
    result = getattr(repository, save)(first)
    first["nested"]["value"] = 2
    result["nested"]["value"] = 3
    getattr(repository, save)({"id": "z", "candidate_id": "candidate", stamp: "1"})
    getattr(repository, save)({"id": "other", "candidate_id": "other", stamp: "0"})
    selected = getattr(repository, list_method)("candidate")
    assert [item["id"] for item in selected] == ["z", "a"]
    assert selected[1] == expected
    selected[1]["nested"]["value"] = 4
    assert getattr(repository, list_method)("candidate")[1] == expected
    assert getattr(repository, list_method)("missing") == []


def test_memory_claim_and_selected_history_do_not_mutate_detection_output():
    repository = MemoryRepository()
    seed(repository)
    before = repository.get_candidate("candidate")
    action = {"id": "claim", "candidate_id": "candidate", "created_at": "1", "nested": []}
    assert repository.claim_candidate_misp_action(action) is True
    action["nested"].append("changed")
    assert repository.claim_candidate_misp_action({**action, "status": "REPLACED"}) is False
    assert repository.list_candidate_misp_actions("candidate")[0]["nested"] == []
    repository.save_candidate_decision(decision("one"))
    repository.save_candidate_action(
        {"id": "response", "candidate_id": "candidate", "created_at": "1"}
    )
    repository.save_candidate_ti_lookup(
        {"id": "lookup", "candidate_id": "candidate", "fetched_at": "1"}
    )
    records = repository.list_candidate_workflow_records(["candidate", "candidate", "missing"])
    assert {kind: len(items) for kind, items in records.items()} == {
        "decisions": 1,
        "actions": 1,
        "lookups": 1,
        "misp_actions": 1,
    }
    records["decisions"][0]["note"] = "changed"
    assert repository.list_candidate_decisions("candidate")[0]["note"] == "reviewed"
    assert repository.list_candidate_workflow_records([]) == {
        "decisions": [],
        "actions": [],
        "lookups": [],
        "misp_actions": [],
    }
    assert repository.get_candidate("candidate") == before


def test_memory_workflow_counts_keep_validation_and_current_verdict_cycle():
    repository = MemoryRepository()
    seed(repository)
    repository.save_candidate_decision(decision("old"))
    repository.save_candidate_action(
        {
            "id": "done",
            "candidate_id": "candidate",
            "verdict_id": "old",
            "status": "COMPLETED",
            "created_at": "2026-01-02T00:00:00+00:00",
        }
    )
    assert repository.candidate_workflow_counts(**QUERY)["done"] == 1
    repository.save_candidate_decision(decision("new", stamp="2026-01-03T00:00:00+00:00"))
    repository.save_candidate_decision(decision("invalid", verdict="FALSE_POSITIVE", stamp="bad"))
    assert repository.candidate_workflow_counts(**QUERY) == {
        "needs_review": 0,
        "in_review": 0,
        "action_required": 1,
        "action_in_progress": 0,
        "action_completed": 0,
        "false_positive": 0,
        "done": 0,
    }


def test_workflow_module_imports_without_facades_or_application():
    assert importlib.util.find_spec(MODULE) is not None, "candidate-workflow module not extracted"
    source = """
import importlib.abc
import sys
class DenyFacades(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in {
            'c2hunter_controller.app', 'c2hunter_controller.repositories',
            'c2hunter_controller.production',
        }:
            raise AssertionError('reverse facade import: ' + fullname)
sys.meta_path.insert(0, DenyFacades())
import c2hunter_controller._candidate_workflow_storage
"""
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [sys.executable, "-c", source],
        cwd=root,
        env={"PYTHONPATH": str(root / "controller/src"), "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("method", METHODS)
def test_memory_facade_uses_extracted_workflow_body(monkeypatch, method):
    assert importlib.util.find_spec(MODULE) is not None, "candidate-workflow module not extracted"
    storage = importlib.import_module(MODULE)
    helper = "memory_" + method
    assert hasattr(storage, helper), helper
    repository = MemoryRepository()
    failure = RuntimeError("reached extracted workflow body")

    def reached(*args, **kwargs):
        assert args[0] is repository
        raise failure

    monkeypatch.setattr(storage, helper, reached)
    with pytest.raises(RuntimeError) as caught:
        getattr(repository, method)(
            *METHODS[method], **(QUERY if method.endswith("counts") else {})
        )
    assert caught.value is failure


SQL_METHODS = {
    name: args for name, args in METHODS.items() if not name.startswith("save_candidate_")
}


def available_to_peer(lock):
    observed = []

    def probe():
        acquired = lock.acquire(blocking=False)
        observed.append(acquired)
        if acquired:
            lock.release()

    thread = threading.Thread(target=probe)
    thread.start()
    thread.join(5)
    assert not thread.is_alive()
    assert len(observed) == 1
    return observed[0]


def raw_candidates(path):
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as observer:
        return observer.execute(
            "SELECT candidate_id,job_id,position,score,severity,excluded,data "
            "FROM candidate_records ORDER BY candidate_id"
        ).fetchall()


@pytest.mark.parametrize("adapter", [MemoryRepository, SQLiteRepository])
def test_public_workflow_signatures_match_retained_protocol(adapter):
    for name in METHODS:
        assert inspect.signature(getattr(adapter, name)) == inspect.signature(
            getattr(Repository, name)
        )


def test_peer_lock_control_and_memory_copy_boundaries():
    repository = MemoryRepository()
    assert available_to_peer(repository._lock)
    with repository._lock:
        assert not available_to_peer(repository._lock)
    observed = []

    class Observed(dict):
        def __deepcopy__(self, memo):
            observed.append(available_to_peer(repository._lock))
            return Observed(dict(self))

    repository.save_candidate_ti_lookup(
        Observed(id="lookup", candidate_id="candidate", fetched_at="1")
    )
    assert observed == [False, False]
    observed.clear()
    assert repository.list_candidate_ti_lookups("candidate")[0]["id"] == "lookup"
    # Snapshot copy inside the facade lock; second copy outside it.
    assert observed == [False, True]


def test_memory_counts_use_late_public_query_and_record_lookups(monkeypatch):
    repository = MemoryRepository()
    calls = []

    def query(**kwargs):
        calls.append(("query", kwargs, available_to_peer(repository._lock)))
        return [("job", {"id": "candidate"})]

    def records(identifiers):
        calls.append(("records", identifiers, available_to_peer(repository._lock)))
        return {"decisions": [decision("current", verdict="FALSE_POSITIVE")], "actions": []}

    monkeypatch.setattr(repository, "query_candidates", query)
    monkeypatch.setattr(repository, "list_candidate_workflow_records", records)
    assert repository.candidate_workflow_counts(**QUERY)["done"] == 1
    assert calls == [("query", QUERY, True), ("records", ["candidate"], True)]


def test_memory_update_copy_failure_preserves_already_published_value():
    repository = MemoryRepository()
    seed(repository)
    failure = RuntimeError("memory return copy")
    observed = []

    class Value:
        def __deepcopy__(self, memo):
            observed.append(available_to_peer(repository._lock))
            if len(observed) == 3:
                assert repository.candidates["job"][0]["score"] == 70
                raise failure
            return self

    with pytest.raises(RuntimeError) as caught:
        repository.update_candidate("candidate", {"extra": Value(), "score": 70})
    assert caught.value is failure
    assert observed == [False, False, False]
    assert repository.candidates["job"][0]["score"] == 70
    with ThreadPoolExecutor(max_workers=1) as executor:
        assert executor.submit(repository.delete_candidate, "candidate").result(5)


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_workflow_counts_preserve_complete_state_and_validation_matrix(tmp_path, kind):
    repository = (
        MemoryRepository() if kind == "memory" else SQLiteRepository(tmp_path / "counts.db")
    )
    try:
        repository.save_job({"id": "job", "status": "COMPLETED"})
        states = {
            "unreviewed": (None, None),
            "review": ("UNDER_REVIEW", None),
            "required": ("CONFIRMED_C2", None),
            "progress": ("CONFIRMED_C2", "IN_PROGRESS"),
            "completed": ("CONFIRMED_C2", "COMPLETED"),
            "false": ("FALSE_POSITIVE", None),
            "unknown": ("CONFIRMED_C2", "UNKNOWN"),
        }
        repository.save_candidates("job", [{"id": identifier} for identifier in states])
        for identifier, (verdict, status) in states.items():
            if verdict is None:
                continue
            record = {
                **decision("verdict-" + identifier, verdict=verdict),
                "candidate_id": identifier,
            }
            repository.save_candidate_decision(record)
            if status is not None:
                repository.save_candidate_action(
                    {
                        "id": "action-" + identifier,
                        "candidate_id": identifier,
                        "verdict_id": record["id"],
                        "status": status,
                        "created_at": "1",
                    }
                )
        invalid = {
            **decision("malformed", verdict="FALSE_POSITIVE"),
            "candidate_id": "unreviewed",
            "created_at": "2026-99-99T99:99:99+00:00",
        }
        repository.save_candidate_decision(invalid)
        assert repository.candidate_workflow_counts(**QUERY) == {
            "needs_review": 1,
            "in_review": 1,
            "action_required": 2,
            "action_in_progress": 1,
            "action_completed": 1,
            "false_positive": 1,
            "done": 2,
        }
    finally:
        repository.close()


def test_sqlite_patch_order_and_history_order_are_not_memory_policy(tmp_path):
    repository = SQLiteRepository(tmp_path / "policy.db")
    try:
        seed(repository)
        updates = {
            "nested": {"changed": 3},
            "score_adjustment": 100,
            "score": 17,
            "exclude_reason": "review",
            "excluded": False,
        }
        changed = repository.update_candidate("candidate", updates)
        assert changed is not None
        assert changed["nested"] == {"changed": 3}
        assert changed["score"] == 17
        assert changed["excluded"] is False
        assert changed["exclude_reason"] == "review"
        updates["nested"]["changed"] = 4
        changed["nested"]["changed"] = 5
        stored = repository.get_candidate("candidate")
        assert stored is not None
        assert stored[1]["nested"] == {"changed": 3}
        repository.save_candidate_decision(decision("a", stamp="2026-01-02T00:00:00+00:00"))
        repository.save_candidate_decision(decision("z"))
        assert [d["id"] for d in repository.list_candidate_decisions("candidate")] == ["a", "z"]
        assert repository.update_candidate("missing", {"id": "different"}) is None
        assert repository.delete_candidate("missing") is False
        assert not repository.connection.in_transaction
    finally:
        repository.close()


@pytest.mark.parametrize("operation", ["update", "delete"])
def test_sqlite_native_writer_fault_keeps_durable_rows_and_reuses(tmp_path, operation):
    path = tmp_path / "fault.db"
    repository = SQLiteRepository(path)
    try:
        seed(repository)
        before = raw_candidates(path)
        event = {"update": "UPDATE", "delete": "DELETE"}[operation]
        repository.connection.execute(
            f"CREATE TEMP TRIGGER reject_candidate AFTER {event} ON candidate_records "
            "BEGIN SELECT RAISE(ABORT,'candidate rejected'); END"
        )
        invoke = (
            (lambda: repository.update_candidate("candidate", {"score": 70}))
            if operation == "update"
            else lambda: repository.delete_candidate("candidate")
        )
        with pytest.raises(sqlite3.IntegrityError, match="candidate rejected"):
            invoke()
        assert raw_candidates(path) == before
        assert not repository.connection.in_transaction
        repository.connection.execute("DROP TRIGGER reject_candidate")
        with ThreadPoolExecutor(max_workers=1) as executor:
            assert executor.submit(invoke).result(5)
        assert not repository.connection.in_transaction
        assert raw_candidates(path) != before
    finally:
        repository.close()


@pytest.mark.parametrize("fault", ["serialize", "return-copy"])
def test_sqlite_update_error_identity_and_precommit_return_copy(tmp_path, monkeypatch, fault):
    path = tmp_path / "copy.db"
    repository = SQLiteRepository(path)
    try:
        seed(repository)
        before = raw_candidates(path)
        failure = RuntimeError(fault)
        observed = []

        class Value:
            def __deepcopy__(self, memo):
                observed.append(
                    (repository.connection.in_transaction, available_to_peer(repository._lock))
                )
                if len(observed) == 3:
                    assert raw_candidates(path) == before
                    raise failure
                return self

            def __str__(self):
                return "value"

        def reject(value):
            assert repository.connection.in_transaction
            assert not available_to_peer(repository._lock)
            raise failure

        if fault == "serialize":
            monkeypatch.setattr(repository, "_serialize", reject)
        with pytest.raises(RuntimeError) as caught:
            repository.update_candidate("candidate", {"extra": Value()})
        assert caught.value is failure
        assert raw_candidates(path) == before
        assert not repository.connection.in_transaction
        assert observed == [(True, False)] * (2 if fault == "serialize" else 3)
    finally:
        repository.close()


def test_sqlite_claim_failure_retains_caller_cleanup(tmp_path):
    path = tmp_path / "claim.db"
    repository = SQLiteRepository(path)
    try:
        repository.connection.execute(
            "CREATE TEMP TRIGGER reject_claim BEFORE INSERT ON objects "
            "WHEN NEW.kind='candidate-misp-action' "
            "BEGIN SELECT RAISE(ABORT,'claim rejected'); END"
        )
        action = {"id": "claim", "candidate_id": "candidate", "created_at": "1"}
        with pytest.raises(sqlite3.IntegrityError, match="claim rejected"):
            repository.claim_candidate_misp_action(action)
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as observer:
            assert observer.execute(
                "SELECT COUNT(*) FROM objects WHERE kind='candidate-misp-action'"
            ).fetchone() == (0,)
        assert repository.connection.in_transaction
        repository.connection.rollback()  # Explicit legacy caller responsibility.
        repository.connection.execute("DROP TRIGGER reject_claim")
        with ThreadPoolExecutor(max_workers=1) as executor:
            assert executor.submit(repository.claim_candidate_misp_action, action).result(5)
        assert not repository.claim_candidate_misp_action({**action, "status": "changed"})
        assert repository.list_candidate_misp_actions("candidate") == [action]
    finally:
        repository.close()


def test_sqlite_workflow_uses_late_list_query_records_and_serializer(tmp_path, monkeypatch):
    repository = SQLiteRepository(tmp_path / "seams.db")
    try:
        seed(repository)
        calls = []
        original_parts = repository._candidate_query_parts
        original_serialize = repository._serialize

        def parts(*args):
            calls.append(("parts", available_to_peer(repository._lock)))
            return original_parts(*args)

        def records(identifiers):
            calls.append(("records", available_to_peer(repository._lock)))
            assert identifiers == ["candidate"]
            return {"decisions": [decision("current", verdict="FALSE_POSITIVE")], "actions": []}

        def serialize(value):
            calls.append(("serialize", available_to_peer(repository._lock)))
            return original_serialize(value)

        monkeypatch.setattr(repository, "_candidate_query_parts", parts)
        monkeypatch.setattr(repository, "list_candidate_workflow_records", records)
        monkeypatch.setattr(repository, "_serialize", serialize)
        assert repository.candidate_workflow_counts(**QUERY)["done"] == 1
        repository.update_candidate("candidate", {"score": 10})
        assert calls == [("parts", False), ("records", False), ("serialize", False)]
        monkeypatch.setattr(
            repository, "_list", lambda kind: [{"candidate_id": "candidate", "kind": kind}]
        )
        assert repository.list_candidate_actions("candidate") == [
            {"candidate_id": "candidate", "kind": "candidate-action"}
        ]
    finally:
        repository.close()


@pytest.mark.parametrize("method", SQL_METHODS)
def test_sqlite_facade_uses_extracted_workflow_body(tmp_path, monkeypatch, method):
    storage = importlib.import_module(MODULE)
    helper = "sqlite_" + method
    assert hasattr(storage, helper), helper
    repository = SQLiteRepository(tmp_path / "delegation.db")
    failure = RuntimeError("reached extracted SQLite workflow body")

    def reached(*args, **kwargs):
        assert args[0] is repository
        raise failure

    try:
        monkeypatch.setattr(storage, helper, reached)
        with pytest.raises(RuntimeError) as caught:
            getattr(repository, method)(
                *SQL_METHODS[method], **(QUERY if method.endswith("counts") else {})
            )
        assert caught.value is failure
    finally:
        repository.close()
