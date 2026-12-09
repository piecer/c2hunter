"""Candidate-result extraction contracts and native SQLite witnesses."""

import importlib
import importlib.util
import inspect
import os
import sqlite3
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path

import pytest

from c2hunter_controller import repositories
from c2hunter_controller.repositories import MemoryRepository, Repository, SQLiteRepository

MODULE = "c2hunter_controller._candidate_result_storage"
QUERY = {"minimum_score": 0, "severity": None, "include_suppressed": True}
METHODS = {
    "save_candidates": (("job", []), {}),
    "get_candidates": (("job",), {}),
    "get_candidate": (("candidate",), {}),
    "query_candidates": ((), QUERY),
    "query_candidate_page": ((), {**QUERY, "sort": "-score", "page": 1, "page_size": 2}),
    "query_candidate_refs": ((), QUERY),
    "list_candidate_sets": ((), {}),
}


@pytest.fixture(autouse=True)
def source_origin():
    expected = os.environ.get("CANDIDATE_RESULT_SOURCE_ROOT")
    if expected:
        assert Path(repositories.__file__).resolve().is_relative_to(Path(expected).resolve())


def available_to_peer(lock):
    results = []

    def probe():
        acquired = lock.acquire(blocking=False)
        results.append(acquired)
        if acquired:
            lock.release()

    thread = threading.Thread(target=probe)
    thread.start()
    thread.join(5)
    assert not thread.is_alive()
    assert len(results) == 1
    return results[0]


def seed(repository):
    repository.save_job({"id": "job", "status": "COMPLETED"})
    repository.save_candidates("job", [{"id": "old", "score": 40, "nested": {"value": 1}}])


def page(repository, **kwargs):
    return repository.query_candidate_page(
        **{**QUERY, "sort": "-score", "page": 1, "page_size": 100, **kwargs}
    )


@pytest.fixture(params=["memory", "sqlite"])
def stored(request, tmp_path):
    repository = (
        MemoryRepository()
        if request.param == "memory"
        else SQLiteRepository(tmp_path / "results.db")
    )
    try:
        seed(repository)
        yield repository
    finally:
        repository.close()


def test_result_copy_replacement_parent_and_missing_contracts(stored):
    expected = [{"id": "one", "score": 50, "nested": {"value": 1}}]
    value = deepcopy(expected)
    stored.save_candidates("job", value)
    value[0]["nested"]["value"] = 2
    returned = stored.get_candidates("job")
    assert returned == expected
    returned[0]["nested"]["value"] = 3
    assert stored.get_candidate("one") == ("job", expected[0])
    assert stored.get_candidate("old") is None
    assert stored.get_candidates("missing") == []
    assert stored.get_candidate("missing") is None
    with pytest.raises(ValueError, match="^candidate parent job not found$"):
        stored.save_candidates("missing", expected)
    assert stored.get_candidates("job") == expected
    stored.save_candidates("job", [])
    assert stored.get_candidates("job") == []
    assert stored.list_candidate_sets() == (
        {"job": []} if isinstance(stored, MemoryRepository) else {}
    )


def test_result_filter_group_representative_counts_and_backend_ties(stored):
    values = [
        {"id": "older", "score": 90, "severity": "HIGH", "candidate_ip": "1", "last_seen": "1"},
        {"id": "a", "score": 50, "severity": "HIGH", "candidate_ip": "1", "last_seen": "2"},
        {"id": "b", "score": 50, "severity": "HIGH", "candidate_ip": "2", "last_seen": "2"},
        {"id": "hidden", "score": 100, "severity": "HIGH", "excluded": True},
        {"id": "low", "score": 1, "severity": "LOW"},
    ]
    stored.save_candidates("job", values)
    assert stored.get_candidates("job") == values
    assert stored.query_candidates(minimum_score=50, severity="HIGH") == [
        ("job", value) for value in values[:3]
    ]
    selected, total = page(stored, include_suppressed=False, minimum_score=50, severity="HIGH")
    assert total == 2
    expected = [{**values[1], "occurrence_count": 2, "duplicate_count": 1}, values[2]]
    if isinstance(stored, MemoryRepository):
        expected.reverse()
    assert selected == [("job", value) for value in expected]
    assert page(stored, include_suppressed=False, minimum_score=50, page_size=1, page=2) == (
        [("job", expected[1])],
        2,
    )
    assert stored.query_candidate_refs(**QUERY) == [
        (value["id"], value.get("excluded", False)) for value in values
    ]
    assert stored.get_candidates("job") == values


def test_result_nullable_timestamp_and_missing_score_backend_contracts(stored):
    values = [
        {"id": "a", "candidate_ip": "same", "last_seen": None},
        {"id": "b", "candidate_ip": "same", "last_seen": "9"},
    ]
    stored.save_candidates("job", values)
    # Memory stringifies None; SQL coalesces it to the empty string. SQLite's
    # generic query reads JSON (missing score => NULL), unlike its indexed page.
    if isinstance(stored, MemoryRepository):
        assert stored.query_candidates() == [("job", value) for value in values]
        representative = values[0]
    else:
        assert stored.query_candidates() == []
        representative = values[1]
    assert page(stored) == (
        [("job", {**representative, "occurrence_count": 2, "duplicate_count": 1})],
        1,
    )
    stored.save_candidates("job", [{"id": 7, "score": "20"}])
    assert stored.get_candidate("7") == (
        None if isinstance(stored, MemoryRepository) else ("job", {"id": 7, "score": "20"})
    )
    assert page(stored)[0][0][1] == {"id": 7, "score": "20"}


def test_memory_duplicate_ids_insertion_order_and_timestamp_stringification():
    repository = MemoryRepository()
    for job in ["z", "a"]:
        repository.save_job({"id": job})
    repository.save_candidates("z", [{"id": "same", "score": 7, "last_seen": None}])
    repository.save_candidates("a", [{"id": "same", "score": 7, "last_seen": "9"}])
    assert repository.get_candidate("same") == ("z", {"id": "same", "score": 7, "last_seen": None})
    assert list(repository.list_candidate_sets()) == ["z", "a"]
    assert page(repository) == (
        [
            (
                "z",
                {
                    "id": "same",
                    "score": 7,
                    "last_seen": None,
                    "occurrence_count": 2,
                    "duplicate_count": 1,
                },
            )
        ],
        1,
    )
    # Memory permits arbitrary sort fields; SQL deliberately rejects them.
    assert page(repository, sort="unknown")[1] == 1


@pytest.mark.parametrize("reader", ["query_candidate_page", "query_candidate_refs"])
def test_memory_dynamic_query_has_no_new_outer_lock(monkeypatch, reader):
    repository = MemoryRepository()
    calls = []

    def query(**kwargs):
        calls.append((kwargs, available_to_peer(repository._lock)))
        return [("job", {"id": "x", "score": 20})]

    monkeypatch.setattr(repository, "query_candidates", query)
    args, kwargs = METHODS[reader]
    getattr(repository, reader)(*args, **kwargs)
    assert calls == [(QUERY, True)]


def test_memory_deepcopy_remains_a_late_facade_module_lookup(monkeypatch):
    repository = MemoryRepository()
    seed(repository)
    original = repositories.deepcopy
    observations = []

    def copy(value):
        observations.append(available_to_peer(repository._lock))
        return original(value)

    monkeypatch.setattr(repositories, "deepcopy", copy)
    for method in [
        "save_candidates",
        "get_candidates",
        "get_candidate",
        "query_candidates",
        "list_candidate_sets",
    ]:
        args, kwargs = METHODS[method]
        if method == "save_candidates":
            args = ("job", [{"id": "candidate", "score": 40}])
        getattr(repository, method)(*args, **kwargs)
    assert observations == [False] * 5
    observations.clear()

    def query(**kwargs):
        # Replacement occurs after entry into query_candidate_page.
        monkeypatch.setattr(repositories, "deepcopy", copy)
        return [("job", {"id": "candidate"})]

    monkeypatch.setattr(repositories, "deepcopy", original)
    monkeypatch.setattr(repository, "query_candidates", query)
    assert page(repository)[1] == 1
    assert observations == [True]


def test_result_module_imports_without_facades_or_app():
    assert importlib.util.find_spec(MODULE) is not None, "candidate-result module not extracted"
    source = """
import importlib.abc
import sys
class DenyFacades(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in {'c2hunter_controller.app', 'c2hunter_controller.repositories',
                        'c2hunter_controller.production'}:
            raise AssertionError('reverse facade import: ' + fullname)
sys.meta_path.insert(0, DenyFacades())
import c2hunter_controller._candidate_result_storage
"""
    root = Path(repositories.__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "-c", source],
        env={"PYTHONPATH": str(root), "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("method", METHODS)
def test_memory_facade_delegates_result_body(monkeypatch, method):
    assert importlib.util.find_spec(MODULE) is not None, "candidate-result module not extracted"
    storage = importlib.import_module(MODULE)
    helper = "memory_" + method
    assert hasattr(storage, helper), helper
    repository = MemoryRepository()
    failure = RuntimeError("reached extracted result body")

    def reached(*args, **kwargs):
        assert args[0] is repository
        expected_free = method in {"query_candidate_page", "query_candidate_refs"}
        assert available_to_peer(repository._lock) is expected_free
        raise failure

    monkeypatch.setattr(storage, helper, reached)
    args, kwargs = METHODS[method]
    with pytest.raises(RuntimeError) as caught:
        getattr(repository, method)(*args, **kwargs)
    assert caught.value is failure


@pytest.mark.parametrize("adapter", [MemoryRepository, SQLiteRepository])
def test_result_signatures_match_retained_protocol(adapter):
    for method in METHODS:
        assert inspect.signature(getattr(adapter, method)) == inspect.signature(
            getattr(Repository, method)
        )


def raw_candidates(path):
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as observer:
        return observer.execute(
            "SELECT candidate_id,job_id,position,score,severity,excluded,data "
            "FROM candidate_records ORDER BY candidate_id"
        ).fetchall()


@pytest.mark.parametrize("fault", ["serialize", "constraint", "commit"])
def test_sqlite_native_late_save_failure_rolls_back_before_observer_cleanup(
    tmp_path, monkeypatch, fault
):
    path = tmp_path / "fault.db"
    repository = SQLiteRepository(path)
    seed(repository)
    connection = repository.connection
    before = raw_candidates(path)
    failure = RuntimeError("late serialization after DELETE")
    original = repository._serialize
    fired = []
    trace = []

    def serialize(value):
        if value["id"] == "bad":
            fired.append("serialize")
            assert connection.in_transaction
            assert connection.execute("SELECT count(*) FROM candidate_records").fetchone() == (0,)
            assert raw_candidates(path) == before
            assert not available_to_peer(repository._lock)
            raise failure
        return original(value)

    try:
        if fault == "serialize":
            monkeypatch.setattr(repository, "_serialize", serialize)
        elif fault == "constraint":
            connection.execute(
                "CREATE TEMP TRIGGER reject_candidate BEFORE INSERT ON candidate_records "
                "WHEN NEW.candidate_id='bad' BEGIN SELECT RAISE(ABORT,'late insert'); END"
            )
        else:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("CREATE TABLE guard_parent(id INTEGER PRIMARY KEY)")
            connection.execute(
                "CREATE TABLE guard_child(id INTEGER REFERENCES guard_parent(id) "
                "DEFERRABLE INITIALLY DEFERRED)"
            )
            connection.execute(
                "CREATE TEMP TRIGGER reject_candidate AFTER INSERT ON candidate_records "
                "WHEN NEW.candidate_id='bad' BEGIN INSERT INTO guard_child VALUES(1); END"
            )
        connection.set_trace_callback(trace.append)
        with pytest.raises((RuntimeError, sqlite3.IntegrityError)) as caught:
            repository.save_candidates("job", [{"id": "new"}, {"id": "bad"}])
        # Observe durable native state before closing/reopening or any manual cleanup.
        assert raw_candidates(path) == before
        assert not connection.in_transaction
        assert trace[0] == "BEGIN IMMEDIATE"
        assert trace[-1] == "ROLLBACK"
        if fault == "serialize":
            assert caught.value is failure
            assert fired == ["serialize"]
        elif fault == "commit":
            assert "COMMIT" in trace
            assert "FOREIGN KEY constraint failed" in str(caught.value)
        else:
            assert "late insert" in str(caught.value)
            assert any("'new'" in statement for statement in trace)
        monkeypatch.setattr(repository, "_serialize", original)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(repository.save_candidates, "job", [{"id": "reused"}]).result(5)
        assert raw_candidates(path)[0][0] == "reused"
        reopened = SQLiteRepository(path)
        try:
            assert reopened.get_candidates("job") == [{"id": "reused"}]
        finally:
            reopened.close()
    finally:
        repository.close()


def test_sqlite_json_query_indexed_page_refs_and_duplicate_id_contract(tmp_path):
    repository = SQLiteRepository(tmp_path / "indexed.db")
    try:
        seed(repository)
        repository.connection.execute(
            "UPDATE candidate_records SET score=99,severity='HIGH',excluded=1"
        )
        repository.connection.commit()
        assert repository.query_candidates(minimum_score=50, include_suppressed=True) == []
        assert page(repository, minimum_score=50)[1] == 1
        assert repository.query_candidate_refs(**QUERY) == [("old", True)]
        assert page(repository, sort="candidate_ip")[0][0][1]["score"] == 40
        with pytest.raises(KeyError, match="unknown"):
            page(repository, sort="unknown")
        repository.save_job({"id": "other"})
        with pytest.raises(sqlite3.IntegrityError):
            repository.save_candidates("other", [{"id": "old"}])
        assert repository.get_candidates("other") == []
        found = repository.get_candidate("old")
        assert found is not None and found[0] == "job"
        assert not repository.connection.in_transaction
    finally:
        repository.close()


def read_result(repository, reader):
    if reader == "get_candidates":
        return repository.get_candidates("job")
    if reader == "get_candidate":
        return repository.get_candidate("old")
    if reader == "query_candidate_page":
        return page(repository)
    args, kwargs = METHODS[reader]
    return getattr(repository, reader)(*args, **kwargs)


READERS = [name for name in METHODS if name != "save_candidates"]


@pytest.mark.parametrize("reader", READERS)
@pytest.mark.parametrize("fail", [False, True], ids=["commit", "rollback"])
def test_sqlite_native_save_fences_all_readers(tmp_path, monkeypatch, reader, fail):
    path = tmp_path / "reader.db"
    repository = SQLiteRepository(path)
    seed(repository)
    before = raw_candidates(path)
    old_result = read_result(repository, reader)
    real_lock, original = repository._lock, repository._serialize
    entered, release, attempted, settled = (threading.Event() for _ in range(4))
    threads = set()
    failure = RuntimeError("paused replacement serialization")

    class ObservedLock:
        def __enter__(self):
            if threading.get_ident() in threads:
                attempted.set()
                settled.set()
            return real_lock.__enter__()

        def __exit__(self, *args):
            return real_lock.__exit__(*args)

    def serialize(value):
        if value["id"] == "new":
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
            scoped.setattr(repository, "_serialize", serialize)
            with ThreadPoolExecutor(max_workers=2) as pool:
                writer = pool.submit(
                    repository.save_candidates, "job", [{"id": "new", "score": 90}]
                )
                try:
                    assert entered.wait(10)
                    assert raw_candidates(path) == before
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
        assert waited, "reader escaped the save fence"
        assert not repository.connection.in_transaction
        assert observed == (old_result if fail else read_result(repository, reader))
        assert raw_candidates(path) == before if fail else raw_candidates(path)[0][0] == "new"
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(repository.save_candidates, "job", [{"id": "reused"}]).result(5)
        assert raw_candidates(path)[0][0] == "reused"
    finally:
        release.set()
        repository.close()


@pytest.mark.parametrize("reader", [name for name in READERS if name != "query_candidate_refs"])
def test_sqlite_json_materialization_holds_lock(tmp_path, monkeypatch, reader):
    repository = SQLiteRepository(tmp_path / "decode.db")
    seed(repository)
    original = repositories.json.loads
    observations = []

    def decode(*args, **kwargs):
        observations.append(available_to_peer(repository._lock))
        return original(*args, **kwargs)

    try:
        with monkeypatch.context() as scoped:
            scoped.setattr(repositories.json, "loads", decode)
            read_result(repository, reader)
        assert observations and not any(observations)
        assert available_to_peer(repository._lock)
    finally:
        repository.close()


@pytest.mark.parametrize("method", [*METHODS, "_candidate_query_parts"])
def test_sqlite_facade_delegates_result_body(tmp_path, monkeypatch, method):
    storage = importlib.import_module(MODULE)
    helper = "sqlite_" + method.lstrip("_")
    assert hasattr(storage, helper), helper
    repository = SQLiteRepository(tmp_path / "delegation.db")
    failure = RuntimeError("reached extracted SQLite result body")

    def reached(*args, **kwargs):
        if method != "_candidate_query_parts":
            assert args[0] is repository
            assert not available_to_peer(repository._lock)
        else:
            assert args == (0, None, True)
        raise failure

    try:
        monkeypatch.setattr(storage, helper, reached)
        args, kwargs = METHODS.get(method, ((0, None, True), {}))
        with pytest.raises(RuntimeError) as caught:
            getattr(repository, method)(*args, **kwargs)
        assert caught.value is failure
        if method == "_candidate_query_parts":
            assert isinstance(inspect.getattr_static(SQLiteRepository, method), staticmethod)
    finally:
        repository.close()
