"""Original app characterization and standalone enrichment ownership contracts."""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import subprocess
import sys
import threading
from concurrent.futures import Future, ThreadPoolExecutor, wait
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import MemoryRepository


def app_module():
    return importlib.import_module("c2hunter_controller.app")


def stop_hook(app):
    return next(h for h in app.router.on_shutdown if h.__name__ == "stop_result_consumer")


def update_settings(client, **changes):
    previous = client.get("/api/v1/integration-settings").json()
    response = client.put(
        "/api/v1/integration-settings",
        json={
            **{
                k: v
                for k, v in previous.items()
                if k not in {"version", "updated_at", "updated_by"}
            },
            **changes,
            "expected_version": previous["version"],
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_app_characterization_late_factory_wait_pending_and_capacity_only_settings(monkeypatch):
    module = app_module()
    pools, factory_calls, saved, waits = [], [], [], []
    started, release = threading.Event(), threading.Event()
    repo = MemoryRepository()

    def factory(label, **kwargs):
        pool = ThreadPoolExecutor(**kwargs)
        pools.append(pool)
        factory_calls.append((label, kwargs))
        return pool

    class TI:
        def lookup_ip(self, ip_address):
            started.set()
            assert release.wait(5)
            return {"ip_address": ip_address, "providers": {}, "summary": {}}

    monkeypatch.setattr(module, "ThreadPoolExecutor", lambda **kw: factory("initial", **kw))
    app = module.create_app(
        Settings(
            environment="test",
            candidate_auto_enrichment_limit=1,
            candidate_auto_enrichment_workers=1,
            candidate_auto_enrichment_queue_capacity=1,
            threat_intel_request_delay_seconds=0,
        ),
        repo,
        threat_intel_service=TI(),
    )
    client = TestClient(app)
    original_save = repo.save_candidate_ti_lookup

    def save(record):
        saved.append(deepcopy(record))
        return original_save(record)

    def late_wait(pending):
        waits.append(set(pending))
        release.set()
        return wait(pending)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            assert tz is UTC
            return cls(2026, 12, 8, tzinfo=UTC)

    monkeypatch.setattr(module, "ThreadPoolExecutor", lambda **kw: factory("late", **kw))
    monkeypatch.setattr(module, "wait", late_wait)
    monkeypatch.setattr(repo, "save_candidate_ti_lookup", save)
    try:
        update_settings(client)
        assert len(pools) == 1  # Saving the same config must not replace a generation.
        update_settings(client, candidate_auto_enrichment_queue_capacity=2)
        assert factory_calls == [
            ("initial", {"max_workers": 1, "thread_name_prefix": "candidate-ti"}),
            ("late", {"max_workers": 1, "thread_name_prefix": "candidate-ti"}),
        ]
        assert pools[0]._shutdown
        assert app.state.candidate_enrichment_runtime() == {"workers": 1, "queue_capacity": 2}
        monkeypatch.setattr(module, "datetime", Clock)
        monkeypatch.setattr(module.uuid, "uuid4", lambda: "pending-id")
        selected = {"id": "high", "candidate_ip": "203.0.113.2", "score": 90}
        app.state.schedule_candidate_enrichment(
            "job",
            [
                {"id": "low", "candidate_ip": "203.0.113.1", "score": 10},
                {"id": "status", "candidate_kind": "COMMUNICATION_STATUS", "score": 100},
                selected,
            ],
        )
        assert started.wait(5)
        assert (
            saved
            == [
                {
                    "id": "pending-id",
                    "candidate_id": "high",
                    "job_id": "job",
                    "candidate_ip": "203.0.113.2",
                    "origin": "AUTO",
                    "status": "PENDING",
                    "fetched_at": "2026-12-08T00:00:00+00:00",
                    "providers": {},
                    "summary": {},
                }
            ]
            * 2
        )  # Scheduling and the worker each persist the same pending record.
        app.state.wait_for_candidate_enrichment()
        assert len(waits) == 1 and len(waits[0]) == 1
        assert saved[-1]["status"] == "COMPLETED"
        assert saved[-1]["id"] == "pending-id"
        assert [h.__name__ for h in app.router.on_startup][-1] == "start_result_consumer"
        assert [h.__name__ for h in app.router.on_shutdown][-1] == "stop_result_consumer"
    finally:
        release.set()
        stop_hook(app)()
        client.close()
    assert all(pool._shutdown for pool in pools)
    assert not any(thread.is_alive() for pool in pools for thread in pool._threads)


def test_app_characterization_late_background_type_and_method_borrows_primary(monkeypatch):
    module = app_module()
    children, closed, methods = [], [], []

    class Repository(MemoryRepository):
        def for_background_worker(self):
            raise AssertionError("method must be resolved after app construction")

        def close(self):
            closed.append(self)

    class TI:
        def lookup_ip(self, ip_address):
            return {"ip_address": ip_address, "providers": {}, "summary": {}}

    repo = Repository()
    app = module.create_app(
        Settings(environment="test", candidate_auto_enrichment_workers=1),
        repo,
        threat_intel_service=TI(),
    )

    def create_worker():
        child = Repository()
        children.append(child)
        methods.append(threading.get_ident())
        return child

    monkeypatch.setattr(module, "PostgresRepository", Repository)
    monkeypatch.setattr(repo, "for_background_worker", create_worker)
    try:
        for index in range(2):
            app.state.schedule_candidate_enrichment(
                "job", [{"id": str(index), "candidate_ip": "203.0.113.1", "score": 90}]
            )
            app.state.wait_for_candidate_enrichment()
        assert len(children) == 1
        assert methods[0] != threading.get_ident()
        assert len(children[0].list_candidate_ti_lookups("0")) == 1
        assert len(children[0].list_candidate_ti_lookups("1")) == 1
    finally:
        stop_hook(app)()
    assert closed == children
    assert repo not in closed


def test_standalone_runtime_boundary_exists():
    assert importlib.util.find_spec("c2hunter_controller.candidate_enrichment_runtime") is not None
    source = Path(__file__).parents[1] / "src"
    code = f"""
import sys
sys.path.insert(0, {str(source)!r})
class BlockServices:
    def find_spec(self, fullname, *args):
        if fullname in {{'c2hunter_controller.app', 'c2hunter_controller.production',
                         'c2hunter_controller.repositories'}}:
            raise AssertionError(fullname)
sys.meta_path.insert(0, BlockServices())
from concurrent.futures import ThreadPoolExecutor, wait
from c2hunter_controller.candidate_enrichment_runtime import CandidateEnrichmentRuntime
primary = object()
owner = CandidateEnrichmentRuntime(
    workers=1, queue_capacity=2, repository=primary,
    is_background_repository=lambda repo: False,
    executor_factory=ThreadPoolExecutor, wait_for_futures=wait,
)
assert owner.snapshot() == {{'workers': 1, 'queue_capacity': 2}}
completed = []
def run(job_id, candidate, pending, settings):
    assert owner.repository_for_worker() is primary
    completed.append((job_id, candidate, pending, settings))
def reject(*args):
    raise AssertionError(args)
owner.submit('job', {{'id': 'candidate'}}, {{'version': 1}},
             create_pending=lambda: {{'id': 'pending'}}, run=run, reject=reject)
owner.wait()
assert completed == [('job', {{'id': 'candidate'}}, {{'id': 'pending'}}, {{'version': 1}})]
retired = owner.executor
owner.reconfigure(workers=1, queue_capacity=1)
owner.stop()
owner.drain()
assert owner.executor._shutdown and retired._shutdown
assert not any(t.is_alive() for pool in (owner.executor, retired) for t in pool._threads)
print('standalone construction, execution and drain passed')
"""
    completed = subprocess.run(
        [sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=15
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "standalone construction, execution and drain passed"


def runtime(**overrides):
    module = importlib.import_module("c2hunter_controller.candidate_enrichment_runtime")
    return module.CandidateEnrichmentRuntime(
        **{
            "workers": 1,
            "queue_capacity": 1,
            "repository": object(),
            "is_background_repository": lambda repo: False,
            "executor_factory": ThreadPoolExecutor,
            "wait_for_futures": wait,
            **overrides,
        }
    )


def locks_available_from_peer(owner):
    observed = []

    def probe():
        for lock in (owner._lifecycle_lock, owner._futures_lock):
            acquired = lock.acquire(blocking=False)
            observed.append(acquired)
            if acquired:
                lock.release()

    peer = threading.Thread(target=probe)
    peer.start()
    peer.join(5)
    assert not peer.is_alive()
    return observed


@pytest.mark.parametrize("immediate", [False, True])
def test_submit_sync_callbacks_and_cancel_outside_locks(immediate):
    events, futures, waits = [], [], []
    candidate, settings = {"id": "candidate"}, {"version": 1}

    class ObservedFuture(Future):
        def add_done_callback(self, fn):
            assert locks_available_from_peer(owner) == [True, True]
            events.append("callback")
            super().add_done_callback(fn)

        def cancel(self):
            assert locks_available_from_peer(owner) == [True, True]
            events.append("cancel")
            return super().cancel()

    class Executor(ThreadPoolExecutor):
        def submit(self, fn, *args, **kwargs):
            events.append("submit")
            future = ObservedFuture()
            futures.append(future)
            if immediate:
                future.set_result(fn(*args, **kwargs))
            return future

    owner = runtime(
        executor_factory=Executor, wait_for_futures=lambda pending: waits.append(pending)
    )
    records, failures = [], []

    def pending():
        assert locks_available_from_peer(owner) == [True, True]
        record = {"id": str(len(records))}
        records.append(record)
        events.append("pending")
        return record

    def run(job_id, selected, record, policy):
        assert job_id == "job" and selected is candidate
        assert record is records[-1]
        assert policy == settings and policy is not settings
        return "completed"

    def reject(record, reason):
        if futures and futures[0].cancelled() and record is records[0]:
            assert locks_available_from_peer(owner) == [True, True]
            assert futures[0] not in owner._futures
        failures.append((record, reason))

    def submit():
        owner.submit("job", candidate, settings, create_pending=pending, run=run, reject=reject)

    try:
        # These controls would catch an invalid same-thread/reentrant-lock oracle.
        with owner._lifecycle_lock, owner._futures_lock:
            assert locks_available_from_peer(owner) == [False, False]
        assert locks_available_from_peer(owner) == [True, True]
        submit()
        assert events == ["pending", "submit", "callback"]
        owner.wait()
        assert waits == ([] if immediate else [{futures[0]}])
        submit()
        if immediate:
            assert failures == []
            assert all(f.result() == "completed" for f in futures)
        else:
            assert failures == [(records[1], "capacity")]
        owner.stop()
        if not immediate:
            assert futures[0].cancelled()
            assert failures[-1] == (records[0], "stopping")
        assert owner._futures == set()
        submit()
        assert failures[-1] == (records[-1], "stopping")
        assert owner._capacity.acquire(blocking=False)
        assert not owner._capacity.acquire(blocking=False)
        owner._capacity.release()
    finally:
        owner.stop()
        owner.drain()


def test_reconfigure_keeps_generation_capacity_and_drains_retired_threads():
    pools, shutdowns, rejected = [], [], []
    old_started, new_started, old_release, new_release = (threading.Event() for _ in range(4))

    class Executor(ThreadPoolExecutor):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            pools.append(self)

        def shutdown(self, wait=True, *, cancel_futures=False):
            assert locks_available_from_peer(owner) == [True, True]
            shutdowns.append((self, wait, cancel_futures))
            return super().shutdown(wait=wait, cancel_futures=cancel_futures)

    owner = runtime(executor_factory=Executor)
    old_capacity = owner._capacity

    def run(job_id, candidate, pending, policy):
        del job_id, pending, policy
        if candidate["id"] == "old":
            old_started.set()
            assert old_release.wait(5)
        else:
            new_started.set()
            assert new_release.wait(5)

    def submit(name):
        owner.submit(
            "job",
            {"id": name},
            {},
            create_pending=lambda: {"id": name},
            run=run,
            reject=lambda record, reason: rejected.append((record["id"], reason)),
        )

    try:
        submit("old")
        assert old_started.wait(5)
        old_future = next(iter(owner._futures))
        old_completed = threading.Event()
        old_future.add_done_callback(lambda done: old_completed.set())
        owner.reconfigure(workers=1, queue_capacity=2)
        assert owner.snapshot() == {"workers": 1, "queue_capacity": 2}
        assert owner.executor is pools[1] and owner._capacity is not old_capacity
        assert shutdowns == [(pools[0], False, False)]
        assert owner._retired_executors == [pools[0]]
        submit("new-running")
        assert new_started.wait(5)
        submit("new-queued")
        submit("overflow")
        assert rejected == [("overflow", "capacity")]
        old_release.set()
        assert old_completed.wait(5)
        assert old_future.result(timeout=5) is None
        assert old_capacity.acquire(blocking=False)
        assert not old_capacity.acquire(blocking=False)
        old_capacity.release()
        # Old completion must not return a permit to the replacement generation.
        assert not owner._capacity.acquire(blocking=False)
        owner.stop()
        assert rejected == [("overflow", "capacity"), ("new-queued", "stopping")]
        assert not owner._repositories
        new_release.set()
        owner.drain()
        assert shutdowns == [
            (pools[0], False, False),
            (pools[1], True, True),
            (pools[0], True, True),
        ]
        assert not any(t.is_alive() for pool in pools for t in pool._threads)
    finally:
        old_release.set()
        new_release.set()
        owner.stop()
        owner.drain()


@pytest.mark.parametrize("background", [False, True])
def test_worker_repositories_are_thread_local_and_close_only_after_all_pools_drain(background):
    pools, children, closed, errors = [], [], [], []
    release, draining = threading.Event(), threading.Event()
    old_ready = threading.Barrier(3)
    new_ready = threading.Barrier(2)

    class Repository:
        def __init__(self):
            self.created_on = threading.get_ident()

        def for_background_worker(self):
            assert self is primary and background
            child = Repository()
            children.append(child)
            return child

        def close(self):
            assert self is not primary
            assert all(pool._shutdown for pool in pools)
            assert not any(t.is_alive() for pool in pools for t in pool._threads)
            closed.append(self)

    class Executor(ThreadPoolExecutor):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            pools.append(self)

        def shutdown(self, wait=True, *, cancel_futures=False):
            if wait:
                assert locks_available_from_peer(owner) == [True, True]
                draining.set()
            return super().shutdown(wait=wait, cancel_futures=cancel_futures)

    primary = Repository()
    owner = runtime(
        workers=2,
        queue_capacity=2,
        repository=primary,
        is_background_repository=lambda repo: background and isinstance(repo, Repository),
        executor_factory=Executor,
    )

    def use_repository(ready):
        first = owner.repository_for_worker()
        assert owner.repository_for_worker() is first
        if background:
            assert first is not primary and first.created_on == threading.get_ident()
        else:
            assert first is primary
        ready.wait(5)
        assert release.wait(5)
        assert first not in closed
        return first

    def drain():
        try:
            owner.drain()
        except BaseException as exc:
            errors.append(exc)

    drainer = None
    try:
        assert callable(getattr(owner, "repository_for_worker", None))
        futures = [owner.executor.submit(use_repository, old_ready) for _ in range(2)]
        old_ready.wait(5)
        owner.reconfigure(workers=1, queue_capacity=1)
        futures.append(owner.executor.submit(use_repository, new_ready))
        new_ready.wait(5)
        assert len(children) == (3 if background else 0)
        assert len({child.created_on for child in children}) == len(children)
        owner.stop()
        drainer = threading.Thread(target=drain)
        drainer.start()
        assert draining.wait(5)
        assert closed == [] and drainer.is_alive()
        release.set()
        for future in futures:
            future.result(timeout=5)
        drainer.join(5)
        assert not drainer.is_alive() and errors == []
        assert len(closed) == len(children) and set(closed) == set(children)
        assert closed == owner._repositories  # Registration order, not thread creation order.
        assert primary not in closed
    finally:
        release.set()
        old_ready.abort()
        new_ready.abort()
        if drainer is not None:
            drainer.join(5)
            assert not drainer.is_alive()
        else:
            owner.stop()
            owner.drain()


def test_app_uses_owner_without_changing_shared_shutdown_order(monkeypatch):
    app = app_module().create_app(Settings(environment="test"), MemoryRepository())
    handler = stop_hook(app)
    values = inspect.getclosurevars(handler).nonlocals
    calls = []
    try:
        module = importlib.import_module("c2hunter_controller.candidate_enrichment_runtime")
        owner = values.get("enrichment_runtime")
        assert isinstance(owner, module.CandidateEnrichmentRuntime)
        assert "enrichment_executor" not in values  # No stale compatibility alias.

        def observe(obj, method, label):
            original = getattr(obj, method)

            def call(*args, **kwargs):
                calls.append(label)
                return original(*args, **kwargs)

            monkeypatch.setattr(obj, method, call)

        observe(owner, "stop", "fence/cancel")
        observe(values["external_request_gate"], "cancel", "gate")
        observe(values["result_stop"], "set", "consumer-stop")
        observe(owner, "drain", "drain/close")

        class Consumer:
            def join(self):
                calls.append("consumer-join")

        cells = dict(zip(handler.__code__.co_freevars, handler.__closure__, strict=True))
        cells["result_consumer_thread"].cell_contents = Consumer()
        handler()
        assert calls == ["fence/cancel", "gate", "consumer-stop", "consumer-join", "drain/close"]
    finally:
        handler()
