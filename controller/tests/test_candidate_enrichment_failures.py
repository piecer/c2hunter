"""Failure/admission contracts, not preservation of the old failure symptoms."""

from __future__ import annotations

import importlib
import threading
from concurrent.futures import Future, ThreadPoolExecutor, wait

import pytest
from fastapi.testclient import TestClient

from c2hunter_controller.candidate_enrichment_runtime import CandidateEnrichmentRuntime
from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import MemoryRepository


def runtime(**changes):
    return CandidateEnrichmentRuntime(
        **{
            "workers": 1,
            "queue_capacity": 2,
            "repository": object(),
            "is_background_repository": lambda repository: False,
            "executor_factory": ThreadPoolExecutor,
            "wait_for_futures": wait,
            **changes,
        }
    )


def permits(capacity):
    count = 0
    while capacity.acquire(blocking=False):
        count += 1
    for _ in range(count):
        capacity.release()
    return count


def submit(owner, name, *, pending=None, run=None, reject=None):
    owner.submit(
        "job",
        {"id": name},
        {"version": 1},
        create_pending=pending or (lambda: {"id": name}),
        run=run or (lambda *args: None),
        reject=reject or (lambda *args: None),
    )


def test_generation_is_selected_after_pending_persistence():
    owner = runtime()
    original = owner.executor
    old_capacity = owner._capacity
    ran, rejected = [], []

    def pending():
        owner.reconfigure(workers=1, queue_capacity=3)
        assert original._shutdown
        return {"id": "candidate"}

    try:
        submit(
            owner,
            "candidate",
            pending=pending,
            run=lambda *args: ran.append("candidate"),
            reject=lambda *args: rejected.append(args),
        )
        owner.wait()
        assert ran == ["candidate"] and rejected == []
        assert permits(old_capacity) == 2
        assert permits(owner._capacity) == 3
    finally:
        owner.stop()
        owner.drain()


@pytest.mark.parametrize("native_start", [False, True])
def test_failed_submit_aborts_once_and_fences_the_failed_executor(monkeypatch, native_start):
    failure = RuntimeError("injected submit/start failure")
    calls, ran, rejected = [], [], []

    class BeforeEffectExecutor(ThreadPoolExecutor):
        def submit(self, *args, **kwargs):
            calls.append("submit")
            raise failure

    owner = runtime(executor_factory=ThreadPoolExecutor if native_start else BeforeEffectExecutor)
    original_start = threading.Thread.start

    def start(thread):
        if thread.name.startswith("candidate-ti"):
            calls.append("start")
            raise failure
        return original_start(thread)

    if native_start:
        monkeypatch.setattr(threading.Thread, "start", start)
    failed_pool = owner.executor
    capacity = owner._capacity
    try:
        with pytest.raises(RuntimeError) as raised:
            submit(
                owner,
                "first",
                run=lambda *args: ran.append("first"),
                reject=lambda record, reason: rejected.append((record["id"], reason)),
            )
        assert raised.value is failure
        assert permits(capacity) == 2
        assert rejected == [("first", "submission")]
        # No repeated native start/enqueue attempts, replacement threads or orphan growth.
        for index in range(5):
            submit(
                owner,
                str(index),
                run=lambda *args: ran.append("late"),
                reject=lambda record, reason: rejected.append((record["id"], reason)),
            )
        assert len(calls) == 1
        assert failed_pool._shutdown and failed_pool._work_queue.qsize() <= 1
        assert ran == [] and permits(capacity) == 2 and not owner._futures
        assert len(rejected) == 6 and {reason for _, reason in rejected} == {"submission"}
        monkeypatch.setattr(threading.Thread, "start", original_start)
        owner._executor_factory = ThreadPoolExecutor
        owner.reconfigure(workers=1, queue_capacity=3)
        submit(owner, "healthy", run=lambda *args: ran.append("healthy"))
        owner.wait()
        assert ran == ["healthy"] and permits(capacity) == 2
    finally:
        monkeypatch.setattr(threading.Thread, "start", original_start)
        owner.stop()
        owner.drain()


def test_submit_error_after_execution_starts_keeps_custody_until_return():
    started, release = threading.Event(), threading.Event()
    failure = RuntimeError("submit lost its return after starting")
    rejected, runs, futures = [], [], []

    class AfterEffectExecutor(ThreadPoolExecutor):
        def submit(self, *args, **kwargs):
            future = super().submit(*args, **kwargs)
            futures.append(future)
            assert started.wait(5)
            raise failure

    owner = runtime(executor_factory=AfterEffectExecutor)

    def run(*args):
        runs.append("started")
        started.set()
        assert release.wait(5)
        runs.append("completed")

    try:
        with pytest.raises(RuntimeError) as raised:
            submit(owner, "running", run=run, reject=lambda *args: rejected.append(args))
        assert raised.value is failure
        assert permits(owner._capacity) == 1 and runs == ["started"] and rejected == []
        release.set()
        futures[0].result(5)
        owner.stop()
        owner.drain()
        assert runs == ["started", "completed"] and rejected == []
        assert permits(owner._capacity) == 2 and not owner._futures
    finally:
        release.set()
        owner.stop()
        owner.drain()


def test_native_orphan_cannot_run_provider_even_if_retirement_fails(monkeypatch):
    owner = runtime(workers=2, queue_capacity=3)
    started, release, orphan_entered = (threading.Event() for _ in range(3))
    primary, secondary = RuntimeError("native start failed"), RuntimeError("retirement failed")
    fired, ran, rejected = [], [], []

    def running(*args):
        started.set()
        assert release.wait(5)

    submit(owner, "running", run=running)
    assert started.wait(5)
    original_start = threading.Thread.start
    original_shutdown = owner.executor.shutdown
    original_run = owner._run

    def start(thread):
        if thread.name.startswith("candidate-ti"):
            fired.append("native-start")
            raise primary
        return original_start(thread)

    def shutdown(wait=True, *, cancel_futures=False):
        if not wait:
            fired.append("retirement")
            raise secondary
        return original_shutdown(wait=wait, cancel_futures=cancel_futures)

    def observed_run(ticket, *args):
        if ticket.pending["id"] == "orphan":
            orphan_entered.set()
        return original_run(ticket, *args)

    monkeypatch.setattr(threading.Thread, "start", start)
    monkeypatch.setattr(owner.executor, "shutdown", shutdown)
    monkeypatch.setattr(owner, "_run", observed_run)
    try:
        with pytest.raises(RuntimeError) as raised:
            submit(
                owner,
                "orphan",
                run=lambda *a: ran.append("provider"),
                reject=lambda p, r: rejected.append((p["id"], r)),
            )
        assert raised.value is primary
        assert fired == ["native-start", "retirement"] and owner.failure() is secondary
        assert permits(owner._capacity) == 2
        for index in range(5):
            submit(
                owner,
                str(index),
                run=lambda *a: ran.append("provider"),
                reject=lambda p, r: rejected.append((p["id"], r)),
            )
        assert fired == ["native-start", "retirement"]
        assert owner.executor._work_queue.qsize() == 1
        release.set()
        assert orphan_entered.wait(5)  # The real queued wrapper, not just cancel(), ran.
        owner.stop()
        with pytest.raises(RuntimeError) as drained:
            owner.drain()
        assert drained.value is secondary
        assert ran == [] and rejected[0] == ("orphan", "submission")
        assert len(rejected) == 6 and permits(owner._capacity) == 3
        assert not owner._tickets and not owner._futures
    finally:
        release.set()
        monkeypatch.setattr(threading.Thread, "start", original_start)
        owner.stop()
        with pytest.raises(RuntimeError) as drained:
            owner.drain()
        assert drained.value is secondary


def test_explicit_configuration_can_replace_a_failed_generation_without_retrying_work():
    failure = RuntimeError("submit failed")

    class Broken(ThreadPoolExecutor):
        def submit(self, *args, **kwargs):
            raise failure

    owner = runtime(executor_factory=Broken)
    old = owner.executor
    ran, rejected = [], []
    try:
        with pytest.raises(RuntimeError) as raised:
            submit(
                owner,
                "failed",
                run=lambda *a: ran.append("failed"),
                reject=lambda p, r: rejected.append(r),
            )
        assert raised.value is failure
        owner._executor_factory = ThreadPoolExecutor
        owner.reconfigure(workers=1, queue_capacity=2)
        assert owner.executor is not old and old._shutdown
        submit(owner, "new", run=lambda *a: ran.append("new"))
        owner.wait()
        assert ran == ["new"] and rejected == ["submission"]
    finally:
        owner.stop()
        owner.drain()


@pytest.mark.parametrize("inline", [False, True])
def test_submit_error_after_completed_effect_does_not_reject_or_release_twice(inline):
    failure = RuntimeError("submit failed after completed execution")
    ran, rejected = [], []

    class CompletedEffectExecutor(ThreadPoolExecutor):
        def submit(self, function, *args, **kwargs):
            if inline:
                function(*args, **kwargs)
            else:
                super().submit(function, *args, **kwargs).result(5)
            raise failure

    owner = runtime(executor_factory=CompletedEffectExecutor)
    try:
        with pytest.raises(RuntimeError) as raised:
            submit(
                owner,
                "candidate",
                run=lambda *a: ran.append(True),
                reject=lambda *a: rejected.append(True),
            )
        assert raised.value is failure and ran == [True] and rejected == []
        assert permits(owner._capacity) == 2 and not owner._tickets and not owner._futures
        assert owner._generation.submitting == owner._admissions == 0
    finally:
        owner.stop()
        owner.drain()


def locks_available(owner):
    result = []

    def peer():
        for lock in (owner._lifecycle_lock, owner._futures_lock, owner._repository_lock):
            acquired = lock.acquire(blocking=False)
            result.append(acquired)
            if acquired:
                lock.release()

    thread = threading.Thread(target=peer)
    thread.start()
    thread.join(5)
    assert not thread.is_alive()
    return result


def test_inline_execution_and_immediate_callback_hold_no_owner_lock():
    class InlineExecutor(ThreadPoolExecutor):
        def submit(self, function, *args, **kwargs):
            future = Future()
            future.set_result(function(*args, **kwargs))
            return future

    owner = runtime(executor_factory=InlineExecutor)
    observed = []
    try:
        with owner._lifecycle_lock, owner._futures_lock, owner._repository_lock:
            assert locks_available(owner) == [False, False, False]
        submit(owner, "inline", run=lambda *args: observed.append(locks_available(owner)))
        assert observed == [[True, True, True]]
        assert permits(owner._capacity) == 2 and not owner._futures
    finally:
        owner.stop()
        owner.drain()


@pytest.mark.parametrize("gap", ["registry", "callback", "pending"])
def test_stop_and_drain_cover_inflight_submission_gaps(monkeypatch, gap):
    owner = runtime()
    started, release = threading.Event(), threading.Event()
    paused, resume = threading.Event(), threading.Event()
    draining, drained = threading.Event(), threading.Event()
    ran, rejected, errors = [], [], []
    threads = []

    def launch(function, name):
        def invoke():
            try:
                function()
            except BaseException as exc:
                errors.append(exc)

        thread = threading.Thread(target=invoke, name=name)
        threads.append(thread)
        thread.start()
        return thread

    def first(*args):
        started.set()
        assert release.wait(5)

    submit(owner, "first", run=first)
    assert started.wait(5)
    fired = []

    def pause():
        if threading.current_thread().name == "second-submitter" and not fired:
            fired.append(gap)
            paused.set()
            assert resume.wait(5)

    if gap == "registry":
        real_lock = owner._futures_lock

        class RegistryLock:
            def __enter__(self):
                pause()
                real_lock.acquire()

            def __exit__(self, *args):
                real_lock.release()

        monkeypatch.setattr(owner, "_futures_lock", RegistryLock())
    elif gap == "callback":
        original = Future.add_done_callback

        def install(future, callback):
            pause()
            return original(future, callback)

        monkeypatch.setattr(Future, "add_done_callback", install)

    def pending():
        if gap == "pending":
            pause()
        return {"id": "second"}

    def drain():
        draining.set()
        owner.drain()
        drained.set()

    try:
        launch(
            lambda: submit(
                owner,
                "second",
                pending=pending,
                run=lambda *args: ran.append("second"),
                reject=lambda p, r: rejected.append((p["id"], r)),
            ),
            "second-submitter",
        )
        assert paused.wait(5)
        owner.stop()
        release.set()
        launch(drain, "drainer")
        assert draining.wait(5)
        assert not drained.wait(0.1), "drain escaped an admitted pending/callback operation"
        assert ran == []
        resume.set()
        for thread in threads:
            thread.join(5)
            assert not thread.is_alive()
        assert drained.is_set() and not errors and fired == [gap]
        assert rejected == [("second", "stopping")]
        assert not owner._futures and permits(owner._capacity) == 2
    finally:
        release.set()
        resume.set()
        for thread in threads:
            thread.join(5)
        owner.stop()
        owner.drain()


@pytest.mark.parametrize("after_registration", [False, True])
def test_callback_install_failure_cancels_work_and_keeps_failure_visible(
    monkeypatch, after_registration
):
    owner = runtime()
    started, release = threading.Event(), threading.Event()
    failure = RuntimeError("callback installation failed")
    ran, rejected, fired = [], [], []

    def run(*args):
        started.set()
        assert release.wait(5)

    submit(owner, "running", run=run)
    assert started.wait(5)
    original = Future.add_done_callback

    def install(future, callback):
        fired.append(True)
        if after_registration:
            original(future, callback)
        raise failure

    try:
        monkeypatch.setattr(Future, "add_done_callback", install)
        with pytest.raises(RuntimeError) as raised:
            submit(
                owner,
                "queued",
                run=lambda *args: ran.append("queued"),
                reject=lambda p, r: rejected.append((p["id"], r)),
            )
        assert raised.value is failure and fired == [True]
        monkeypatch.setattr(Future, "add_done_callback", original)
        assert owner.failure() is failure
        release.set()
        owner.stop()
        with pytest.raises(RuntimeError) as drained:
            owner.drain()
        assert drained.value is failure
        assert ran == [] and rejected == [("queued", "submission")]
        assert not owner._futures and not owner._tickets and permits(owner._capacity) == 2
    finally:
        release.set()
        monkeypatch.setattr(Future, "add_done_callback", original)
        owner.stop()
        try:
            owner.drain()
        except RuntimeError as error:
            assert error is failure


def test_submit_primary_survives_rejection_and_retirement_errors():
    primary, rejection, retirement = (RuntimeError(name) for name in ("submit", "reject", "retire"))
    attempts = []

    class BrokenExecutor(ThreadPoolExecutor):
        def submit(self, *args, **kwargs):
            raise primary

        def shutdown(self, wait=True, *, cancel_futures=False):
            if not wait:
                attempts.append("retire")
                raise retirement
            return super().shutdown(wait=wait, cancel_futures=cancel_futures)

    owner = runtime(executor_factory=BrokenExecutor)

    def reject(*args):
        attempts.append("reject")
        assert locks_available(owner) == [True, True, True]
        raise rejection

    try:
        with pytest.raises(RuntimeError) as raised:
            submit(owner, "candidate", reject=reject)
        assert raised.value is primary and attempts == ["reject", "retire"]
        assert owner.failure() is rejection
        assert not owner._tickets and permits(owner._capacity) == 2
    finally:
        owner.stop()
        with pytest.raises(RuntimeError) as drained:
            owner.drain()
        assert drained.value is rejection


@pytest.fixture
def application(monkeypatch):
    module = importlib.import_module("c2hunter_controller.app")
    pools, calls, cleanup_errors = [], [], []

    def factory(**kwargs):
        pool = ThreadPoolExecutor(**kwargs)
        pools.append(pool)
        return pool

    class TI:
        def lookup_ip(self, address):
            calls.append(address)
            return {"providers": {}, "summary": {}}

    monkeypatch.setattr(module, "ThreadPoolExecutor", factory)
    repository = MemoryRepository()
    app = module.create_app(
        Settings(
            environment="test",
            candidate_auto_enrichment_workers=1,
            candidate_auto_enrichment_queue_capacity=2,
            threat_intel_request_delay_seconds=0,
        ),
        repository,
        threat_intel_service=TI(),
    )
    stop = app.state.lifecycle.results.stop
    owner = app.state.lifecycle.results.enrichment
    client = TestClient(app)
    try:
        yield module, repository, app, owner, client, pools, calls, cleanup_errors
    finally:
        try:
            stop()
        except Exception as error:
            assert any(error is expected for expected in cleanup_errors)
        client.close()
        assert all(pool._shutdown for pool in pools)
        assert not any(thread.is_alive() for pool in pools for thread in pool._threads)


def settings_payload(client, **changes):
    current = client.get("/api/v1/integration-settings").json()
    return {
        **{k: v for k, v in current.items() if k not in {"version", "updated_at", "updated_by"}},
        **changes,
        "expected_version": current["version"],
    }


def test_factory_failure_precedes_persistent_settings_change(application, monkeypatch):
    module, repo, app, owner, client, pools, _, _ = application
    before = repo.get_integration_settings()
    original, capacity = owner.executor, owner._capacity
    failure = RuntimeError("executor factory failed")
    fired, observed = [], []

    def broken(**kwargs):
        fired.append(True)
        observed.append(locks_available(owner))
        raise failure

    monkeypatch.setattr(module, "ThreadPoolExecutor", broken)
    with pytest.raises(RuntimeError) as raised:
        client.put(
            "/api/v1/integration-settings",
            json=settings_payload(client, candidate_auto_enrichment_queue_capacity=3),
        )
    assert raised.value is failure and fired == [True]
    assert repo.get_integration_settings() == before
    assert observed == [[True, True, True]]
    assert client.get("/api/v1/integration-settings").json() == app.state.integration_settings()
    assert owner.executor is original and owner._capacity is capacity and len(pools) == 1
    assert not original._shutdown and owner.snapshot() == {"workers": 1, "queue_capacity": 2}


def test_submission_failure_has_a_sanitized_terminal_record(application, monkeypatch):
    _, repo, app, owner, _, _, calls, _ = application
    failure = RuntimeError("sensitive executor implementation details")
    fired = []

    def fail(*args, **kwargs):
        fired.append(True)
        raise failure

    monkeypatch.setattr(owner.executor, "submit", fail)
    candidate = {"id": "candidate", "candidate_ip": "203.0.113.41", "score": 99}
    with pytest.raises(RuntimeError) as raised:
        app.state.schedule_candidate_enrichment("job", [candidate])
    assert raised.value is failure
    record = repo.list_candidate_ti_lookups("candidate")[0]
    assert record["status"] == "FAILED"
    assert record["providers"]["internal"]["error"] == "automatic enrichment submission failed"
    assert "sensitive" not in str(record)
    app.state.schedule_candidate_enrichment("job", [{**candidate, "id": "second"}])
    assert repo.list_candidate_ti_lookups("second")[0]["status"] == "FAILED"
    assert fired == [True] and calls == [] and permits(owner._capacity) == 2


def test_all_worker_closes_are_attempted_once_outside_locks_after_quiescence():
    children, closed, observations, pools = [], [], [], []
    failures = [RuntimeError("first close"), RuntimeError("later close")]

    class Repository:
        def for_background_worker(self):
            child = Repository()
            children.append(child)
            return child

        def close(self):
            assert self is not primary
            assert not any(t.is_alive() for p in pools for t in p._threads)
            observations.append(locks_available(owner))
            closed.append(self)
            if len(closed) <= 2:
                raise failures[len(closed) - 1]

    def factory(**kwargs):
        pool = ThreadPoolExecutor(**kwargs)
        pools.append(pool)
        return pool

    primary = Repository()
    owner = runtime(
        workers=2,
        repository=primary,
        executor_factory=factory,
        is_background_repository=lambda repo: isinstance(repo, Repository),
    )
    barrier = threading.Barrier(3)

    def use_repository():
        result = owner.repository_for_worker()
        barrier.wait(5)
        return result

    futures = [owner.executor.submit(use_repository) for _ in range(2)]
    barrier.wait(5)
    for future in futures:
        future.result(5)
    owner.reconfigure(workers=1, queue_capacity=3)
    owner.executor.submit(owner.repository_for_worker).result(5)
    owner.stop()
    with pytest.raises(RuntimeError) as first:
        owner.drain()
    assert first.value is failures[0]
    assert closed == owner._repositories and len(closed) == 3
    assert observations == [[True, True, True]] * 3
    assert owner.failures() == tuple(failures)
    with pytest.raises(RuntimeError) as second:
        owner.drain()
    assert second.value is failures[0] and len(closed) == 3
    assert owner.failures() == tuple(failures)
    assert primary not in closed


def test_background_factory_returning_primary_does_not_transfer_ownership():
    closed = []

    class Repository:
        def for_background_worker(self):
            return self

        def close(self):
            closed.append(self)

    primary = Repository()
    owner = runtime(
        repository=primary, is_background_repository=lambda r: isinstance(r, Repository)
    )
    assert owner.executor.submit(owner.repository_for_worker).result(5) is primary
    owner.stop()
    owner.drain()
    assert closed == []


def test_same_worker_repository_identity_is_closed_only_once():
    closed = []
    barrier = threading.Barrier(3)

    class Repository:
        def for_background_worker(self):
            return child

        def close(self):
            closed.append(self)

    primary, child = Repository(), Repository()
    owner = runtime(
        workers=2, repository=primary, is_background_repository=lambda r: isinstance(r, Repository)
    )

    def borrow():
        result = owner.repository_for_worker()
        barrier.wait(5)
        return result

    futures = [owner.executor.submit(borrow) for _ in range(2)]
    barrier.wait(5)
    for future in futures:
        assert future.result(5) is child
    owner.stop()
    owner.drain()
    owner.drain()
    assert closed == [child] and primary not in closed


@pytest.mark.parametrize("failed_pool", ["active", "retired"])
def test_join_failure_attempts_sibling_pools_but_does_not_close_borrowers(monkeypatch, failed_pool):
    pools, joined, closed = [], [], []
    failure = RuntimeError("join failed")

    class Repository:
        def for_background_worker(self):
            return Repository()

        def close(self):
            closed.append(self)

    def factory(**kwargs):
        pool = ThreadPoolExecutor(**kwargs)
        pools.append(pool)
        return pool

    primary = Repository()
    owner = runtime(
        repository=primary,
        executor_factory=factory,
        is_background_repository=lambda r: isinstance(r, Repository),
    )
    owner.executor.submit(owner.repository_for_worker).result(5)
    owner.reconfigure(workers=1, queue_capacity=3)
    owner.executor.submit(owner.repository_for_worker).result(5)
    target = pools[1 if failed_pool == "active" else 0]
    originals = {pool: pool.shutdown for pool in pools}

    def shutdown(pool, *args, **kwargs):
        joined.append(pool)
        if pool is target:
            raise failure
        return originals[pool](*args, **kwargs)

    for pool in pools:
        monkeypatch.setattr(pool, "shutdown", lambda *a, p=pool, **kw: shutdown(p, *a, **kw))
    try:
        owner.stop()
        with pytest.raises(RuntimeError) as raised:
            owner.drain()
        assert raised.value is failure
        assert joined == [pools[1], pools[0]] and closed == []
    finally:
        for pool in pools:
            monkeypatch.setattr(pool, "shutdown", originals[pool])
        # A later explicit drain can establish previously missing quiescence;
        # no close retry is performed and the original failure remains visible.
        try:
            owner.drain()
        except RuntimeError as error:
            assert error is failure
        assert not any(t.is_alive() for p in pools for t in p._threads)
    assert closed == owner._repositories and primary not in closed


@pytest.mark.parametrize("outcome", ["conflict", "missing", "exception"])
@pytest.mark.parametrize("cleanup_fails", [False, True])
def test_unpublished_configuration_cleanup_preserves_save_outcome(
    application, monkeypatch, outcome, cleanup_fails
):
    module, repo, _, owner, client, pools, _, cleanup_errors = application
    before = repo.get_integration_settings()
    primary, secondary = RuntimeError("save failed"), RuntimeError("staging cleanup failed")
    original_factory = module.ThreadPoolExecutor
    disposed, observed = [], []

    def factory(**kwargs):
        pool = original_factory(**kwargs)
        shutdown = pool.shutdown

        def close(*args, **kw):
            disposed.append(pool)
            if cleanup_fails and len(disposed) == 1:
                raise secondary
            return shutdown(*args, **kw)

        pool.shutdown = close
        return pool

    def save(*args):
        observed.append(locks_available(owner))
        if outcome == "exception":
            raise primary
        return (before, "CONFLICT") if outcome == "conflict" else (None, "FAILED")

    monkeypatch.setattr(module, "ThreadPoolExecutor", factory)
    monkeypatch.setattr(repo, "save_integration_settings", save)
    if cleanup_fails:
        cleanup_errors.append(secondary)
    payload = settings_payload(client, candidate_auto_enrichment_queue_capacity=3)
    if outcome == "exception":
        with pytest.raises(RuntimeError) as raised:
            client.put("/api/v1/integration-settings", json=payload)
        assert raised.value is primary
    else:
        response = client.put("/api/v1/integration-settings", json=payload)
        assert response.status_code == (409 if outcome == "conflict" else 500)
        assert response.json()["error"]["code"] == (
            "INTEGRATION_SETTINGS_VERSION_CONFLICT"
            if outcome == "conflict"
            else "INTEGRATION_SETTINGS_SAVE_FAILED"
        )
    assert len(pools) == 2 and disposed == [pools[1]]
    assert observed == [[True, True, True]]
    assert repo.get_integration_settings() == before and owner.executor is pools[0]
    assert not pools[0]._shutdown and pools[1]._shutdown is (not cleanup_fails)
    assert owner.snapshot() == {"workers": 1, "queue_capacity": 2}
    assert owner.failure() is (secondary if cleanup_fails else None)


@pytest.mark.parametrize("competitor", ["settings", "stop"])
def test_configuration_publication_is_serialized_with_later_update_and_stop(
    application, monkeypatch, competitor
):
    _, repo, _, owner, client, pools, _, _ = application
    saved, resume, entered, completed = (threading.Event() for _ in range(4))
    original_save = repo.save_integration_settings
    calls, responses, errors = [], [], []

    def save(settings, version):
        calls.append(settings["candidate_auto_enrichment_queue_capacity"])
        result = original_save(settings, version)
        if len(calls) == 1:
            saved.set()
            assert resume.wait(5)
        return result

    monkeypatch.setattr(repo, "save_integration_settings", save)
    first_payload = settings_payload(client, candidate_auto_enrichment_queue_capacity=3)

    def invoke(function):
        try:
            function()
        except BaseException as error:
            errors.append(error)

    first = threading.Thread(
        target=lambda: invoke(
            lambda: responses.append(
                client.put("/api/v1/integration-settings", json=first_payload).status_code
            )
        )
    )
    second = None
    first.start()
    try:
        assert saved.wait(5)
        later_payload = settings_payload(client, candidate_auto_enrichment_queue_capacity=4)

        def compete():
            entered.set()
            if competitor == "stop":
                owner.stop()
            else:
                responses.append(
                    client.put("/api/v1/integration-settings", json=later_payload).status_code
                )
            completed.set()

        second = threading.Thread(target=lambda: invoke(compete))
        second.start()
        assert entered.wait(5)
        assert not completed.wait(0.1)
        assert calls == [3] and owner.snapshot()["queue_capacity"] == 2
        resume.set()
        first.join(5)
        second.join(5)
        assert not first.is_alive() and not second.is_alive() and errors == []
        expected = 3 if competitor == "stop" else 4
        assert owner.snapshot()["queue_capacity"] == expected
        assert (
            repo.get_integration_settings()["candidate_auto_enrichment_queue_capacity"] == expected
        )
        assert all(status == 200 for status in responses)
        if competitor == "stop":
            before = repo.get_integration_settings()
            with pytest.raises(RuntimeError, match="shutting down"):
                client.put("/api/v1/integration-settings", json=later_payload)
            assert len(pools) == 2 and repo.get_integration_settings() == before
        else:
            assert calls == [3, 4] and len(pools) == 3
    finally:
        resume.set()
        first.join(5)
        if second is not None:
            second.join(5)


def test_postcommit_retirement_error_does_not_roll_back_new_settings(application, monkeypatch):
    _, repo, _, owner, client, pools, _, cleanup_errors = application
    failure = RuntimeError("old pool retirement failed")
    cleanup_errors.append(failure)
    old = owner.executor
    original = old.shutdown
    fired = []

    def shutdown(wait=True, *, cancel_futures=False):
        if not wait:
            fired.append(locks_available(owner))
            raise failure
        return original(wait=wait, cancel_futures=cancel_futures)

    monkeypatch.setattr(old, "shutdown", shutdown)
    payload = settings_payload(client, candidate_auto_enrichment_queue_capacity=3)
    with pytest.raises(RuntimeError) as raised:
        client.put("/api/v1/integration-settings", json=payload)
    assert raised.value is failure and fired == [[True, True, True]]
    assert repo.get_integration_settings()["version"] == payload["expected_version"] + 1
    assert repo.get_integration_settings()["candidate_auto_enrichment_queue_capacity"] == 3
    assert owner.executor is pools[1] and owner.snapshot()["queue_capacity"] == 3
    assert old in owner._retired_executors and not old._shutdown
    assert client.put("/api/v1/integration-settings", json=payload).status_code == 409


@pytest.mark.parametrize("fault", ["reject", "cancel", "external_cancel_reject"])
def test_stop_attempts_all_cancellations_and_defers_errors_until_drain(monkeypatch, fault):
    owner = runtime(queue_capacity=3)
    started, release = threading.Event(), threading.Event()
    failure = RuntimeError("cancellation fault")
    ran, rejected, fired, observed = [], [], [], []

    def running(*args):
        started.set()
        assert release.wait(5)

    def reject(record, reason):
        observed.append(locks_available(owner))
        rejected.append((record["id"], reason))
        if record["id"] == "bad" and fault != "cancel":
            fired.append("reject")
            raise failure

    submit(owner, "running", run=running)
    assert started.wait(5)
    submit(owner, "bad", run=lambda *a: ran.append("bad"), reject=reject)
    bad = next(ticket.future for ticket in owner._tickets if ticket.pending["id"] == "bad")
    assert bad is not None
    submit(owner, "sibling", run=lambda *a: ran.append("sibling"), reject=reject)
    original = bad.cancel

    def cancel():
        if not fired:
            fired.append("cancel")
            raise failure
        return original()

    if fault == "cancel":
        monkeypatch.setattr(bad, "cancel", cancel)
    try:
        if fault == "external_cancel_reject":
            assert bad.cancel()
        owner.stop()  # Must not raise and skip the application gate/consumer shutdown.
        assert sorted(rejected) == [("bad", "stopping"), ("sibling", "stopping")]
        assert observed == [[True, True, True]] * 2
        assert fired == ["cancel" if fault == "cancel" else "reject"]
        assert owner.failure() is failure and permits(owner._capacity) == 2
        release.set()
        with pytest.raises(RuntimeError) as raised:
            owner.drain()
        assert raised.value is failure and ran == []
        assert permits(owner._capacity) == 3 and not owner._futures and not owner._tickets
    finally:
        release.set()
        owner.stop()
        with pytest.raises(RuntimeError) as raised:
            owner.drain()
        assert raised.value is failure


def test_reconfiguration_pins_native_submission_without_locking_inline_work():
    ready, resume = threading.Event(), threading.Event()
    errors, ran, pools = [], [], []

    class DelayedExecutor(ThreadPoolExecutor):
        def submit(self, *args, **kwargs):
            if self is pools[0]:
                ready.set()
                assert resume.wait(5)
            return super().submit(*args, **kwargs)

    def factory(**kwargs):
        pool = DelayedExecutor(**kwargs)
        pools.append(pool)
        return pool

    owner = runtime(executor_factory=factory)
    capacity = owner._capacity

    def schedule():
        try:
            submit(owner, "old", run=lambda *args: ran.append("old"))
        except BaseException as error:
            errors.append(error)

    submitter = threading.Thread(target=schedule)
    submitter.start()
    try:
        assert ready.wait(5)
        owner.reconfigure(workers=1, queue_capacity=3)
        assert not pools[0]._shutdown and owner.executor is pools[1]
        assert permits(capacity) == 1
        resume.set()
        submitter.join(5)
        assert not submitter.is_alive() and errors == []
        owner.wait()
        assert pools[0]._shutdown and ran == ["old"] and permits(capacity) == 2
    finally:
        resume.set()
        submitter.join(5)
        owner.stop()
        owner.drain()


@pytest.mark.parametrize("stopped", [False, True])
def test_pending_failure_has_no_ticket_permit_or_admission_residue(stopped):
    owner = runtime()
    failure = RuntimeError("pending save failed")
    calls = []

    def pending():
        calls.append(locks_available(owner))
        raise failure

    if stopped:
        owner.stop()
    with pytest.raises(RuntimeError) as raised:
        submit(owner, "candidate", pending=pending)
    assert raised.value is failure and calls == [[True, True, True]]
    assert permits(owner._capacity) == 2 and not owner._tickets and not owner._futures
    assert owner._admissions == owner._finalizers == owner._retirements == 0
    owner.stop()
    owner.drain()


@pytest.mark.parametrize("operation", ["stop", "reconfigure"])
def test_inline_provider_can_invoke_control_without_a_submit_return_gate(operation):
    class InlineExecutor(ThreadPoolExecutor):
        def submit(self, function, *args, **kwargs):
            future = Future()
            future.set_result(function(*args, **kwargs))
            return future

    owner = runtime(executor_factory=InlineExecutor)
    old = owner.executor
    ran = []

    def run(*args):
        if operation == "stop":
            owner.stop()
        else:
            owner.reconfigure(workers=1, queue_capacity=3)
            assert not old._shutdown
        ran.append(True)

    try:
        submit(owner, "inline", run=run)
        assert ran == [True] and not owner._tickets and not owner._futures
        assert permits(owner._capacity) == (2 if operation == "stop" else 3)
    finally:
        owner.stop()
        owner.drain()


@pytest.mark.parametrize("reason", ["capacity", "stopping"])
def test_direct_rejection_failure_propagates_without_poisoning_or_leaking(reason):
    owner = runtime(queue_capacity=1)
    failure = RuntimeError("rejection persistence failed")
    started, release = threading.Event(), threading.Event()
    observed = []

    def running(*args):
        started.set()
        assert release.wait(5)

    if reason == "capacity":
        submit(owner, "running", run=running)
        assert started.wait(5)
    else:
        owner.stop()

    def reject(record, why):
        observed.append((why, locks_available(owner)))
        raise failure

    try:
        with pytest.raises(RuntimeError) as raised:
            submit(owner, "rejected", reject=reject)
        assert raised.value is failure
        assert observed == [(reason, [True, True, True])]
        assert owner.failure() is None and not owner._generation.failed
        assert owner._admissions == 0
        assert permits(owner._capacity) == (0 if reason == "capacity" else 1)
    finally:
        release.set()
        owner.stop()
        owner.drain()
    assert permits(owner._capacity) == 1 and not owner._tickets and not owner._futures


def test_concurrent_drains_share_close_attempts_and_the_original_error(monkeypatch):
    entered, release, second_entered = (threading.Event() for _ in range(3))
    failure = RuntimeError("worker close failed")
    closed, errors = [], []

    class Repository:
        def for_background_worker(self):
            return Repository()

        def close(self):
            closed.append(self)
            entered.set()
            assert release.wait(5)
            raise failure

    owner = runtime(
        repository=Repository(), is_background_repository=lambda r: isinstance(r, Repository)
    )
    child = owner.executor.submit(owner.repository_for_worker).result(5)
    original_wait = owner._condition.wait_for

    def wait_for(predicate, timeout=None):
        if threading.current_thread().name == "second-drain" and not predicate():
            second_entered.set()
        return original_wait(predicate, timeout)

    monkeypatch.setattr(owner._condition, "wait_for", wait_for)

    def drain():
        try:
            owner.drain()
        except BaseException as error:
            errors.append(error)

    first = threading.Thread(target=drain)
    second = threading.Thread(target=drain, name="second-drain")
    first.start()
    try:
        assert entered.wait(5)
        second.start()
        assert second_entered.wait(5)
        assert closed == [child]
    finally:
        release.set()
        first.join(5)
        if second.ident is not None:
            second.join(5)
    assert not first.is_alive() and not second.is_alive()
    assert errors == [failure, failure] and closed == [child]


@pytest.mark.parametrize("boundary", ["ticket", "ticket_registry", "future_registry"])
@pytest.mark.parametrize("after_effect", [False, True])
def test_registration_failures_preserve_custody_and_original_error(
    monkeypatch, boundary, after_effect
):
    owner = runtime()
    failure = RuntimeError("registration failed")
    fired, rejected, ran = [], [], []
    module = importlib.import_module("c2hunter_controller.candidate_enrichment_runtime")
    original_ticket = module._Ticket

    class FailingSet(set):
        def add(self, value):
            fired.append(True)
            if after_effect:
                super().add(value)
            raise failure

    if boundary == "ticket":

        def ticket(*args, **kwargs):
            fired.append(True)
            if after_effect:
                original_ticket(*args, **kwargs)
            raise failure

        monkeypatch.setattr(module, "_Ticket", ticket)
    elif boundary == "ticket_registry":
        owner._tickets = FailingSet()
    else:
        owner._futures = FailingSet()
    started, release = threading.Event(), threading.Event()

    # Occupy the native worker without using the runtime registries under test.
    def block():
        started.set()
        assert release.wait(5)

    blocker = owner.executor.submit(block)
    assert started.wait(5)
    try:
        with pytest.raises(RuntimeError) as raised:
            submit(
                owner,
                "candidate",
                run=lambda *a: ran.append(True),
                reject=lambda p, r: rejected.append(r),
            )
        assert raised.value is failure and fired == [True]
        assert rejected == ["submission"] and permits(owner._capacity) == 2
        assert not owner._tickets and owner._admissions == 0
        release.set()
        blocker.result(5)
        owner.stop()
        try:
            owner.drain()
        except RuntimeError as error:
            assert error is failure and boundary == "future_registry"
        assert not owner._futures and ran == []
    finally:
        release.set()
        owner.stop()
        try:
            owner.drain()
        except RuntimeError as error:
            assert error is failure
