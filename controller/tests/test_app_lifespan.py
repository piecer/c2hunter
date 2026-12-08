"""Standalone ownership contracts; real ASGI wiring is tested separately."""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import logging
import threading
from concurrent.futures import ThreadPoolExecutor, wait
from types import SimpleNamespace

import pytest


def lifecycle_module():
    assert importlib.util.find_spec("c2hunter_controller.app_lifespan") is not None, (
        "the fixed controller lifetime boundary is missing"
    )
    return importlib.import_module("c2hunter_controller.app_lifespan")


def test_fixed_owner_boundary_preserves_normal_order_without_a_registry():
    module = lifecycle_module()
    calls = []

    class AsyncOwner:
        def __init__(self, name):
            self.name = name

        async def start(self):
            calls.append(self.name + ".start")
            return self

        async def stop(self):
            calls.append(self.name + ".stop")

    class Baseline:
        async def shutdown(self):
            calls.append("baseline.stop")

    class Enrichment:
        def stop(self):
            calls.append("enrichment.stop")

        def drain(self):
            calls.append("enrichment.drain")

    class Gate:
        def cancel(self):
            calls.append("gate.cancel")

    results = module.ResultConsumerRuntime(
        consume_once=lambda: None, enrichment=Enrichment(), request_gate=Gate(), enabled=False
    )
    owner = module.ControllerLifecycle(
        results=results,
        baseline=Baseline(),
        retention=AsyncOwner("retention"),
        local_ai=AsyncOwner("ai"),
        investigation=AsyncOwner("investigation"),
        local_analysis=AsyncOwner("analysis"),
    )

    async def run():
        async with owner.lifespan():
            calls.append("body")
        assert results.stop_requested.is_set()

    asyncio.run(run())
    assert calls == [
        "ai.start",
        "investigation.start",
        "analysis.start",
        "retention.start",
        "body",
        "retention.stop",
        "ai.stop",
        "investigation.stop",
        "baseline.stop",
        "analysis.stop",
        "enrichment.stop",
        "gate.cancel",
        "enrichment.drain",
    ]


def test_retention_owner_boundary_repeats_on_separate_loops_without_router_mutation(tmp_path):
    module = importlib.import_module("c2hunter_controller.auth_retention")
    kind = getattr(module, "AuditRetentionLifecycle", None)
    assert kind is not None, "explicit retention lifecycle owner is missing"
    store = module.AuthStore(sqlite_path=tmp_path / "auth.sqlite")
    store.initialize()
    published = []
    owner = kind(store, 7, publish_owner=published.append)
    assert published == [owner.owner] and owner.owner.task is None
    owners = []

    async def cycle():
        started = await owner.start()
        assert started is owner.owner and started.retention_days == 7
        assert started.store is store and started.last_error is None
        owners.append(started)
        await owner.stop()
        await owner.stop()
        assert started.task.done()

    asyncio.run(cycle())
    asyncio.run(cycle())
    assert owners[0] is not owners[1] and published == owners
    with store.db.transaction() as sql:
        row = sql.execute("SELECT count(*) FROM auth_audit WHERE action='audit.prune'").fetchone()
        assert row[0] == 2
    assert not hasattr(module, "bind_audit_retention")  # No legacy registration alias remains.


def native_results(module, *, consume_once=lambda: None, enabled=False):
    from c2hunter_controller.candidate_enrichment_runtime import CandidateEnrichmentRuntime
    from c2hunter_controller.integrations import SerializedRequestGate
    from c2hunter_controller.repositories import MemoryRepository

    primary = MemoryRepository()

    def forbidden_close():
        pytest.fail("primary repository is borrowed")

    primary.close = forbidden_close

    enrichment = CandidateEnrichmentRuntime(
        workers=1,
        queue_capacity=2,
        repository=primary,
        is_background_repository=lambda repo: False,
        executor_factory=ThreadPoolExecutor,
        wait_for_futures=wait,
    )
    enrichment.executor.submit(lambda: None).result(3)
    return module.ResultConsumerRuntime(
        consume_once=consume_once,
        enrichment=enrichment,
        request_gate=SerializedRequestGate(lambda: 0),
        enabled=enabled,
    )


def test_failed_first_start_cleans_eager_resources_before_returning_same_failure():
    module = lifecycle_module()
    failure = RuntimeError("first owner failed")
    calls = []
    results = native_results(module)

    class FailedAI:
        async def start(self):
            calls.append("ai.start")
            raise failure

        async def stop(self):
            calls.append("ai.stop")

    class EagerAnalysis:
        async def start(self):
            pytest.fail("later business startup ran during rollback")

        async def stop(self):
            calls.append("analysis.stop")

    class Baseline:
        async def shutdown(self):
            calls.append("baseline.stop")

    owner = module.ControllerLifecycle(
        results=results, baseline=Baseline(), local_ai=FailedAI(), local_analysis=EagerAnalysis()
    )

    async def run():
        with pytest.raises(RuntimeError) as caught:
            async with owner.lifespan():
                pytest.fail("failed startup admitted the body")
        assert caught.value is failure
        assert results.enrichment.executor._shutdown
        assert not any(t.is_alive() for t in results.enrichment.executor._threads)

    try:
        asyncio.run(run())
        assert calls == ["ai.start", "ai.stop", "baseline.stop", "analysis.stop"]
    finally:
        results.stop()  # Test-owned rescue is outside the acceptance observation.


@pytest.mark.parametrize("primary_phase", ["startup", "body", None])
def test_cleanup_error_preserves_primary_and_retains_later_owners_for_retry(primary_phase):
    module = lifecycle_module()
    primary, secondary = RuntimeError("original"), RuntimeError("cleanup")
    results = native_results(module)
    calls = []

    class AI:
        async def start(self):
            if primary_phase == "startup":
                raise primary

        async def stop(self):
            calls.append("ai.stop")

    class Baseline:
        failed = True

        async def shutdown(self):
            calls.append("baseline.stop")
            if self.failed:
                raise secondary

    baseline = Baseline()
    owner = module.ControllerLifecycle(results=results, baseline=baseline, local_ai=AI())

    async def run():
        with pytest.raises(RuntimeError) as caught:
            async with owner.lifespan():
                if primary_phase == "body":
                    raise primary
        assert caught.value is (secondary if primary_phase is None else primary)
        assert getattr(owner, "cleanup_error", None) is secondary
        assert calls == ["ai.stop", "baseline.stop"]
        # Failed earlier ownership retirement cannot blindly close later borrowers.
        assert owner.results is results and not results.enrichment.executor._shutdown
        assert any(t.is_alive() for t in results.enrichment.executor._threads)
        baseline.failed = False
        await owner.stop()
        assert owner.cleanup_error is None
        assert results.enrichment.executor._shutdown
        assert not any(t.is_alive() for t in results.enrichment.executor._threads)

    try:
        asyncio.run(run())
    finally:
        results.stop()


@pytest.mark.parametrize("stage", ["baseline", "consumer"])
def test_repeated_exit_cancellation_waits_for_the_entire_owned_cleanup(stage):
    module = lifecycle_module()
    entered, release, retired = (threading.Event() for _ in range(3))

    def consume():
        entered.set()
        assert release.wait(5)
        retired.set()

    results = native_results(module, consume_once=consume, enabled=stage == "consumer")

    async def run():
        baseline_entered, baseline_release = asyncio.Event(), asyncio.Event()
        completed = []

        class Baseline:
            async def shutdown(self):
                if stage == "baseline":
                    baseline_entered.set()
                    await baseline_release.wait()
                completed.append(True)

        owner = module.ControllerLifecycle(results=results, baseline=Baseline())
        context = owner.lifespan()
        await context.__aenter__()
        if stage == "consumer":
            assert await asyncio.to_thread(entered.wait, 3)
        exiting = asyncio.create_task(context.__aexit__(None, None, None))
        try:
            if stage == "baseline":
                async with asyncio.timeout(3):
                    await baseline_entered.wait()
            else:
                async with asyncio.timeout(3):
                    while not results.stop_requested.is_set():
                        await asyncio.sleep(0)
            for _ in range(2):
                exiting.cancel("original shutdown cancellation")
                for _ in range(5):
                    await asyncio.sleep(0)
            assert not exiting.done(), "shutdown detached an owned cleanup operation"
            assert not results.enrichment.executor._shutdown
            baseline_release.set()
            release.set()
            await asyncio.gather(exiting, return_exceptions=True)
            with pytest.raises(asyncio.CancelledError, match="original shutdown cancellation"):
                exiting.result()
            assert completed == [True]
            assert results.enrichment.executor._shutdown
            assert not any(t.is_alive() for t in results.enrichment.executor._threads)
            if stage == "consumer":
                assert retired.is_set() and not results.consumer_thread.is_alive()
        finally:
            baseline_release.set()
            release.set()
            await asyncio.gather(exiting, return_exceptions=True)
            await owner.stop()

    asyncio.run(run())


@pytest.mark.parametrize("through_controller", [False, True])
@pytest.mark.parametrize("fault", ["constructor", "before-native", "after-native", "drain-log"])
def test_investigation_failed_start_has_one_bounded_drain_and_keeps_borrower(
    tmp_path, monkeypatch, through_controller, fault
):
    from c2hunter_controller.ai_investigation import InvestigationService
    from c2hunter_controller.ai_investigation_store import (
        InvestigationRunStore,
        initialize_investigation_store,
    )
    from c2hunter_controller.ai_investigation_worker import InvestigationSupervisor
    from c2hunter_controller.repositories import SQLiteRepository

    module = lifecycle_module()
    repo = SQLiteRepository(tmp_path / "investigation.sqlite")
    initialize_investigation_store(repo)
    runtime = InvestigationSupervisor(InvestigationService(repo, InvestigationRunStore(repo), None))
    primary, secondary = RuntimeError("lost supervisor start"), RuntimeError("log failed")
    entered, release = threading.Event(), threading.Event()
    closes, states, fired = [], [], []
    native_start = threading.Thread.start
    native_init, native_close = threading.Thread.__init__, runtime.close

    def parked():
        entered.set()
        assert release.wait(10)

    def init(thread, *args, **kwargs):
        if fault == "constructor" and kwargs.get("name") == runtime.worker_id:
            fired.append("start")
            raise primary
        native_init(thread, *args, **kwargs)

    def start(thread):
        if thread.name != runtime.worker_id:
            return native_start(thread)
        fired.append("start")
        if fault != "before-native":
            native_start(thread)
            assert entered.wait(3)
        raise primary

    def close(timeout):
        result = native_close(timeout)
        closes.append((timeout, result))
        return result

    class FailingLog(logging.Handler):
        def emit(self, record):
            if record.getMessage() == "Investigation shutdown retains unresolved worker ownership":
                fired.append("log")
                raise secondary

    monkeypatch.setattr(runtime, "_run", parked)
    monkeypatch.setattr(runtime, "close", close)
    monkeypatch.setattr(threading.Thread, "__init__", init)
    monkeypatch.setattr(threading.Thread, "start", start)
    adapter = module.InvestigationLifecycle(runtime, publish_drained=states.append)
    results = native_results(module)

    class Baseline:
        async def shutdown(self):
            pass

    owner = module.ControllerLifecycle(results=results, baseline=Baseline(), investigation=adapter)
    sink = FailingLog()
    if fault == "drain-log":
        module.logger.addHandler(sink)

    async def run():
        with pytest.raises(RuntimeError) as caught:
            if through_controller:
                async with owner.lifespan():
                    pytest.fail("failed start entered lifespan body")
            else:
                await adapter.start()
        assert caught.value is primary
        assert fired == (["start", "log"] if fault == "drain-log" else ["start"])
        assert closes == ([] if fault == "constructor" else [(2.0, fault == "before-native")])
        assert states[-1] is (fault in {"constructor", "before-native"})
        if fault in {"after-native", "drain-log"}:
            assert runtime._thread is not None
            assert runtime._thread.is_alive() and runtime._stop.is_set()
        assert not runtime.accepting
        assert repo.connection.execute("SELECT 1").fetchone()[0] == 1
        if through_controller:
            assert results.enrichment.executor._shutdown

    try:
        asyncio.run(run())
    finally:
        module.logger.removeHandler(sink)
        release.set()
        assert native_close(3)
        results.stop()
        repo.close()


def test_result_owner_orders_native_join_and_drains_once_without_restart(monkeypatch):
    module = lifecycle_module()
    entered = threading.Event()

    def consume():
        entered.set()
        assert results.stop_requested.wait(5)

    results = native_results(module, consume_once=consume, enabled=True)
    calls = []

    def observe(obj, method, label):
        original = getattr(obj, method)

        def invoke(*args, **kwargs):
            calls.append(label)
            return original(*args, **kwargs)

        monkeypatch.setattr(obj, method, invoke)

    results.start()
    try:
        assert entered.wait(3)
        observe(results.enrichment, "stop", "fence")
        observe(results.request_gate, "cancel", "gate")
        observe(results.stop_requested, "set", "signal")
        observe(results.consumer_thread, "join", "join")
        observe(results.enrichment, "drain", "drain")
        results.stop()
        results.stop()
        assert calls == ["fence", "gate", "signal", "join", "drain"]
        assert not results.consumer_thread.is_alive()
        with pytest.raises(RuntimeError, match="cannot be restarted"):
            results.start()
    finally:
        results.stop()


@pytest.mark.parametrize("launched", [False, True])
def test_result_start_failure_keeps_original_native_owner_until_cleanup(monkeypatch, launched):
    module = lifecycle_module()
    entered = threading.Event()
    primary = RuntimeError("result consumer start failed")

    def consume():
        entered.set()
        assert results.stop_requested.wait(5)

    results = native_results(module, consume_once=consume, enabled=True)
    native_start = threading.Thread.start
    actual = []

    def start(thread):
        if getattr(thread, "_target", None) != results._consume:
            return native_start(thread)
        actual.append(thread)
        if launched:
            native_start(thread)
            assert entered.wait(3)
        raise primary

    monkeypatch.setattr(threading.Thread, "start", start)

    class Baseline:
        async def shutdown(self):
            pass

    owner = module.ControllerLifecycle(results=results, baseline=Baseline())

    async def run():
        with pytest.raises(RuntimeError) as caught:
            async with owner.lifespan():
                pytest.fail("failed consumer admitted application")
        assert caught.value is primary
        assert len(actual) == 1 and results.consumer_thread is actual[0]
        assert not actual[0].is_alive()
        assert results.enrichment.executor._shutdown
        assert not any(t.is_alive() for t in results.enrichment.executor._threads)

    try:
        asyncio.run(run())
    finally:
        results.stop_requested.set()
        if actual and actual[0].ident is not None:
            actual[0].join(3)
        results.enrichment.stop()
        results.enrichment.drain()


def test_older_lifespan_exit_does_not_stop_a_replacement_retention_owner(tmp_path):
    from c2hunter_controller.auth_retention import AuditRetentionLifecycle
    from c2hunter_controller.auth_store import AuthStore

    module = lifecycle_module()
    store = AuthStore(sqlite_path=tmp_path / "auth.sqlite")
    store.initialize()
    retention = AuditRetentionLifecycle(store, 180, publish_owner=lambda owner: None)
    results = native_results(module)

    class Baseline:
        async def shutdown(self):
            pass

    owner = module.ControllerLifecycle(results=results, baseline=Baseline(), retention=retention)

    async def run():
        first, second = owner.lifespan(), owner.lifespan()
        await first.__aenter__()
        previous = retention.owner
        await previous.stop()
        await second.__aenter__()
        current = retention.owner
        try:
            assert current.task is not None and previous.task is not None
            assert current is not previous and previous.task.done()
            await first.__aexit__(None, None, None)
            assert not current.stopped.is_set() and not current.task.done(), (
                "old entry stopped a newer retention generation"
            )
        finally:
            await second.__aexit__(None, None, None)
            await retention.stop()
        assert current.task.done()

    asyncio.run(run())


def test_startup_cancellation_drains_native_sql_then_prior_native_owners(tmp_path, monkeypatch):
    from c2hunter_controller.auth_retention import AuditRetentionLifecycle
    from c2hunter_controller.auth_store import AuthStore

    module = lifecycle_module()
    store = AuthStore(sqlite_path=tmp_path / "auth.sqlite")
    store.initialize()
    entered, release, retired = (threading.Event() for _ in range(3))
    original = store.prune_audit

    def prune(days):
        entered.set()
        try:
            assert release.wait(5)
            return original(days)
        finally:
            retired.set()

    monkeypatch.setattr(store, "prune_audit", prune)
    retention = AuditRetentionLifecycle(store, 180, publish_owner=lambda owner: None)

    def consume():
        assert results.stop_requested.wait(5)

    results = native_results(module, consume_once=consume, enabled=True)
    stops = []

    class Baseline:
        async def shutdown(self):
            assert retired.is_set()
            stops.append(True)

    owner = module.ControllerLifecycle(results=results, baseline=Baseline(), retention=retention)

    async def run():
        context = owner.lifespan()
        starting = asyncio.create_task(context.__aenter__())
        try:
            assert await asyncio.to_thread(entered.wait, 3)
            for _ in range(2):
                starting.cancel("original startup cancellation")
                for _ in range(5):
                    await asyncio.sleep(0)
            assert not starting.done() and not retired.is_set()
            assert not results.enrichment.executor._shutdown and stops == []
            release.set()
            await asyncio.gather(starting, return_exceptions=True)
            with pytest.raises(asyncio.CancelledError, match="original startup cancellation"):
                starting.result()
            assert retention.owner.task is not None
            assert retired.is_set() and retention.owner.task.done()
            assert stops == [True]
            assert not results.consumer_thread.is_alive()
            assert not any(t.is_alive() for t in results.enrichment.executor._threads)
            with store.db.transaction() as sql:
                assert sql.execute("SELECT 1").fetchone()[0] == 1
        finally:
            release.set()
            await asyncio.gather(starting, return_exceptions=True)
            await owner.stop()

    asyncio.run(run())


@pytest.mark.parametrize("fault", ["repeated_cancel", "log_failure"])
def test_retention_start_preserves_first_cancel_object_after_native_cleanup(
    tmp_path, monkeypatch, fault
):
    from c2hunter_controller import auth_retention
    from c2hunter_controller.auth_store import AuthStore

    module = lifecycle_module()
    store = AuthStore(sqlite_path=tmp_path / "auth.sqlite")
    store.initialize()
    entered, release, retired, consumer_entered = (threading.Event() for _ in range(4))
    prune = store.prune_audit
    sql_error = RuntimeError("SQL failure after first cancellation")
    log_error = RuntimeError("diagnostic failure after first cancellation")
    first_errors, stop_errors, calls = [], [], []

    def blocked_prune(days):
        entered.set()
        try:
            assert release.wait(10)
            if fault == "log_failure":
                calls.append("sql_fault")
                raise sql_error
            return prune(days)
        finally:
            retired.set()

    def failing_log(*args, **kwargs):
        calls.append("log_fault")
        raise log_error

    monkeypatch.setattr(store, "prune_audit", blocked_prune)
    if fault == "log_failure":
        monkeypatch.setattr(auth_retention.logger, "error", failing_log)
    retention = auth_retention.AuditRetentionLifecycle(store, 180, publish_owner=lambda _: None)
    native = retention.owner
    first_wait, native_stop = native.first_pass.wait, native.stop

    async def observe_first_wait():
        try:
            return await first_wait()
        except asyncio.CancelledError as error:
            first_errors.append(error)
            raise

    async def observe_stop():
        try:
            await native_stop()
        except BaseException as error:
            stop_errors.append(error)
            raise

    monkeypatch.setattr(native.first_pass, "wait", observe_first_wait)
    monkeypatch.setattr(native, "stop", observe_stop)

    def consume():
        consumer_entered.set()
        assert results.stop_requested.wait(10)

    # Real pool/thread ownership and a borrowed repository with forbidden close.
    results = native_results(module, consume_once=consume, enabled=True)
    pool = results.enrichment.executor

    class Baseline:
        async def shutdown(self):
            assert retired.is_set(), "siblings closed before native callback retired"
            calls.append("baseline_stop")

    owner = module.ControllerLifecycle(results=results, baseline=Baseline(), retention=retention)

    async def run():
        context = owner.lifespan()
        entered_body = False

        async def capture_entry():
            nonlocal entered_body
            try:
                await context.__aenter__()
                entered_body = True
            except BaseException as error:
                # Capture inside the caller: Task.result/gather may replace a
                # CancelledError object and cannot serve as the identity oracle.
                return error

        starting = asyncio.create_task(capture_entry())
        try:
            assert await asyncio.to_thread(entered.wait, 3)
            assert consumer_entered.is_set()
            starting.cancel("FIRST startup cancellation")
            async with asyncio.timeout(3):
                while not first_errors or not native.stopped.is_set():
                    await asyncio.sleep(0)
            assert not starting.done() and not retired.is_set()
            if fault == "repeated_cancel":
                starting.cancel("SECOND startup cancellation")
                for _ in range(8):
                    await asyncio.sleep(0)
                assert not starting.done() and not retired.is_set()
            assert not pool._shutdown and calls == []
            release.set()
            escaped = await asyncio.wait_for(starting, 5)

            # Physical cleanup and each fault must be observed before rescue,
            # independently of whether the correct exception escapes.
            assert not entered_body and retention.owner is native
            assert retired.is_set() and native.task is not None and native.task.done()
            assert not results.consumer_thread.is_alive()
            assert pool._shutdown and not any(t.is_alive() for t in pool._threads)
            assert calls.count("baseline_stop") == 1
            assert len(first_errors) == 1 and len(stop_errors) == 1
            assert str(first_errors[0]) == "FIRST startup cancellation"
            if fault == "log_failure":
                assert calls == ["sql_fault", "log_fault", "baseline_stop"]
                assert stop_errors[0] is log_error and native.task.exception() is log_error
                assert native.last_error == "AUDIT_RETENTION_FAILED"
                assert native.last_deleted is None
            else:
                assert calls == ["baseline_stop"]
                assert isinstance(stop_errors[0], asyncio.CancelledError)
                assert str(stop_errors[0]) == "SECOND startup cancellation"
                assert native.task.exception() is None and native.last_error is None
            with store.db.transaction() as sql:
                assert sql.execute("SELECT 1").fetchone()[0] == 1
            assert escaped is first_errors[0], "retention startup replaced the first cancellation"
            assert isinstance(escaped, asyncio.CancelledError)
            assert escaped.__cause__ is stop_errors[0], "secondary cleanup failure was discarded"
        finally:
            release.set()
            await asyncio.gather(starting, return_exceptions=True)
            if entered_body:
                await context.__aexit__(None, None, None)
            try:
                await native_stop()  # Exact attempted generation, never a current-owner lookup.
            except BaseException as error:
                if error is not log_error:
                    raise
            results.stop()

    try:
        asyncio.run(run())
    finally:
        release.set()
        results.stop()


def test_controller_lifespan_wrapper_keeps_callers_task_affine_context():
    import anyio

    module = lifecycle_module()
    entrypoint = getattr(module, "controller_lifespan", None)
    assert entrypoint is not None, "explicit FastAPI lifespan entrypoint is missing"
    results = native_results(module)
    tasks = []

    class Baseline:
        async def shutdown(self):
            tasks.append(("cleanup", asyncio.current_task()))

    owner = module.ControllerLifecycle(results=results, baseline=Baseline())
    application = SimpleNamespace(state=SimpleNamespace(lifecycle=owner))

    async def run():
        caller = asyncio.current_task()
        # This real task-affine scope surrounds the owner, not its cleanup task.
        with anyio.CancelScope():
            async with entrypoint(application) as state:
                assert state is None and asyncio.current_task() is caller
            assert asyncio.current_task() is caller
        assert len(tasks) == 1 and tasks[0][1] is not caller
        assert results.enrichment.executor._shutdown

    try:
        asyncio.run(run())
    finally:
        results.stop()


def test_rejected_second_threaded_lifespan_cannot_stop_the_first_owner():
    module = lifecycle_module()
    entered = threading.Event()

    def consume():
        entered.set()
        assert results.stop_requested.wait(5)

    results = native_results(module, consume_once=consume, enabled=True)

    class Baseline:
        async def shutdown(self):
            pass

    owner = module.ControllerLifecycle(results=results, baseline=Baseline())

    async def run():
        first, second = owner.lifespan(), owner.lifespan()
        await first.__aenter__()
        try:
            assert await asyncio.to_thread(entered.wait, 3)
            thread = results.consumer_thread
            with pytest.raises(RuntimeError, match="cannot be restarted"):
                await second.__aenter__()
            assert thread is results.consumer_thread and thread.is_alive()
            assert not results.stop_requested.is_set()
            assert not results.enrichment.executor._shutdown
        finally:
            await first.__aexit__(None, None, None)
        assert not thread.is_alive() and results.enrichment.executor._shutdown

    asyncio.run(run())


def test_investigation_restart_refusal_does_not_close_a_running_owner(tmp_path, monkeypatch):
    from c2hunter_controller.ai_investigation import InvestigationService
    from c2hunter_controller.ai_investigation_store import (
        InvestigationRunStore,
        initialize_investigation_store,
    )
    from c2hunter_controller.ai_investigation_worker import InvestigationSupervisor
    from c2hunter_controller.repositories import SQLiteRepository

    module = lifecycle_module()
    repo = SQLiteRepository(tmp_path / "investigation.sqlite")
    initialize_investigation_store(repo)
    runtime = InvestigationSupervisor(InvestigationService(repo, InvestigationRunStore(repo), None))
    release = threading.Event()
    states = []
    monkeypatch.setattr(runtime, "_run", lambda: release.wait(5))
    adapter = module.InvestigationLifecycle(runtime, publish_drained=states.append)

    async def run():
        await adapter.start()
        thread = runtime._thread
        try:
            with pytest.raises(RuntimeError, match="cannot be restarted"):
                await adapter.start()
            assert states == [False]
            assert runtime._thread is thread and thread is not None and thread.is_alive()
            assert runtime.accepting and not runtime._stop.is_set()
        finally:
            release.set()
            await adapter.stop()
        assert adapter.drained and states[-1] is True

    try:
        asyncio.run(run())
    finally:
        release.set()
        assert runtime.close(3)
        repo.close()


def test_retention_replacement_waits_for_previous_native_retirement(tmp_path, monkeypatch):
    from c2hunter_controller.auth_retention import AuditRetentionLifecycle
    from c2hunter_controller.auth_store import AuthStore

    store = AuthStore(sqlite_path=tmp_path / "auth.sqlite")
    store.initialize()
    entered, release, retired = (threading.Event() for _ in range(3))
    calls = []
    prune = store.prune_audit

    def blocked(days):
        calls.append(days)
        if len(calls) == 1:
            entered.set()
            try:
                assert release.wait(5)
            finally:
                retired.set()
        else:
            assert retired.is_set()
        return prune(days)

    monkeypatch.setattr(store, "prune_audit", blocked)
    owner = AuditRetentionLifecycle(store, 180, publish_owner=lambda owner: None)

    async def run():
        starting = asyncio.create_task(owner.start())
        stopping = replacement = None
        try:
            assert await asyncio.to_thread(entered.wait, 3)
            previous = owner.owner
            stopping = asyncio.create_task(owner.stop())
            async with asyncio.timeout(3):
                while not previous.stopped.is_set():
                    await asyncio.sleep(0)
            replacement = asyncio.create_task(owner.start())
            for _ in range(5):
                await asyncio.sleep(0)
            assert owner.owner is previous and not replacement.done()
            assert calls == [180] and not retired.is_set()
            release.set()
            first, _, current = await asyncio.gather(starting, stopping, replacement)
            assert first is previous and current is owner.owner and current is not previous
            assert previous.task is not None and previous.task.done()
            assert calls == [180, 180]
        finally:
            release.set()
            await asyncio.gather(
                starting,
                *[t for t in (stopping, replacement) if t is not None],
                return_exceptions=True,
            )
            await owner.stop()

    asyncio.run(run())


def test_crossloop_retention_cancellation_keeps_native_callback_owned(tmp_path, monkeypatch):
    from c2hunter_controller.auth_retention import AuditRetentionLifecycle
    from c2hunter_controller.auth_store import AuthStore

    store = AuthStore(sqlite_path=tmp_path / "auth.sqlite")
    store.initialize()
    entered, release, retired, finish = (threading.Event() for _ in range(4))
    prune = store.prune_audit

    def blocked(days):
        entered.set()
        try:
            assert release.wait(5)
            return prune(days)
        finally:
            retired.set()

    monkeypatch.setattr(store, "prune_audit", blocked)
    owner = AuditRetentionLifecycle(store, 180, publish_owner=lambda owner: None)

    async def owning_loop():
        try:
            await owner.start()
            assert await asyncio.to_thread(finish.wait, 5)
        finally:
            await owner.stop()

    async def other_loop():
        starting = asyncio.create_task(owner.start())
        try:
            for _ in range(5):
                await asyncio.sleep(0)
            for _ in range(2):
                starting.cancel("cross-loop cancellation")
                for _ in range(5):
                    await asyncio.sleep(0)
            assert not starting.done() and not retired.is_set()
            release.set()
            await asyncio.gather(starting, return_exceptions=True)
            with pytest.raises(asyncio.CancelledError, match="cross-loop cancellation"):
                starting.result()
            assert retired.is_set() and owner.owner.task is not None and owner.owner.task.done()
        finally:
            release.set()
            await asyncio.gather(starting, return_exceptions=True)

    with ThreadPoolExecutor(max_workers=1) as executor:
        running = executor.submit(asyncio.run, owning_loop())
        try:
            assert entered.wait(3)
            asyncio.run(other_loop())
        finally:
            release.set()
            finish.set()
            running.result(5)


@pytest.mark.parametrize("diagnostics_fail", [False, True])
def test_cancelled_exit_preserves_first_cancel_when_later_cleanup_fails(
    monkeypatch, diagnostics_fail
):
    module = lifecycle_module()
    results = native_results(module)
    secondary = RuntimeError("cleanup failed")

    def fail_log(*args, **kwargs):
        raise RuntimeError("diagnostics failed")

    if diagnostics_fail:
        monkeypatch.setattr(module.logger, "error", fail_log)

    async def run():
        entered, release = asyncio.Event(), asyncio.Event()

        class Baseline:
            failed = True

            async def shutdown(self):
                entered.set()
                await release.wait()
                if self.failed:
                    raise secondary

        baseline = Baseline()
        owner = module.ControllerLifecycle(results=results, baseline=baseline)
        context = owner.lifespan()
        await context.__aenter__()
        exiting = asyncio.create_task(context.__aexit__(None, None, None))
        try:
            async with asyncio.timeout(3):
                await entered.wait()
            for message in ("first cancellation", "second cancellation"):
                exiting.cancel(message)
                for _ in range(5):
                    await asyncio.sleep(0)
            assert not exiting.done()
            release.set()
            await asyncio.gather(exiting, return_exceptions=True)
            with pytest.raises(asyncio.CancelledError, match="first cancellation"):
                exiting.result()
            assert owner.results is results and not results.enrichment.executor._shutdown
        finally:
            release.set()
            await asyncio.gather(exiting, return_exceptions=True)
            baseline.failed = False
            await owner.stop()
        assert results.enrichment.executor._shutdown

    asyncio.run(run())


def test_investigation_start_primary_survives_cleanup_executor_spawn_failure(monkeypatch):
    module = lifecycle_module()
    entered, release = threading.Event(), threading.Event()
    primary, secondary = RuntimeError("start failed"), RuntimeError("cleanup executor failed")
    native_start = threading.Thread.start
    calls, states, faults = [], [], []

    class Runtime:
        thread = None

        @property
        def owns_thread(self):
            return self.thread is not None

        def start(self):
            self.thread = threading.Thread(target=self.run, name="test-investigation-owner")
            self.thread.start()
            assert entered.wait(3)
            faults.append("start")
            raise primary

        def run(self):
            entered.set()
            assert release.wait(5)

        def close(self, timeout):
            calls.append(timeout)
            assert self.thread is not None
            self.thread.join(timeout)
            return not self.thread.is_alive()

    def start(thread):
        if thread.name.startswith("asyncio_"):
            faults.append("executor")
            raise secondary
        return native_start(thread)

    runtime = Runtime()
    adapter = module.InvestigationLifecycle(runtime, publish_drained=states.append)
    monkeypatch.setattr(threading.Thread, "start", start)

    async def run():
        with pytest.raises(RuntimeError) as caught:
            await adapter.start()
        assert caught.value is primary
        assert faults == ["start", "executor"]
        assert calls == [] and states == [False] and not adapter.drained
        assert getattr(adapter, "cleanup_error", None) is secondary
        assert runtime.thread is not None
        assert runtime.thread.is_alive()

    try:
        asyncio.run(run())
    finally:
        release.set()
        assert runtime.close(3)


def test_consumer_pending_native_bootstrap_retains_pools_and_recovers_on_explicit_stop(
    monkeypatch,
):
    module = lifecycle_module()
    primary = RuntimeError("consumer native start observation lost")
    entered, release = threading.Event(), threading.Event()
    calls, actual = [], []
    results = native_results(module, consume_once=lambda: calls.append(True), enabled=True)
    native_init = threading.Thread.__init__
    bootstrap = getattr(threading.Thread, "_bootstrap", None)
    assert callable(bootstrap)

    def delayed(thread):
        entered.set()
        assert release.wait(5)
        bootstrap(thread)

    def init(thread, *args, **kwargs):
        native_init(thread, *args, **kwargs)
        if getattr(thread, "_target", None) != results._consume:
            return
        actual.append(thread)
        monkeypatch.setattr(thread, "_bootstrap", lambda: delayed(thread))

        def interrupted(*args, **kwargs):
            assert entered.wait(3)
            raise primary

        monkeypatch.setattr(thread._started, "wait", interrupted)

    monkeypatch.setattr(threading.Thread, "__init__", init)

    class Baseline:
        async def shutdown(self):
            pass

    owner = module.ControllerLifecycle(results=results, baseline=Baseline())

    async def run():
        try:
            with pytest.raises(RuntimeError) as caught:
                async with owner.lifespan():
                    pytest.fail("uncertain native startup admitted the body")
            assert caught.value is primary
            assert len(actual) == 1 and results.consumer_thread is actual[0]
            thread = actual[0]
            assert thread.ident is None and not thread.is_alive()
            assert thread in threading.enumerate()  # Real native-start limbo, not a fake thread.
            assert results.stop_requested.is_set() and calls == []
            assert isinstance(owner.cleanup_error, RuntimeError)
            assert not results.enrichment.executor._shutdown
            release.set()
            assert await asyncio.to_thread(type(thread._started).wait, thread._started, 3)
            await owner.stop()
            assert owner.cleanup_error is None
            assert not thread.is_alive() and calls == []
            assert results.enrichment.executor._shutdown
        finally:
            release.set()
            if actual:
                thread = actual[0]
                assert await asyncio.to_thread(type(thread._started).wait, thread._started, 3)
            await owner.stop()

    asyncio.run(run())


def test_consumer_loop_retries_ordinary_callback_failure_and_stops(monkeypatch):
    module = lifecycle_module()
    retried = threading.Event()
    calls, waits = [], []

    def consume():
        calls.append(True)
        if len(calls) == 1:
            raise RuntimeError("ordinary publication failure")
        retried.set()
        assert results.stop_requested.wait(5)

    results = native_results(module, consume_once=consume, enabled=True)
    native_wait = results.stop_requested.wait

    def wait(timeout):
        if timeout == 1:
            waits.append(timeout)
            return native_wait(0)  # Keep the existing backoff seam, without a wall-clock sleep.
        return native_wait(timeout)

    monkeypatch.setattr(results.stop_requested, "wait", wait)
    try:
        results.start()
        assert retried.wait(3)
        results.stop()
        assert calls == [True, True] and waits == [1]
        assert not results.consumer_thread.is_alive()
    finally:
        results.stop()
