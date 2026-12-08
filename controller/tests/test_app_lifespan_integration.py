"""Real factory/ASGI wiring, beyond the standalone lifetime-owner contracts."""

from __future__ import annotations

import asyncio
import importlib
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager

import anyio
import pytest
from fastapi import APIRouter, Request
from fastapi.testclient import TestClient

from c2hunter_controller.ai_gateway import OpenAICompatibleGateway
from c2hunter_controller.app import create_app
from c2hunter_controller.auth_store import AuthStore
from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import SQLiteRepository


def application(tmp_path, *, workers=False, auth=True, environment="test", **settings):
    repository = SQLiteRepository(tmp_path / "controller.sqlite")
    store = AuthStore(sqlite_path=tmp_path / "auth.sqlite")
    store.initialize()
    app = create_app(
        Settings(
            environment=environment,
            account_auth_enabled=auth,
            api_auth_required=auth,
            auth_public_origin="https://example.test",
            ai_analysis_enabled=workers,
            **settings,
        ),
        repository,
        auth_store=store,
        ai_gateway=OpenAICompatibleGateway(
            base_url="http://127.0.0.1:9", model="never-called", context_tokens=65536
        )
        if workers
        else None,
        local_ai_worker_enabled=workers,
        local_analysis_worker_health_path=tmp_path / "worker-health.json" if workers else None,
    )
    return app, repository, store


class LifespanSession:
    def __init__(self, app):
        self.incoming, self.outgoing = asyncio.Queue(), asyncio.Queue()
        self.messages, self.errors = [], []
        self.scope = {"type": "lifespan", "asgi": {"version": "3.0"}, "state": {}}
        self.app = app
        self.task = None

    async def send(self, message):
        self.messages.append(message)
        await self.outgoing.put(message)

    async def run(self):
        try:
            await self.app(self.scope, self.incoming.get, self.send)
        except BaseException as error:
            self.errors.append(error)
            raise

    async def start(self):
        self.task = asyncio.create_task(self.run())
        await self.incoming.put({"type": "lifespan.startup"})
        async with asyncio.timeout(5):
            return await self.outgoing.get()

    async def stop(self):
        await self.incoming.put({"type": "lifespan.shutdown"})
        async with asyncio.timeout(5):
            message = await self.outgoing.get()
            assert self.task is not None
            await self.task
        return message


def test_real_factory_has_no_legacy_registry_and_preserves_full_owner_order(tmp_path, monkeypatch):
    app, repository, store = application(tmp_path, workers=True)
    calls = []
    try:
        assert app.router.on_startup == [] and app.router.on_shutdown == []
        owner = app.state.lifecycle
        assert owner.local_ai is app.state.local_ai_runtime
        assert owner.investigation.runtime is app.state.investigation_runtime
        assert owner.local_analysis is app.state.local_analysis_runtime
        assert owner.baseline is app.state.baseline_transport
        assert owner.retention.owner is app.state.auth_retention
        assert app.state.auth_store is store and app.state.repository is repository

        def observe(target, method, label, *, asynchronous=True):
            original = getattr(target, method)

            async def async_call(*args, **kwargs):
                calls.append(label)
                return await original(*args, **kwargs)

            def sync_call(*args, **kwargs):
                calls.append(label)
                return original(*args, **kwargs)

            monkeypatch.setattr(target, method, async_call if asynchronous else sync_call)

        for component, label in (
            (owner.local_ai, "ai"),
            (owner.investigation, "investigation"),
            (owner.local_analysis, "analysis"),
            (owner.retention.owner, "retention"),
        ):
            observe(component, "start", label + ".start")
            observe(component, "stop", label + ".stop")
        observe(owner.results, "start", "results.start", asynchronous=False)
        observe(owner.baseline, "shutdown", "baseline.stop")
        observe(owner.results.enrichment, "stop", "enrichment.stop", asynchronous=False)
        observe(owner.results.request_gate, "cancel", "gate.cancel", asynchronous=False)
        observe(owner.results.stop_requested, "set", "consumer.stop", asynchronous=False)
        observe(owner.results.enrichment, "drain", "enrichment.drain", asynchronous=False)
        with TestClient(app) as client:
            assert client.get("/api/v1/health").status_code == 200
            assert app.state.auth_retention.last_deleted == 0
            calls.append("request.complete")
        assert calls == [
            "ai.start",
            "investigation.start",
            "analysis.start",
            "results.start",
            "retention.start",
            "request.complete",
            "retention.stop",
            "ai.stop",
            "investigation.stop",
            "baseline.stop",
            "analysis.stop",
            "enrichment.stop",
            "gate.cancel",
            "consumer.stop",
            "enrichment.drain",
        ]
        assert app.state.investigation_drained
        assert not app.state.local_analysis_runtime.thread.is_alive()
        assert repository.connection.execute("SELECT 1").fetchone()[0] == 1
    finally:
        repository.close()


def test_actual_asgi_failed_start_retires_eager_native_resources_before_failure(
    tmp_path, monkeypatch
):
    module = importlib.import_module("c2hunter_controller.app")
    from c2hunter_controller.local_ai_runtime import LocalAIRuntime

    pools = []
    primary = RuntimeError("local AI startup failed after task creation")
    original = LocalAIRuntime.start

    def factory(**kwargs):
        pool = ThreadPoolExecutor(**kwargs)
        pools.append(pool)
        pool.submit(lambda: None).result(3)
        return pool

    async def fail_after_start(self):
        await original(self)
        raise primary

    monkeypatch.setattr(module, "ThreadPoolExecutor", factory)
    monkeypatch.setattr(LocalAIRuntime, "start", fail_after_start)
    app, repository, _ = application(tmp_path, workers=True)

    async def run():
        session = LifespanSession(app)
        try:
            message = await session.start()
            assert message["type"] == "lifespan.startup.failed"
            assert session.task is not None
            with pytest.raises(RuntimeError) as caught:
                await session.task
            assert caught.value is primary and session.errors == [primary]
            assert app.state.auth_retention.task is None
            assert app.state.local_ai_runtime.task.done()
            assert all(pool._shutdown for pool in pools)
            assert not any(t.is_alive() for pool in pools for t in pool._threads)
            assert app.state.baseline_transport._closing
            assert repository.connection.execute("SELECT 1").fetchone()[0] == 1
        finally:
            # Rescue is not credited as the failed-start cleanup observation.
            await app.state.local_ai_runtime.stop()
            await app.state.local_analysis_runtime.stop()
            await app.state.baseline_transport.shutdown()
            for pool in pools:
                pool.shutdown(wait=True)

    try:
        asyncio.run(run())
    finally:
        repository.close()


@pytest.mark.parametrize("auth", [False, True])
def test_factory_preserves_early_child_lifespan_state_and_task_affinity(
    tmp_path, monkeypatch, auth
):
    module = importlib.import_module("c2hunter_controller.app")
    token = object()
    entered, exited = [], []

    @asynccontextmanager
    async def child(app):
        task = asyncio.current_task()
        entered.append(task)
        with anyio.CancelScope():
            try:
                yield {"child_token": token}
            finally:
                assert asyncio.current_task() is task
                exited.append(task)

    def child_router(repository):
        router = APIRouter(lifespan=child)

        @router.get("/api/v1/lifespan-probe")
        async def probe(request: Request):
            return {"state_preserved": request.state.child_token is token}

        return router

    # This router is included inside create_app, before its final owner assembly.
    monkeypatch.setattr(module, "allowlist_router", child_router)
    app, repository, _ = application(tmp_path, auth=auth)
    try:
        with TestClient(app) as client:
            assert client.app_state["child_token"] is token
            if auth:
                assert client.get("/api/v1/health").status_code == 200
            else:
                assert client.get("/api/v1/lifespan-probe").json() == {"state_preserved": True}
        assert len(entered) == 1 and entered == exited
    finally:
        repository.close()


def test_asgi_child_start_failure_unwinds_already_started_controller(tmp_path, monkeypatch):
    module = importlib.import_module("c2hunter_controller.app")
    primary = RuntimeError("child startup refused")
    entered = []

    @asynccontextmanager
    async def child(app):
        entered.append(app.state.auth_retention)
        assert app.state.auth_retention.first_pass.is_set()
        raise primary
        yield  # pragma: no cover -- preserve the async context-manager shape.

    monkeypatch.setattr(module, "allowlist_router", lambda repo: APIRouter(lifespan=child))
    app, repository, store = application(tmp_path)
    pool = app.state.lifecycle.results.enrichment.executor
    pool.submit(lambda: None).result(3)

    async def run():
        session = LifespanSession(app)
        message = await session.start()
        assert message["type"] == "lifespan.startup.failed"
        assert session.task is not None
        with pytest.raises(RuntimeError) as caught:
            await session.task
        assert caught.value is primary and session.errors == [primary]
        assert [m["type"] for m in session.messages] == ["lifespan.startup.failed"]
        assert entered == [app.state.auth_retention]
        assert app.state.auth_retention.task.done()
        assert pool._shutdown and not any(t.is_alive() for t in pool._threads)
        assert repository.connection.execute("SELECT 1").fetchone()[0] == 1
        with store.db.transaction() as sql:
            assert sql.execute("SELECT 1").fetchone()[0] == 1

    try:
        asyncio.run(run())
    finally:
        pool.shutdown(wait=True)
        repository.close()


def test_asgi_startup_complete_waits_for_native_first_pass_and_repeats(tmp_path, monkeypatch):
    app, repository, store = application(tmp_path)
    entered, release = threading.Event(), threading.Event()
    original = store.prune_audit
    calls, owners = [], []

    def prune(days):
        calls.append(days)
        entered.set()
        assert release.wait(5)
        return original(days)

    monkeypatch.setattr(store, "prune_audit", prune)

    async def cycle():
        session = LifespanSession(app)
        starting = asyncio.create_task(session.start())
        try:
            assert await asyncio.to_thread(entered.wait, 3)
            assert not starting.done() and session.messages == []
            release.set()
            assert (await starting)["type"] == "lifespan.startup.complete"
            owners.append(app.state.auth_retention)
            assert (await session.stop())["type"] == "lifespan.shutdown.complete"
            assert owners[-1].task.done()
        finally:
            release.set()
            await asyncio.gather(starting, return_exceptions=True)
            if session.task is not None and not session.task.done():
                await session.stop()

    try:
        asyncio.run(cycle())
        entered.clear()
        release.clear()
        asyncio.run(cycle())
        assert calls == [180, 180] and owners[0] is not owners[1]
    finally:
        repository.close()


@pytest.mark.parametrize("stage", ["startup", "shutdown", "startup-log-failure"])
def test_actual_asgi_cancellation_owns_native_sql_and_preserves_first_error(
    tmp_path, monkeypatch, stage
):
    retention_module = importlib.import_module("c2hunter_controller.auth_retention")
    app, repository, store = application(tmp_path)
    native = app.state.auth_retention
    pool = app.state.lifecycle.results.enrichment.executor
    pool.submit(lambda: None).result(3)
    entered, release, retired = (threading.Event() for _ in range(3))
    calls, first_errors = [], []
    original = store.prune_audit
    diagnostic = RuntimeError("retention diagnostic failed")

    def prune(days):
        calls.append(days)
        if stage == "shutdown" and len(calls) == 1:
            return original(days)
        entered.set()
        try:
            assert release.wait(5)
            if stage == "startup-log-failure":
                raise RuntimeError("native SQL fixture failed")
            return original(days)
        finally:
            retired.set()

    def fail_log(*args, **kwargs):
        raise diagnostic

    first_wait = native.first_pass.wait

    async def observe_first_wait():
        try:
            await first_wait()
        except asyncio.CancelledError as error:
            first_errors.append(error)
            raise

    monkeypatch.setattr(store, "prune_audit", prune)
    monkeypatch.setattr(native.first_pass, "wait", observe_first_wait)
    if stage == "startup-log-failure":
        monkeypatch.setattr(retention_module.logger, "error", fail_log)

    async def run():
        tick = asyncio.Event()
        waits = []

        async def interval(awaitable, timeout):
            waits.append(timeout)
            if len(waits) == 1:
                awaitable.close()
                await tick.wait()
                raise TimeoutError
            await awaitable

        if stage == "shutdown":
            monkeypatch.setattr(retention_module, "wait_for", interval)
        session = LifespanSession(app)
        starting = asyncio.create_task(session.start())
        try:
            if stage == "shutdown":
                assert (await starting)["type"] == "lifespan.startup.complete"
                tick.set()
            assert await asyncio.to_thread(entered.wait, 3)
            if stage == "shutdown":
                await session.incoming.put({"type": "lifespan.shutdown"})
                async with asyncio.timeout(3):
                    while not native.stopped.is_set():
                        await asyncio.sleep(0)
            assert session.task is not None
            session.task.cancel("FIRST ASGI cancellation")
            async with asyncio.timeout(3):
                while not native.stopped.is_set() or (stage != "shutdown" and not first_errors):
                    await asyncio.sleep(0)
            if stage != "startup-log-failure":
                session.task.cancel("SECOND ASGI cancellation")
                for _ in range(5):
                    await asyncio.sleep(0)
            assert not session.task.done() and not retired.is_set()
            assert not pool._shutdown
            release.set()
            await asyncio.gather(session.task, starting, return_exceptions=True)
            escaped = session.errors[0]
            assert isinstance(escaped, asyncio.CancelledError)
            assert str(escaped) == "FIRST ASGI cancellation"
            if stage != "shutdown":
                assert escaped is first_errors[0]
            if stage == "startup-log-failure":
                assert escaped.__cause__ is diagnostic
                assert native.task.exception() is diagnostic
            assert [m["type"] for m in session.messages] == (
                ["lifespan.startup.complete", "lifespan.shutdown.failed"]
                if stage == "shutdown"
                else ["lifespan.startup.failed"]
            )
            assert retired.is_set() and native.task.done()
            assert pool._shutdown and not any(t.is_alive() for t in pool._threads)
            assert repository.connection.execute("SELECT 1").fetchone()[0] == 1
        finally:
            release.set()
            tick.set()
            await asyncio.gather(starting, return_exceptions=True)
            if session.task is not None:
                await asyncio.gather(session.task, return_exceptions=True)
            pool.shutdown(wait=True)

    try:
        asyncio.run(run())
    finally:
        repository.close()


def test_deferred_enrichment_error_cannot_skip_gate_consumer_join_or_drain(tmp_path, monkeypatch):
    app, repository, _ = application(
        tmp_path,
        environment="development",
        candidate_auto_enrichment_workers=1,
        candidate_auto_enrichment_queue_capacity=2,
    )
    results = app.state.lifecycle.results
    enrichment = results.enrichment
    entered, release, draining = (threading.Event() for _ in range(3))
    primary = RuntimeError("queued cancellation persistence failed")
    rejected, ran, order = [], [], []

    def execute(job_id, candidate, pending, policy):
        ran.append(pending["id"])
        entered.set()
        assert release.wait(5)

    def reject(pending, reason):
        rejected.append((pending["id"], reason))
        raise primary

    cancel, drain = results.request_gate.cancel, enrichment.drain

    def observed_cancel():
        order.append("gate")
        cancel()

    def observed_drain():
        assert results.stop_requested.is_set()
        assert results.consumer_thread is not None and not results.consumer_thread.is_alive()
        order.append("joined-before-drain")
        draining.set()
        drain()

    monkeypatch.setattr(results.request_gate, "cancel", observed_cancel)
    monkeypatch.setattr(enrichment, "drain", observed_drain)

    async def run():
        session = LifespanSession(app)
        try:
            assert (await session.start())["type"] == "lifespan.startup.complete"
            for identity in ("running", "queued"):
                enrichment.submit(
                    "job",
                    {},
                    {},
                    create_pending=lambda value=identity: {"id": value},
                    run=execute,
                    reject=reject,
                )
                if identity == "running":
                    assert await asyncio.to_thread(entered.wait, 3)
            await session.incoming.put({"type": "lifespan.shutdown"})
            assert await asyncio.to_thread(draining.wait, 3)
            assert order == ["gate", "joined-before-drain"]
            assert rejected == [("queued", "stopping")] and ran == ["running"]
            assert session.task is not None and not session.task.done()
            release.set()
            async with asyncio.timeout(5):
                message = await session.outgoing.get()
                with pytest.raises(RuntimeError) as caught:
                    await session.task
            assert message["type"] == "lifespan.shutdown.failed"
            assert caught.value is primary and session.errors == [primary]
            assert app.state.lifecycle.cleanup_error is primary
            assert not any(t.is_alive() for t in enrichment.executor._threads)
            assert repository.connection.execute("SELECT 1").fetchone()[0] == 1
        finally:
            release.set()
            if session.task is not None and not session.task.done():
                await session.incoming.put({"type": "lifespan.shutdown"})
            if session.task is not None:
                await asyncio.gather(session.task, return_exceptions=True)

    try:
        asyncio.run(run())
    finally:
        repository.close()


def test_asgi_without_retention_still_owns_later_cleanup_under_cancellation(tmp_path, monkeypatch):
    app, repository, _ = application(tmp_path, auth=False)
    pool = app.state.lifecycle.results.enrichment.executor
    pool.submit(lambda: None).result(3)

    async def run():
        entered, release = asyncio.Event(), asyncio.Event()
        original = app.state.baseline_transport.shutdown
        calls = []

        async def shutdown():
            entered.set()
            await release.wait()
            await original()
            calls.append(True)

        monkeypatch.setattr(app.state.baseline_transport, "shutdown", shutdown)
        session = LifespanSession(app)
        try:
            assert (await session.start())["type"] == "lifespan.startup.complete"
            assert app.state.auth_retention is None
            await session.incoming.put({"type": "lifespan.shutdown"})
            async with asyncio.timeout(3):
                await entered.wait()
            assert session.task is not None
            for message in ("FIRST exit", "SECOND exit"):
                session.task.cancel(message)
                for _ in range(5):
                    await asyncio.sleep(0)
            assert not session.task.done() and not pool._shutdown
            release.set()
            await asyncio.gather(session.task, return_exceptions=True)
            assert str(session.errors[0]) == "FIRST exit"
            assert calls == [True] and app.state.baseline_transport._closing
            assert pool._shutdown and not any(t.is_alive() for t in pool._threads)
            assert [m["type"] for m in session.messages] == [
                "lifespan.startup.complete",
                "lifespan.shutdown.failed",
            ]
        finally:
            release.set()
            if session.task is not None:
                await asyncio.gather(session.task, return_exceptions=True)
            pool.shutdown(wait=True)

    try:
        asyncio.run(run())
    finally:
        repository.close()
