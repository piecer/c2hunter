"""One app-owned, off-loop audit maintenance task; never initializes storage."""

from __future__ import annotations

import asyncio
import logging
import threading
from asyncio import wait_for
from collections.abc import Callable
from typing import TypeVar

from .auth_store import AuthStore

_T = TypeVar("_T")

logger = logging.getLogger(__name__)


class AuditRetention:
    def __init__(self, store: AuthStore, retention_days: int = 180) -> None:
        self.store = store
        self.retention_days = retention_days
        self.task: asyncio.Task[None] | None = None
        self.stopped = asyncio.Event()
        self.first_pass = asyncio.Event()
        self.last_deleted: int | None = None
        self.last_error: str | None = None
        self._admission = threading.Lock()

    async def start(self) -> None:
        with self._admission:
            if self.task is None and not self.stopped.is_set():
                self.task = asyncio.create_task(self._run(), name="auth-audit-retention")
        if self.task is None:
            return
        if self.task.done():
            self.task.result()
            return
        if self.task.get_loop() is not asyncio.get_running_loop():
            # Multiple in-process clients can drive one app from separate loops.
            remote = asyncio.run_coroutine_threadsafe(self.start(), self.task.get_loop())
            await self._wait_owned(asyncio.wrap_future(remote))
            return
        try:
            await self.first_pass.wait()
        except asyncio.CancelledError as original:
            try:
                await self.stop()
            except BaseException as cleanup_error:
                # stop already drains accepted SQL under repeated cancellation.
                # Preserve this first cancellation, with any later failure attached
                # rather than letting another cancellation or diagnostic mask it.
                raise original from cleanup_error
            raise

    def _request_stop(self) -> None:
        task = self.task
        if (
            task is not None
            and not task.done()
            and task.get_loop() is not asyncio.get_running_loop()
        ):
            task.get_loop().call_soon_threadsafe(self.stopped.set)
        else:
            self.stopped.set()

    async def _wait_owned(self, future: asyncio.Future[_T]) -> _T:
        """Cancellation requests stop; it cannot retire accepted native SQL."""
        try:
            return await asyncio.shield(future)
        except asyncio.CancelledError:
            self._request_stop()
            while not future.done():
                try:
                    await asyncio.shield(future)
                except asyncio.CancelledError:
                    pass
                except Exception:
                    break
            if not future.cancelled() and future.exception() is not None:
                self._failed()  # Retrieve/report secondary failure without its text.
            raise

    def _failed(self) -> None:
        self.last_deleted = None
        self.last_error = "AUDIT_RETENTION_FAILED"
        logger.error("Audit retention maintenance failed")

    async def stop(self) -> None:
        with self._admission:
            self._request_stop()
            task = self.task
        if task is None:
            return
        if task.done():
            task.result()
        elif task.get_loop() is asyncio.get_running_loop():
            await self._wait_owned(task)
        else:
            remote = asyncio.run_coroutine_threadsafe(self.stop(), task.get_loop())
            await self._wait_owned(asyncio.wrap_future(remote))

    async def _run(self) -> None:
        try:
            while not self.stopped.is_set():
                try:
                    callback = asyncio.create_task(
                        asyncio.to_thread(self.store.prune_audit, self.retention_days)
                    )
                    deleted = await self._wait_owned(callback)
                    self.last_deleted = deleted
                    self.last_error = None
                except Exception:
                    self._failed()
                self.first_pass.set()
                try:
                    await wait_for(self.stopped.wait(), timeout=3600)
                except TimeoutError:
                    pass
        finally:
            self.first_pass.set()
            self.stopped.set()


class AuditRetentionLifecycle:
    """Publish/reuse a single native maintenance owner across client lifespans.

    This owner neither registers hooks nor wraps framework contexts.
    """

    def __init__(
        self,
        store: AuthStore,
        retention_days: int,
        *,
        publish_owner: Callable[[AuditRetention], None],
    ) -> None:
        self._store = store
        self._retention_days = retention_days
        self._publish_owner = publish_owner
        self._admission = threading.Lock()
        self.owner = AuditRetention(store, retention_days)
        publish_owner(self.owner)

    async def start(self) -> AuditRetention:
        while True:
            with self._admission:
                previous = self.owner
                if not previous.stopped.is_set():
                    break
                if previous.task is None or previous.task.done():
                    self.owner = AuditRetention(self._store, self._retention_days)
                    self._publish_owner(self.owner)
                    previous = self.owner
                    break
            # Never replace a still-draining native callback, even across loops.
            await previous.stop()
        await previous.start()
        return previous

    async def stop(self) -> None:
        with self._admission:
            current = self.owner
        await current.stop()
