"""Dedicated bounded HTTP audit lane; no event-loop or shared request worker waits on SQL."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from concurrent.futures import Future
from queue import Full, Queue
from threading import Lock, Thread
from typing import TYPE_CHECKING

from starlette.concurrency import run_in_threadpool

from .auth_models import AuthError

if TYPE_CHECKING:
    from .auth_store import AuthStore

Event = tuple[Callable[[], str], Future[str]]


def _write_events(queue: Queue[Event | None]) -> None:
    while (event := queue.get()) is not None:
        write, receipt = event
        try:
            receipt.set_result(write())
        except Exception as exc:
            receipt.set_exception(exc)
        finally:
            # Do not retain the previous request or its traceback while idle.
            del event, write, receipt


class HttpAuditWorker:
    """Preserve the pre-effect and pre-response commit barriers, including on cancellation."""

    def __init__(
        self, store: AuthStore | None = None, *, owns_store: bool = False, capacity: int = 64
    ) -> None:
        if capacity < 1:
            raise ValueError("audit queue must be bounded")
        self._owned_store = store if owns_store else None
        self._lock = Lock()
        self._shutdown = Lock()
        self._leases: set[object] = set()
        self._queue: Queue[Event | None] = Queue(maxsize=capacity)
        self._thread: Thread | None = None
        self._stopping = False

    def activate(self) -> object:
        with self._lock:
            if self._stopping:
                raise AuthError("SECURITY_UNAVAILABLE")
            lease = object()
            self._leases.add(lease)
            return lease

    async def submit(self, write: Callable[[], str]) -> str:
        with self._lock:
            if self._stopping:
                raise AuthError("SECURITY_UNAVAILABLE")
            receipt = self._enqueue(write) if self._leases else None
        if receipt is None:
            # Standalone ASGI callers without lifespan must not leak a permanent worker.
            return await run_in_threadpool(write)
        return await asyncio.wrap_future(receipt)

    def _enqueue(self, write: Callable[[], str]) -> Future[str]:
        receipt: Future[str] = Future()
        # Cancelling the HTTP waiter must never withdraw an admitted audit event.
        receipt.set_running_or_notify_cancel()
        if self._thread is None:
            thread = Thread(
                target=_write_events, args=(self._queue,), name="auth-audit", daemon=True
            )
            try:
                thread.start()
            except RuntimeError:
                raise AuthError("SECURITY_UNAVAILABLE") from None
            self._thread = thread
        try:
            self._queue.put_nowait((write, receipt))
        except Full:
            raise AuthError("SECURITY_UNAVAILABLE") from None
        return receipt

    def stop(self, lease: object | None = None) -> None:
        """Release one lifespan, or explicitly shut down the entire owner."""
        with self._shutdown:
            with self._lock:
                if lease is not None:
                    if lease not in self._leases:
                        return
                    self._leases.remove(lease)
                    if self._leases:
                        return
                self._leases.clear()
                self._stopping = True
            self._drain()

    def _drain(self) -> None:
        thread = self._thread
        if thread is not None:
            self._queue.put(None)
            thread.join()
            self._thread = None
        if self._owned_store is not None:
            self._owned_store.close()
        with self._lock:
            self._stopping = False
