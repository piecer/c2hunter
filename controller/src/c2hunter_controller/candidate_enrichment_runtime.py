"""Own candidate enrichment resources, not provider or persistence policy.

The app fences admission with ``stop()``, stops its external request gate and
result consumer, then calls ``drain()``. Keep that ordering separate from the
retention lifespan. Drain intentionally retains the original unbounded waits
and first-close-error behavior; this extraction adds no aggregate close policy.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from typing import TYPE_CHECKING, Any, Literal, cast

if TYPE_CHECKING:
    from .repositories import Repository


class CandidateEnrichmentRuntime:
    def __init__(
        self,
        *,
        workers: int,
        queue_capacity: int,
        repository: Repository,
        is_background_repository: Callable[[object], bool],
        executor_factory: Callable[..., ThreadPoolExecutor],
        wait_for_futures: Callable[[set[Future[Any]]], Any],
    ) -> None:
        self._workers = workers
        self._queue_capacity = queue_capacity
        self._executor_factory = executor_factory
        self._wait_for_futures = wait_for_futures
        self._repository = repository
        self._is_background_repository = is_background_repository
        self.executor = executor_factory(max_workers=workers, thread_name_prefix="candidate-ti")
        self._retired_executors: list[ThreadPoolExecutor] = []
        self._futures: set[Future[Any]] = set()
        self._futures_lock = threading.Lock()
        self._lifecycle_lock = threading.Lock()
        self._stopping = threading.Event()
        self._repository_lock = threading.Lock()
        self._repositories: list[Repository] = []
        self._repository_local = threading.local()
        self._capacity = threading.BoundedSemaphore(queue_capacity)

    def snapshot(self) -> dict[str, int]:
        with self._lifecycle_lock:
            return {"workers": self._workers, "queue_capacity": self._queue_capacity}

    def repository_for_worker(self) -> Repository:
        if not self._is_background_repository(self._repository):
            return self._repository
        worker_repository = getattr(self._repository_local, "repository", None)
        if self._is_background_repository(worker_repository):
            return cast("Repository", worker_repository)
        worker_repository = self._repository.for_background_worker()
        self._repository_local.repository = worker_repository
        with self._repository_lock:
            self._repositories.append(worker_repository)
        return cast("Repository", worker_repository)

    def reconfigure(self, *, workers: int, queue_capacity: int) -> None:
        """Replace both resources when the app's stored-settings comparison changes."""
        with self._lifecycle_lock:
            old_executor = self.executor
            self.executor = self._executor_factory(
                max_workers=workers, thread_name_prefix="candidate-ti"
            )
            self._capacity = threading.BoundedSemaphore(queue_capacity)
            self._workers = workers
            self._queue_capacity = queue_capacity
            self._retired_executors.append(old_executor)
        old_executor.shutdown(wait=False, cancel_futures=False)

    def submit(
        self,
        job_id: str,
        candidate: dict[str, Any],
        settings: dict[str, Any],
        *,
        create_pending: Callable[[], dict[str, Any]],
        run: Callable[[str, dict[str, Any], dict[str, Any], dict[str, Any]], Any],
        reject: Callable[[dict[str, Any], Literal["capacity", "stopping"]], None],
    ) -> None:
        with self._lifecycle_lock:
            active_executor = self.executor
            active_capacity = self._capacity
        # Preserve capture -> pending persistence -> capacity -> stopping -> submit.
        # Reconfiguration can retire this captured pool before submit, as before;
        # no retry or submit-failure policy is introduced by this extraction.
        pending_record = create_pending()
        if not active_capacity.acquire(blocking=False):
            reject(pending_record, "capacity")
            return
        with self._lifecycle_lock:
            if self._stopping.is_set():
                active_capacity.release()
                reject(pending_record, "stopping")
                return
            future = active_executor.submit(run, job_id, candidate, pending_record, dict(settings))
        with self._futures_lock:
            self._futures.add(future)

        def discard_completed(completed: Future[Any]) -> None:
            active_capacity.release()
            with self._futures_lock:
                self._futures.discard(completed)
            if completed.cancelled():
                reject(pending_record, "stopping")

        # A completed future invokes this synchronously, so neither lock may be held.
        future.add_done_callback(discard_completed)

    def wait(self) -> None:
        with self._futures_lock:
            pending = set(self._futures)
        if pending:
            self._wait_for_futures(pending)

    def stop(self) -> None:
        """Fence submissions and cancel queued work, before external consumers stop."""
        with self._lifecycle_lock:
            self._stopping.set()
        with self._futures_lock:
            pending = set(self._futures)
        # cancel() may synchronously invoke the completion callback.
        for future in pending:
            future.cancel()

    def drain(self) -> None:
        """Join active and retired pools before closing only worker-owned repositories."""
        self.executor.shutdown(wait=True, cancel_futures=True)
        for retired_executor in self._retired_executors:
            retired_executor.shutdown(wait=True, cancel_futures=True)
        with self._repository_lock:
            for worker_repository in self._repositories:
                worker_repository.close()
