"""Own admission/retirement, not durable worker recovery or bounded shutdown.

stop() fences admission and attempts all cancellations, recording ordinary
cleanup errors for drain(). Neither method kills running providers. The app
stops its external gate and result consumer between these operations.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, TypeVar, cast

if TYPE_CHECKING:
    from .repository_ports import EnrichmentStore

Rejection = Literal["capacity", "stopping", "submission"]
T = TypeVar("T")


@dataclass(eq=False)
class _Generation:
    executor: ThreadPoolExecutor
    capacity: threading.BoundedSemaphore
    submitting: int = 0
    retired: bool = False
    failed: bool = False
    retirement_attempted: bool = False


@dataclass(eq=False)
class _Ticket:
    generation: _Generation
    pending: dict[str, Any]
    reject: Callable[[dict[str, Any], Rejection], None]
    future: Future[Any] | None = None
    started: bool = False
    settled: bool = False


class CandidateEnrichmentRuntime:
    def __init__(
        self,
        *,
        workers: int,
        queue_capacity: int,
        repository: EnrichmentStore,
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
        self._condition = threading.Condition(self._lifecycle_lock)
        # The only lock allowed across settings I/O; never held during cancellation.
        self._configuration_lock = threading.Lock()
        self._stopping = threading.Event()
        self._repository_lock = threading.Lock()
        self._repositories: list[EnrichmentStore] = []
        self._repository_local = threading.local()
        self._capacity = threading.BoundedSemaphore(queue_capacity)
        self._generation = _Generation(self.executor, self._capacity)
        self._tickets: set[_Ticket] = set()
        self._admissions = 0
        self._finalizers = 0
        self._retirements = 0
        self._cancellations = 0
        self._failures: list[Exception] = []
        self._draining = False
        self._close_attempted = 0

    def failure(self) -> Exception | None:
        """First deferred cleanup error; drain re-raises it after sibling cleanup."""
        with self._condition:
            return self._failures[0] if self._failures else None

    def failures(self) -> tuple[Exception, ...]:
        """Observed cleanup errors in recording order, deduplicated by identity."""
        with self._condition:
            return tuple(self._failures)

    def _record_failure(self, error: Exception) -> None:
        with self._condition:
            if not any(existing is error for existing in self._failures):
                self._failures.append(error)

    def snapshot(self) -> dict[str, int]:
        with self._lifecycle_lock:
            return {"workers": self._workers, "queue_capacity": self._queue_capacity}

    def repository_for_worker(self) -> EnrichmentStore:
        if not self._is_background_repository(self._repository):
            return self._repository
        worker_repository = getattr(self._repository_local, "repository", None)
        if self._is_background_repository(worker_repository):
            return cast("EnrichmentStore", worker_repository)
        worker_repository = self._repository.for_background_worker()
        self._repository_local.repository = worker_repository
        with self._repository_lock:
            if worker_repository is not self._repository and not any(
                worker_repository is existing for existing in self._repositories
            ):
                self._repositories.append(worker_repository)
        return cast("EnrichmentStore", worker_repository)

    def reconfigure(self, *, workers: int, queue_capacity: int) -> None:
        """Explicit local replacement; never automatically retry a failed generation."""
        self.configure(workers=workers, queue_capacity=queue_capacity, persist=lambda: None)

    def configure(self, *, workers: int, queue_capacity: int, persist: Callable[[], T]) -> T:
        """Serialize prepare/CAS-save/publish with stop, within this app only.

        persist must raise on conflict/failure and must not reenter configure/stop.
        Commit-then-raise and cross-process reconciliation are outside this contract.
        An explicit update can replace a failed generation even at unchanged sizes;
        no failed candidate is replayed. Healthy unchanged settings allocate no pool.
        """
        with self._configuration_lock:
            with self._condition:
                if self._stopping.is_set():
                    raise RuntimeError("automatic enrichment is shutting down")
                old_generation = self._generation
                changed = old_generation.failed or (workers, queue_capacity) != (
                    self._workers,
                    self._queue_capacity,
                )
            replacement = None
            if changed:
                capacity = threading.BoundedSemaphore(queue_capacity)
                executor = self._executor_factory(
                    max_workers=workers, thread_name_prefix="candidate-ti"
                )
                replacement = _Generation(executor, capacity)
            try:
                result = persist()
            except Exception:
                if replacement is not None:
                    try:
                        replacement.executor.shutdown(wait=True, cancel_futures=True)
                    except Exception as error:
                        with self._condition:
                            self._retired_executors.append(replacement.executor)
                        self._record_failure(error)
                raise
            if replacement is not None:
                with self._condition:
                    # Register before publishing/releasing configuration serialization.
                    # Drain must also cover the caller's deferred-error publication.
                    self._retirements += 1
                    self._generation = replacement
                    self.executor = replacement.executor
                    self._capacity = replacement.capacity
                    self._workers = workers
                    self._queue_capacity = queue_capacity
                    self._retired_executors.append(old_generation.executor)
                    old_generation.retired = True
        if replacement is not None:
            try:
                self._retire(old_generation)
            except Exception as error:
                self._record_failure(error)
                raise  # Published state stays committed; this is retirement failure.
            finally:
                with self._condition:
                    self._retirements -= 1
                    self._condition.notify_all()
        return result

    def _retire(self, generation: _Generation) -> None:
        # Native submit can enqueue then raise, or execute an inline callback.
        # Keep its generation alive until all native submissions have returned.
        # The caller holds a configuration retirement or admission obligation
        # through this call AND publication of any resulting cleanup error.
        with self._condition:
            if (
                generation.submitting
                or generation.retirement_attempted
                or not (generation.retired or generation.failed)
            ):
                return
            generation.retirement_attempted = True
        generation.executor.shutdown(wait=False, cancel_futures=generation.failed)

    def _settle(self, ticket: _Ticket, reason: Rejection | None = None) -> None:
        with self._condition:
            if ticket.settled or (reason is not None and ticket.started):
                return
            ticket.settled = True
            ticket.generation.capacity.release()
            self._tickets.discard(ticket)
            self._finalizers += 1
        try:
            if reason is not None:
                ticket.reject(ticket.pending, reason)
        except Exception as error:
            self._record_failure(error)
            raise
        finally:
            with self._condition:
                self._finalizers -= 1
                self._condition.notify_all()

    def _run(
        self,
        ticket: _Ticket,
        run: Callable[[str, dict[str, Any], dict[str, Any], dict[str, Any]], Any],
        job_id: str,
        candidate: dict[str, Any],
        settings: dict[str, Any],
    ) -> Any:
        with self._condition:
            if ticket.settled:
                return None
            stopped = self._stopping.is_set()
            if not stopped:
                ticket.started = True
        if stopped:
            self._settle(ticket, "stopping")
            return None
        try:
            return run(job_id, candidate, ticket.pending, settings)
        finally:
            self._settle(ticket)

    def _cancel(self, ticket: _Ticket, reason: Rejection) -> None:
        try:
            self._settle(ticket, reason)
        except Exception as error:
            self._record_failure(error)  # Still cancel this Future and every sibling.
        with self._condition:
            future = ticket.future
        if future is not None:
            try:
                future.cancel()
            except Exception as error:
                self._record_failure(error)

    def _fail_generation(self, generation: _Generation) -> None:
        with self._condition:
            generation.failed = True
            affected = [item for item in self._tickets if item.generation is generation]
        for item in affected:
            self._cancel(item, "submission")

    def _admit(
        self, pending: dict[str, Any], reject: Callable[[dict[str, Any], Rejection], None]
    ) -> _Ticket | Rejection:
        with self._condition:
            generation = self._generation
            if self._stopping.is_set():
                return "stopping"
            if generation.failed:
                return "submission"
            ticket = _Ticket(generation, pending, reject)
            if not generation.capacity.acquire(blocking=False):
                return "capacity"
            try:
                self._tickets.add(ticket)
                generation.submitting += 1
            except Exception:
                self._tickets.discard(ticket)
                generation.capacity.release()
                raise
            return ticket

    def submit(
        self,
        job_id: str,
        candidate: dict[str, Any],
        settings: dict[str, Any],
        *,
        create_pending: Callable[[], dict[str, Any]],
        run: Callable[[str, dict[str, Any], dict[str, Any], dict[str, Any]], Any],
        reject: Callable[[dict[str, Any], Rejection], None],
    ) -> None:
        with self._condition:
            tracked = not self._stopping.is_set()
            if tracked:
                self._admissions += 1
        try:
            pending_record = create_pending()
            policy = dict(settings)
            try:
                admitted = self._admit(pending_record, reject)
            except Exception:
                try:
                    reject(pending_record, "submission")
                except Exception as error:
                    self._record_failure(error)
                raise
            if isinstance(admitted, str):
                reject(pending_record, admitted)
                return
            ticket = admitted
            generation = ticket.generation
            try:
                try:
                    future = generation.executor.submit(
                        self._run, ticket, run, job_id, candidate, policy
                    )
                except Exception:
                    # Fail closed: repeated native start errors must not grow a
                    # queue of aborted, unreturned tasks. Never resubmit a task.
                    self._fail_generation(generation)
                    raise
                with self._condition:
                    ticket.future = future
                    cancel = ticket.settled and not ticket.started

                def discard_completed(completed: Future[Any]) -> None:
                    with self._futures_lock:
                        self._futures.discard(completed)
                    if completed.cancelled():
                        try:
                            self._settle(ticket, "stopping")
                        except Exception as error:
                            self._record_failure(error)

                # Completed Futures invoke this inline; no owner lock held.
                try:
                    with self._futures_lock:
                        self._futures.add(future)
                    future.add_done_callback(discard_completed)
                except Exception as error:
                    self._record_failure(error)
                    self._fail_generation(generation)
                    raise
                if cancel:
                    self._cancel(ticket, "stopping")
            finally:
                with self._condition:
                    generation.submitting -= 1
                try:
                    self._retire(generation)
                except Exception as error:
                    self._record_failure(error)
        finally:
            if tracked:
                with self._condition:
                    self._admissions -= 1
                    self._condition.notify_all()

    def wait(self) -> None:
        """Wait for a snapshot of returned Futures, not durable outcomes or teardown."""
        with self._futures_lock:
            pending = set(self._futures)
        if pending:
            self._wait_for_futures(pending)

    def stop(self) -> None:
        """Fence submissions and cancel queued work, before external consumers stop."""
        self._cancel_pending()

    def _cancel_pending(self) -> None:
        pending = self._fence()
        # cancel() may synchronously invoke the completion callback.
        try:
            for ticket in pending:
                self._cancel(ticket, "stopping")
        finally:
            with self._condition:
                self._cancellations -= 1
                self._condition.notify_all()

    def _fence(self) -> list[_Ticket]:
        with self._configuration_lock, self._condition:
            self._stopping.set()
            pending = list(self._tickets)
            # Own the whole stop snapshot, even after settlement removes tickets.
            # Register here, not in _cancel: a peer can drain before _cancel entry.
            self._cancellations += 1
            return pending

    def _completion_obligations_settled(self) -> bool:
        # Called under _condition; native worker joins are a separate requirement.
        return self._admissions == self._finalizers == self._retirements == self._cancellations == 0

    def drain(self) -> None:
        """Join all pools; close each owned repository once after proved quiescence.

        Concurrent callers share cleanup, never retry a repository close. A later
        explicit drain may retry an unproved pool join; the first error stays latched.
        Like executor shutdown, this is not reentrant from an owned worker,
        admission callback or repository finalizer.
        """
        # Finish our own counted cancellation before waiting for peer operations.
        self._cancel_pending()
        with self._condition:
            self._condition.wait_for(lambda: not self._draining)
            self._draining = True
        try:
            with self._condition:
                self._condition.wait_for(self._completion_obligations_settled)
            quiescent = True
            for executor in [self.executor, *self._retired_executors]:
                try:
                    executor.shutdown(wait=True, cancel_futures=True)
                except Exception as error:
                    quiescent = False
                    self._record_failure(error)
            # A peer can snapshot a still-running ticket during the native joins.
            # Reconcile its cancellation/error tail even when a join failed.
            with self._condition:
                self._condition.wait_for(self._completion_obligations_settled)
            if quiescent:
                # Failed callback installation can leave a terminal Future registered.
                with self._futures_lock:
                    self._futures = {future for future in self._futures if not future.done()}
                with self._repository_lock:
                    repositories = self._repositories[self._close_attempted :]
                    self._close_attempted = len(self._repositories)
                for worker_repository in repositories:
                    try:
                        worker_repository.close()
                    except Exception as error:
                        self._record_failure(error)
        finally:
            with self._condition:
                self._draining = False
                self._condition.notify_all()
        failure = self.failure()
        if failure is not None:
            raise failure
