"""Drain completion includes pre-fence control calls and error publication."""

from __future__ import annotations

import sys
import threading
from concurrent.futures import Future, ThreadPoolExecutor, wait

import pytest

from c2hunter_controller.candidate_enrichment_runtime import CandidateEnrichmentRuntime

TIMEOUT = 5


class Call:
    def __init__(self, name, function, observed=None):
        self.error = None
        self.done = threading.Event()

        def invoke():
            try:
                function()
            except BaseException as error:
                self.error = error
            finally:
                self.done.set()
                if observed is not None:
                    observed.set()

        self.thread = threading.Thread(name=name, target=invoke)
        self.thread.start()

    def join(self):
        self.thread.join(TIMEOUT)
        assert not self.thread.is_alive(), self.thread.name


class Gate:
    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()
        self.fired = 0

    def pause(self):
        self.fired += 1
        self.entered.set()
        assert self.release.wait(TIMEOUT)


class Harness:
    def __init__(self):
        self.pools, self.children, self.closed = [], [], []
        self.calls, self.gates, self.allowed = [], [], []
        harness = self

        class Repository:
            def for_background_worker(self):
                child = Repository()
                harness.children.append(child)
                return child

            def close(self):
                assert self is not primary
                assert not any(t.is_alive() for p in harness.pools for t in p._threads)
                assert self not in harness.closed
                harness.closed.append(self)

        def factory(**kwargs):
            pool = ThreadPoolExecutor(**kwargs)
            self.pools.append(pool)
            return pool

        primary = Repository()
        self.owner = CandidateEnrichmentRuntime(
            workers=1,
            queue_capacity=4,
            repository=primary,
            is_background_repository=lambda obj: isinstance(obj, Repository),
            executor_factory=factory,
            wait_for_futures=wait,
        )

    def gate(self):
        gate = Gate()
        self.gates.append(gate)
        return gate

    def launch(self, name, function, observed=None):
        call = Call(name, function, observed)
        self.calls.append(call)
        return call

    def drain(self, monkeypatch):
        observed = threading.Event()
        original = self.owner._condition.wait

        def condition_wait(timeout=None):
            if threading.current_thread().name == "observing-drain":
                observed.set()
            return original(timeout)

        monkeypatch.setattr(self.owner._condition, "wait", condition_wait)
        call = self.launch("observing-drain", self.owner.drain, observed)
        # A real condition wait or actual return, not a sleep-based scheduler guess.
        assert observed.wait(TIMEOUT)
        return call

    def clean(self):
        for gate in self.gates:
            gate.release.set()
        for call in self.calls:
            call.join()
        self.owner.stop()
        try:
            self.owner.drain()
        except Exception as error:
            assert any(error is allowed for allowed in self.allowed)
        assert not any(t.is_alive() for p in self.pools for t in p._threads)
        assert self.owner._admissions == self.owner._finalizers == self.owner._retirements == 0
        assert self.owner._cancellations == 0
        assert not self.owner._tickets and not self.owner._futures
        assert self.children == self.closed
        for call in self.calls:
            assert call.error is None or any(call.error is error for error in self.allowed)


@pytest.fixture
def harness():
    harness = Harness()
    try:
        yield harness
    finally:
        harness.clean()


def at_error_publication(owner, operation, error, gate):
    """Pause before the real recorder; do not replace it or inject an exception."""
    previous = sys.gettrace()

    def trace(frame, event, arg):
        if (
            event == "call"
            and frame.f_code is CandidateEnrichmentRuntime._record_failure.__code__
            and frame.f_locals["self"] is owner
            and frame.f_locals["error"] is error
            and not gate.fired
        ):
            gate.pause()
        return trace

    sys.settrace(trace)
    try:
        operation()
    finally:
        sys.settrace(previous)


@pytest.mark.parametrize("stage", ["retire-entry", "error-publication"])
def test_configuration_retirement_is_counted_through_error_publication(harness, monkeypatch, stage):
    owner = harness.owner
    owner.executor.submit(owner.repository_for_worker).result(TIMEOUT)
    gate = harness.gate()
    error = RuntimeError("configuration retirement failed")
    harness.allowed.append(error)
    fired = []
    original_shutdown, original_retire = owner.executor.shutdown, owner._retire

    def shutdown(wait=True, *, cancel_futures=False):
        if not wait:
            fired.append(error)
            raise error
        return original_shutdown(wait=wait, cancel_futures=cancel_futures)

    def retire(generation):
        if threading.current_thread().name == "configure" and stage == "retire-entry":
            gate.pause()
        return original_retire(generation)

    def configure():
        def operation():
            owner.reconfigure(workers=1, queue_capacity=5)

        if stage == "error-publication":
            at_error_publication(owner, operation, error, gate)
        else:
            operation()

    monkeypatch.setattr(owner.executor, "shutdown", shutdown)
    monkeypatch.setattr(owner, "_retire", retire)
    configured = harness.launch("configure", configure)
    assert gate.entered.wait(TIMEOUT)
    assert owner.snapshot()["queue_capacity"] == 5
    assert owner.failure() is None
    if stage == "error-publication":
        assert fired == [error]
    drained = harness.drain(monkeypatch)
    escaped, prematurely_closed = drained.done.is_set(), list(harness.closed)
    gate.release.set()
    configured.join()
    drained.join()
    assert configured.error is error and fired == [error] and gate.fired == 1
    assert owner.failures() == (error,)
    assert not escaped, "drain returned before configuration retirement/error publication"
    assert prematurely_closed == []
    assert drained.error is error and harness.closed == harness.children


def submit(owner, name, *, run=lambda *args: None, reject=lambda *args: None):
    owner.submit(
        "job",
        {"id": name},
        {"version": 1},
        create_pending=lambda: {"id": name},
        run=run,
        reject=reject,
    )


@pytest.mark.parametrize("operation", ["stop", "drain"])
@pytest.mark.parametrize("stage", ["fence-return", "cancel-entry", "error-publication"])
def test_cancellation_snapshot_is_counted_through_error_publication(
    harness, monkeypatch, operation, stage
):
    owner = harness.owner
    worker, gate = harness.gate(), harness.gate()
    error = RuntimeError("cancellation failed")
    harness.allowed.append(error)
    fired, rejected, ran = [], [], []

    def run(*args):
        owner.repository_for_worker()
        worker.pause()

    submit(owner, "running", run=run)
    assert worker.entered.wait(TIMEOUT)
    submit(
        owner,
        "queued",
        run=lambda *args: ran.append("provider"),
        reject=lambda record, reason: rejected.append((record["id"], reason)),
    )
    future = next(ticket.future for ticket in owner._tickets if ticket.pending["id"] == "queued")
    original_cancel, original_fence = future.cancel, owner._fence

    def fence():
        pending = original_fence()
        if threading.current_thread().name == "control" and stage == "fence-return":
            gate.pause()
        return pending

    def cancel():
        if threading.current_thread().name == "control":
            if stage == "cancel-entry":
                gate.pause()
            else:
                original_cancel()
            fired.append(error)
            raise error
        return original_cancel()

    def control():
        action = getattr(owner, operation)
        if stage == "error-publication":
            at_error_publication(owner, action, error, gate)
        else:
            action()

    monkeypatch.setattr(future, "cancel", cancel)
    monkeypatch.setattr(owner, "_fence", fence)
    controlled = harness.launch("control", control)
    assert gate.entered.wait(TIMEOUT)
    assert owner.failure() is None
    if stage == "error-publication":
        assert fired == [error] and future.cancelled()
    worker.release.set()
    # Quiesce actual work/finalizers before observing the control-call gap.
    owner.executor.submit(lambda: None).result(TIMEOUT)
    assert owner._admissions == owner._finalizers == 0
    drained = harness.drain(monkeypatch)
    escaped, prematurely_closed = drained.done.is_set(), list(harness.closed)
    gate.release.set()
    controlled.join()
    drained.join()
    assert controlled.error is (error if operation == "drain" else None)
    assert fired == [error] and gate.fired == 1
    assert owner.failures() == (error,)
    assert rejected == [("queued", "stopping")] and ran == []
    assert not escaped, "drain returned before cancellation/error publication"
    assert prematurely_closed == []
    assert drained.error is error and harness.closed == harness.children


@pytest.mark.parametrize("stage", ["retire-entry", "error-publication"])
def test_failed_generation_retirement_tail_keeps_admission_obligation(harness, monkeypatch, stage):
    owner = harness.owner
    owner.executor.submit(owner.repository_for_worker).result(TIMEOUT)
    gate = harness.gate()
    primary, retirement = RuntimeError("submission failed"), RuntimeError("retirement failed")
    harness.allowed.extend((primary, retirement))
    fired, rejected = [], []
    original_shutdown, original_retire = owner.executor.shutdown, owner._retire

    def fail_submit(*args, **kwargs):
        fired.append("submission")
        raise primary

    def shutdown(wait=True, *, cancel_futures=False):
        if not wait:
            fired.append("retirement")
            raise retirement
        return original_shutdown(wait=wait, cancel_futures=cancel_futures)

    def retire(generation):
        if stage == "retire-entry":
            gate.pause()
        return original_retire(generation)

    def operation():
        submit(owner, "failed", reject=lambda record, reason: rejected.append(reason))

    def schedule():
        if stage == "error-publication":
            at_error_publication(owner, operation, retirement, gate)
        else:
            operation()

    monkeypatch.setattr(owner.executor, "submit", fail_submit)
    monkeypatch.setattr(owner.executor, "shutdown", shutdown)
    monkeypatch.setattr(owner, "_retire", retire)
    submitted = harness.launch("submitter", schedule)
    assert gate.entered.wait(TIMEOUT)
    assert owner._generation.failed and owner._admissions == 1
    assert not owner._tickets and owner.failure() is None
    if stage == "error-publication":
        assert fired == ["submission", "retirement"]
    drained = harness.drain(monkeypatch)
    escaped, prematurely_closed = drained.done.is_set(), list(harness.closed)
    gate.release.set()
    submitted.join()
    drained.join()
    assert gate.fired == 1 and fired == ["submission", "retirement"]
    assert submitted.error is primary and drained.error is retirement
    assert not escaped and prematurely_closed == []
    assert rejected == ["submission"] and owner.failures() == (retirement,)


@pytest.mark.parametrize("operation", ["configure", "stop", "drain"])
def test_healthy_control_tail_waits_without_creating_an_error(harness, monkeypatch, operation):
    owner = harness.owner
    owner.executor.submit(owner.repository_for_worker).result(TIMEOUT)
    gate = harness.gate()
    method = "_retire" if operation == "configure" else "_fence"
    original = getattr(owner, method)

    def hold(*args):
        # _fence must first register and publish; _retire must already be owned.
        result = original(*args) if method == "_fence" else None
        if threading.current_thread().name == "healthy-control":
            gate.pause()
        return result if method == "_fence" else original(*args)

    def control():
        if operation == "configure":
            owner.reconfigure(workers=1, queue_capacity=5)
        else:
            getattr(owner, operation)()

    monkeypatch.setattr(owner, method, hold)
    controlled = harness.launch("healthy-control", control)
    assert gate.entered.wait(TIMEOUT)
    drained = harness.drain(monkeypatch)
    escaped, prematurely_closed = drained.done.is_set(), list(harness.closed)
    gate.release.set()
    controlled.join()
    drained.join()
    assert gate.fired == 1 and not escaped and prematurely_closed == []
    assert controlled.error is None and drained.error is None and owner.failures() == ()


def test_unchanged_healthy_configuration_creates_no_retirement_obligation(harness, monkeypatch):
    owner = harness.owner
    original, capacity = owner.executor, owner._capacity
    retired, saved = [], []
    monkeypatch.setattr(owner, "_retire", lambda *args: retired.append(True))

    def persist():
        saved.append(True)
        return "saved"

    assert owner.configure(workers=1, queue_capacity=4, persist=persist) == "saved"
    assert saved == [True] and retired == [] and harness.pools == [original]
    assert owner.executor is original and owner._capacity is capacity and owner._retirements == 0
    owner.stop()
    owner.drain()
    assert owner.failures() == () and owner._cancellations == 0


def test_drain_does_not_repeat_the_public_stop_stage(harness, monkeypatch):
    owner = harness.owner
    original_stop = owner.stop
    calls = []

    def stop():
        calls.append("stop")
        original_stop()

    monkeypatch.setattr(owner, "stop", stop)
    owner.stop()
    owner.drain()
    assert calls == ["stop"]
    assert owner._cancellations == 0 and owner.failures() == ()


def peer_locks(owner):
    acquired = []

    def inspect():
        for lock in (owner._lifecycle_lock, owner._configuration_lock):
            available = lock.acquire(blocking=False)
            acquired.append(available)
            if available:
                lock.release()

    call = Call("lock-observer", inspect)
    call.join()
    assert call.error is None
    return acquired


@pytest.mark.parametrize("operation", ["stop", "configure"])
def test_inline_control_does_not_wait_on_its_own_obligation(harness, operation):
    owner = harness.owner

    class InlineExecutor(ThreadPoolExecutor):
        def submit(self, function, *args, **kwargs):
            future = Future()
            future.set_result(function(*args, **kwargs))
            return future

    def factory(**kwargs):
        pool = InlineExecutor(**kwargs)
        harness.pools.append(pool)
        return pool

    owner._executor_factory = factory
    owner.reconfigure(workers=1, queue_capacity=5)
    old = owner.executor
    observed = []

    def run(*args):
        observed.append(peer_locks(owner))
        if operation == "stop":
            owner.stop()
        else:
            owner.reconfigure(workers=1, queue_capacity=6)
            assert not old._shutdown  # Still pinned by this native submit.
        assert owner._retirements == owner._cancellations == 0

    submitted = harness.launch("inline-submitter", lambda: submit(owner, "inline", run=run))
    submitted.join()
    assert submitted.error is None and observed == [[True, True]]
    assert owner._admissions == 0
    if operation == "configure":
        assert old._shutdown
    owner.drain()
    assert owner.failures() == ()


def test_retirement_and_reentrant_stop_callbacks_hold_no_control_lock(harness, monkeypatch):
    owner = harness.owner
    observed = []
    with owner._configuration_lock, owner._condition:
        assert peer_locks(owner) == [False, False]
    assert peer_locks(owner) == [True, True]
    original_shutdown = owner.executor.shutdown

    def shutdown(wait=True, *, cancel_futures=False):
        observed.append(peer_locks(owner))
        return original_shutdown(wait=wait, cancel_futures=cancel_futures)

    monkeypatch.setattr(owner.executor, "shutdown", shutdown)
    owner.reconfigure(workers=1, queue_capacity=5)
    worker = harness.gate()
    submit(owner, "running", run=lambda *args: worker.pause())
    assert worker.entered.wait(TIMEOUT)
    rejected = []

    def reject(record, reason):
        observed.append(peer_locks(owner))
        rejected.append(reason)
        owner.stop()  # Nested stop returns; only the outer drain waits.

    submit(owner, "queued", reject=reject)
    future = next(ticket.future for ticket in owner._tickets if ticket.pending["id"] == "queued")
    original_cancel = future.cancel

    def cancel():
        observed.append(peer_locks(owner))
        return original_cancel()

    monkeypatch.setattr(future, "cancel", cancel)
    stopped = harness.launch("stopper", owner.stop)
    stopped.join()
    assert stopped.error is None and owner._cancellations == 0
    assert rejected == ["stopping"]
    assert observed == [[True, True]] * 3  # Retirement, rejection, native cancel.
    worker.release.set()
    owner.drain()
    assert owner.failures() == ()


@pytest.mark.parametrize("entrant", ["stop", "drain"])
@pytest.mark.parametrize("outcome", ["healthy", "cancel-error", "join-error"])
def test_late_cancellation_of_prefence_ticket_is_rechecked_after_native_join(
    harness, monkeypatch, entrant, outcome
):
    owner = harness.owner
    worker, tail = harness.gate(), harness.gate()
    joining, joined, observed = (threading.Event() for _ in range(3))
    cancel_error, join_error = RuntimeError("late cancel failed"), RuntimeError("join failed")
    error = join_error if outcome == "join-error" else cancel_error
    if outcome != "healthy":
        harness.allowed.append(cancel_error)
    if outcome == "join-error":
        harness.allowed.append(join_error)
    native_cancels, join_events, faults, outcomes = [], [], [], []

    def counts():
        with owner._condition:
            return (owner._admissions, owner._finalizers, owner._retirements, owner._cancellations)

    def work(*args):
        owner.repository_for_worker()
        outcomes.append("started")
        worker.pause()
        outcomes.append("completed")

    submit(owner, "existing", run=work, reject=lambda *args: outcomes.append("rejected"))
    assert worker.entered.wait(TIMEOUT)
    ticket = next(iter(owner._tickets))
    assert ticket.started and not ticket.settled
    future = ticket.future
    assert future is not None and future.running()
    native_worker = next(iter(owner.executor._threads))
    original_join, original_cancel = native_worker.join, future.cancel
    original_wait = owner._condition.wait

    def native_join(*args, **kwargs):
        first = threading.current_thread().name == "first-drain"
        if first:
            assert counts() == (0, 0, 0, 0)
            join_events.append("entered")
            joining.set()
        result = original_join(*args, **kwargs)
        if first:
            assert not native_worker.is_alive()
            join_events.append("returned")
            joined.set()
            if outcome == "join-error":
                faults.append(join_error)
                raise join_error
        return result

    def cancel():
        result = original_cancel()
        native_cancels.append((threading.current_thread().name, result))
        if threading.current_thread().name == "late-control":
            assert result is False and future.running()
            if outcome != "healthy":
                faults.append(cancel_error)
                raise cancel_error
            tail.pause()
        return result

    def condition_wait(timeout=None):
        if threading.current_thread().name == "first-drain" and joined.is_set():
            observed.set()
        return original_wait(timeout)

    def late_control():
        action = getattr(owner, entrant)
        if outcome == "healthy":
            action()
        else:
            at_error_publication(owner, action, cancel_error, tail)

    monkeypatch.setattr(native_worker, "join", native_join)
    monkeypatch.setattr(future, "cancel", cancel)
    monkeypatch.setattr(owner._condition, "wait", condition_wait)
    first = harness.launch("first-drain", owner.drain, observed)
    assert joining.wait(TIMEOUT)
    # Actual native join entry proves the first all-zero census already passed.
    # The late control targets this same ticket, not a post-fence submission.
    assert ticket in owner._tickets and ticket.started and not ticket.settled
    late = harness.launch("late-control", late_control)
    assert tail.entered.wait(TIMEOUT)
    assert counts() == (0, 0, 0, 1) and owner.failure() is None
    assert ticket in owner._tickets
    worker.release.set()
    assert observed.wait(TIMEOUT) and joined.is_set()
    escaped, early_closes = first.done.is_set(), list(harness.closed)
    assert counts() == (0, 0, 0, 1)
    assert owner.failure() is (join_error if outcome == "join-error" else None)
    tail.release.set()
    first.join()
    late.join()
    assert join_events == ["entered", "returned"] and tail.fired == 1
    assert native_cancels == [("first-drain", False), ("late-control", False)]
    assert outcomes == ["started", "completed"]
    assert counts() == (0, 0, 0, 0) and not owner._tickets and not owner._futures
    expected_failures = {
        "healthy": (),
        "cancel-error": (cancel_error,),
        "join-error": (join_error, cancel_error),
    }[outcome]
    expected_faults = {
        "healthy": [],
        "cancel-error": [cancel_error],
        "join-error": [cancel_error, join_error],
    }[outcome]
    assert owner.failures() == expected_failures and faults == expected_faults
    assert late.error is (error if entrant == "drain" and outcome != "healthy" else None)
    # A failed join still owes completion accounting, but cannot authorize closes.
    if outcome == "healthy":
        owner.drain()
    else:
        with pytest.raises(RuntimeError) as caught:
            owner.drain()
        assert caught.value is error
    assert harness.children == harness.closed and len(harness.closed) == 1
    assert not any(t.is_alive() for p in harness.pools for t in p._threads)
    permits = 0
    while owner._capacity.acquire(blocking=False):
        permits += 1
    for _ in range(permits):
        owner._capacity.release()
    assert permits == 4
    assert not escaped, (
        "drain returned while a late cancellation of its original ticket was pending"
    )
    assert early_closes == []
    assert first.error is (error if outcome != "healthy" else None)
