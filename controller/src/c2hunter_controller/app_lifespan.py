"""Fixed controller lifetime owners; domain construction remains in the app.

This module does not replay framework hooks or close borrowed dependencies.
Application wiring is deliberately separate from these ownership operations.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from fastapi import FastAPI

    from .ai_investigation_worker import InvestigationSupervisor
    from .auth_http_audit import HttpAuditWorker
    from .auth_retention import AuditRetention, AuditRetentionLifecycle
    from .candidate_enrichment_runtime import CandidateEnrichmentRuntime
    from .dashboard_lane import DashboardLane
    from .historical_baseline_api import BaselineTransport
    from .integrations import SerializedRequestGate
    from .local_ai_runtime import LocalAIRuntime
    from .local_analysis_runtime import LocalAnalysisRuntime

logger = logging.getLogger(__name__)


def _report_cleanup_failure() -> None:
    try:
        logger.error("Controller cleanup failed; original failure and owners retained")
    except BaseException:  # noqa: S110 -- logging must not replace the primary failure
        pass  # Diagnostics cannot mask the exception already being propagated.


async def _finish_owned(cleanup: Awaitable[None]) -> None:
    """Shield one owned teardown, not an arbitrary framework context exit."""
    future = asyncio.ensure_future(cleanup)
    try:
        await asyncio.shield(future)
    except asyncio.CancelledError:
        while not future.done():
            try:
                await asyncio.shield(future)
            except asyncio.CancelledError:
                pass
            except BaseException:
                break
        if not future.cancelled() and future.exception() is not None:
            _report_cleanup_failure()
        raise


class ResultConsumerRuntime:
    """Own the result thread and ordered release of its enrichment resources."""

    def __init__(
        self,
        *,
        consume_once: Callable[[], None],
        enrichment: CandidateEnrichmentRuntime,
        request_gate: SerializedRequestGate,
        enabled: bool,
    ) -> None:
        self.consume_once = consume_once
        self.enrichment = enrichment
        self.request_gate = request_gate
        self.enabled = enabled
        self.stop_requested = threading.Event()
        self.consumer_thread: threading.Thread | None = None
        self._lifecycle_lock = threading.Lock()
        self._stop_lock = threading.Lock()
        self._stopping = False
        self._drained = False

    def _consume(self) -> None:
        while not self.stop_requested.is_set():
            try:
                self.consume_once()
            except Exception:
                self.stop_requested.wait(1)

    def start(self) -> None:
        if not self.enabled:
            return
        with self._lifecycle_lock:
            if self._stopping or self.consumer_thread is not None:
                raise RuntimeError("result consumer cannot be restarted")
            self.consumer_thread = threading.Thread(target=self._consume, daemon=True)
            self.consumer_thread.start()

    def stop(self) -> None:
        with self._stop_lock:
            if self._drained:
                return
            with self._lifecycle_lock:
                self._stopping = True
            self.enrichment.stop()
            self.request_gate.cancel()
            self.stop_requested.set()
            thread = self.consumer_thread
            if thread is not None:
                try:
                    thread.join()
                except RuntimeError:
                    # A failed native start may be unstarted OR still in bootstrap.
                    # Only proved absence permits pool cleanup; retain uncertainty.
                    if thread in threading.enumerate() or thread.ident is not None:
                        raise
            self.enrichment.drain()
            self._drained = True


class InvestigationLifecycle:
    """Publish the supervisor's actual bounded drain, never close its borrower."""

    def __init__(
        self,
        runtime: InvestigationSupervisor,
        *,
        publish_drained: Callable[[bool], None],
    ) -> None:
        self.runtime = runtime
        self.publish_drained = publish_drained
        self.drained = True
        self.cleanup_error: BaseException | None = None
        self._admission = threading.Lock()
        self._start_attempted = False

    def _publish(self, drained: bool) -> None:
        self.drained = drained
        self.publish_drained(drained)

    async def start(self) -> None:
        with self._admission:
            if self._start_attempted:
                raise RuntimeError("investigation lifecycle cannot be restarted")
            self._start_attempted = True
        self._publish(False)
        try:
            self.runtime.start()
        except BaseException:
            try:
                if self.runtime.owns_thread:
                    await self.stop()
                else:
                    self._publish(True)
            except BaseException:
                _report_cleanup_failure()
            raise

    async def stop(self) -> None:
        with self._admission:
            self._start_attempted = True
        await _finish_owned(self._close())

    async def _close(self) -> None:
        try:
            self._publish(await asyncio.to_thread(self.runtime.close, 2.0))
            if not self.drained:
                logger.error("Investigation shutdown retains unresolved worker ownership")
        except BaseException as error:
            self.cleanup_error = error
            raise
        else:
            self.cleanup_error = None


@dataclass
class _LifespanEntry:
    investigation_started: bool = False
    retention_owner: AuditRetention | None = None
    audit_lease: object | None = None
    dashboard_lease: object | None = None


class ControllerLifecycle:
    """Compose specific owners in dependency order, not registration order."""

    def __init__(
        self,
        *,
        results: ResultConsumerRuntime,
        baseline: BaselineTransport,
        http_audit: HttpAuditWorker | None = None,
        dashboard: DashboardLane | None = None,
        retention: AuditRetentionLifecycle | None = None,
        local_ai: LocalAIRuntime | None = None,
        investigation: InvestigationLifecycle | None = None,
        local_analysis: LocalAnalysisRuntime | None = None,
    ) -> None:
        self.results = results
        self.http_audit = http_audit
        self.dashboard = dashboard
        self.baseline = baseline
        self.retention = retention
        self.local_ai = local_ai
        self.investigation = investigation
        self.local_analysis = local_analysis
        self.cleanup_error: BaseException | None = None
        self._single_use = (
            results.enabled
            or local_ai is not None
            or investigation is not None
            or local_analysis is not None
        )
        self._admission = threading.Lock()
        self._claimed = False

    @asynccontextmanager
    async def lifespan(self) -> AsyncIterator[None]:
        # Terminal worker owners are not restartable. Reject before acquiring
        # cleanup authority, so a second context cannot revoke the healthy first.
        with self._admission:
            if self._single_use and self._claimed:
                raise RuntimeError("controller runtime cannot be restarted")
            self._claimed = True
        # Acquire before startup borrows the pool. A rejected acquisition
        # has no cleanup authority over a draining generation.
        entry = _LifespanEntry(audit_lease=self._activate_http_audit())
        try:
            self._activate_dashboard(entry)
            if self.local_ai is not None:
                await self.local_ai.start()
            if self.investigation is not None:
                await self.investigation.start()
                entry.investigation_started = True
            if self.local_analysis is not None:
                await self.local_analysis.start()
            self.results.start()
            if self.retention is not None:
                entry.retention_owner = await self.retention.start()
            yield
        except BaseException:
            try:
                await _finish_owned(self._stop(entry))
            except BaseException:
                _report_cleanup_failure()
            raise
        else:
            await _finish_owned(self._stop(entry))

    async def stop(self) -> None:
        """Stop in dependency order; a failed phase retains all later owners.

        No dependency is assumed quiescent after an ordinary cleanup failure.
        The original error escapes; callers may explicitly retry with the same
        reachable owners. ``cleanup_error`` retains a secondary error even when
        startup/body/cancellation remains primary; a successful retry clears it.
        No borrowed storage/provider is disposed here.
        """
        with self._admission:
            self._claimed = True
        await _finish_owned(self._stop())

    async def _stop(self, entry: _LifespanEntry | None = None) -> None:
        try:
            await self._stop_owners(entry)
        except BaseException as error:
            self.cleanup_error = error
            raise
        else:
            self.cleanup_error = None

    async def _stop_owners(self, entry: _LifespanEntry | None) -> None:
        if entry is not None and entry.retention_owner is not None:
            await entry.retention_owner.stop()
        elif entry is None and self.retention is not None:
            await self.retention.stop()
        if self.local_ai is not None:
            await self.local_ai.stop()
        if self.investigation is not None and (entry is None or entry.investigation_started):
            await self.investigation.stop()
        await self.baseline.shutdown()
        if self.local_analysis is not None:
            await self.local_analysis.stop()
        await asyncio.to_thread(self._stop_storage_users, entry)

    def _activate_http_audit(self) -> object | None:
        if self.http_audit is not None:
            return self.http_audit.activate()
        return None

    def _activate_dashboard(self, entry: _LifespanEntry) -> None:
        if self.dashboard is not None:
            entry.dashboard_lease = self.dashboard.activate()

    def _stop_dashboard(self, entry: _LifespanEntry | None) -> None:
        if self.dashboard is None:
            return
        if entry is None:
            self.dashboard.stop()
        elif entry.dashboard_lease is not None:
            self.dashboard.stop(entry.dashboard_lease)

    def _stop_storage_users(self, entry: _LifespanEntry | None) -> None:
        self.results.stop()
        self._stop_dashboard(entry)
        if self.http_audit is not None:
            self.http_audit.stop(entry.audit_lease if entry is not None else None)


@asynccontextmanager
async def controller_lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Install at FastAPI construction, before it composes included routers.

    Only the owner's teardown runs in a protected task. Framework/third-party
    context entry and exit stay in their original calling task.
    """
    owner = cast(ControllerLifecycle, app.state.lifecycle)
    async with owner.lifespan():
        yield
