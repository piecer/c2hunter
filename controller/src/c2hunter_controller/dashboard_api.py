"""Read-only dashboard endpoint, independent of the controller factory."""

from collections.abc import Callable
from contextlib import AbstractContextManager, nullcontext
from typing import Any

from fastapi import APIRouter

from .dashboard_lane import DashboardLane
from .dashboard_read import _dashboard_snapshot
from .repository_ports import DashboardReader


def _session(
    repository: DashboardReader, lane: DashboardLane | None
) -> AbstractContextManager[DashboardReader]:
    return lane.session() if lane is not None else nullcontext(repository)


def dashboard_router(
    repository: DashboardReader,
    *,
    heartbeat_timeout_seconds: Callable[[], int],
    lane: DashboardLane | None = None,
) -> APIRouter:
    router = APIRouter()

    @router.get("/api/v1/dashboard")
    def dashboard() -> dict[str, Any]:
        with _session(repository, lane) as reader:
            return _dashboard_snapshot(
                reader, heartbeat_timeout_seconds=heartbeat_timeout_seconds()
            )

    return router
