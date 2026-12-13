"""Read-only dashboard endpoint, independent of the controller factory."""

from collections.abc import Callable
from typing import Any

from fastapi import APIRouter

from .dashboard_read import _dashboard_snapshot
from .repository_ports import DashboardReader


def dashboard_router(
    repository: DashboardReader, *, heartbeat_timeout_seconds: Callable[[], int]
) -> APIRouter:
    router = APIRouter()

    @router.get("/api/v1/dashboard")
    def dashboard() -> dict[str, Any]:
        return _dashboard_snapshot(
            repository, heartbeat_timeout_seconds=heartbeat_timeout_seconds()
        )

    return router
