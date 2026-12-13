from collections.abc import Callable

from fastapi import APIRouter
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, generate_latest


def operations_router(
    probe: Callable[[], dict[str, bool]],
    registry: CollectorRegistry,
) -> APIRouter:
    """Build health, readiness, and metrics routes."""
    router = APIRouter(tags=["operations"])

    @router.get("/api/v1/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @router.get("/api/v1/ready")
    def ready() -> JSONResponse:
        dependencies = probe()
        is_ready = all(dependencies.values())
        return JSONResponse(
            status_code=200 if is_ready else 503,
            content={
                "status": "ready" if is_ready else "not_ready",
                "dependencies": dependencies,
            },
        )

    @router.get("/api/v1/metrics")
    def metrics() -> Response:
        return Response(generate_latest(registry), media_type=CONTENT_TYPE_LATEST)

    return router
