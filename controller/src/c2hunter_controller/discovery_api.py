"""Analyst-initiated manual review; separate from candidate lifecycle APIs."""

from threading import BoundedSemaphore
from typing import Literal, NotRequired, TypedDict

from fastapi import APIRouter, Depends, Query, Request, Response

from ._discovery_document import ReviewPage
from ._discovery_storage import ReviewError
from .api_errors import ApiError
from .c2_discovery_queue import manual_review
from .config import Settings

_PATH = "/api/v1/analysis-jobs/{job_id}/discovery-queue"
_FAILURES = {
    "NOT_FOUND": (404, "Review or source not found"),
    "CONFLICT": (409, "Review source changed or a review was already published"),
    "INVALID": (409, "Review or source is not eligible"),
    "UNAVAILABLE": (503, "Local review unavailable"),
    "LIMIT": (413, "Review exceeds the allowed budget"),
}


class ReviewErrorDetail(TypedDict):
    code: str
    message: str
    details: NotRequired[list[dict[str, object]] | None]
    request_id: NotRequired[str]
    outcome: NotRequired[Literal["unknown"]]


class ReviewFailure(TypedDict):
    # controller_http nests the ID; the account boundary puts it beside the error.
    error: ReviewErrorDetail
    request_id: NotRequired[str]


async def _check_request(request: Request) -> None:
    # The only client-controlled option is a single page on reads. No JSON decoder.
    query = request.query_params.multi_items()
    if query and (request.method != "GET" or len(query) != 1 or query[0][0] != "page"):
        raise ApiError(422, "REVIEW_REQUEST", "Invalid review query")
    async for chunk in request.stream():
        if chunk:
            raise ApiError(422, "REVIEW_REQUEST", "Review requests must have an empty body")


def discovery_router(repo: object, config: Settings) -> APIRouter:
    router = APIRouter(
        dependencies=[Depends(_check_request)],
        responses={
            "4XX": {"model": ReviewFailure, "description": "Access, source or request error"},
            422: {"model": ReviewFailure, "description": "Invalid review request"},
            503: {"model": ReviewFailure, "description": "Busy or unavailable"},
        },
    )
    slot = BoundedSemaphore(1)

    def serve(job_id: str, create: bool, page: int) -> Response:
        if not slot.acquire(blocking=False):
            raise ApiError(503, "REVIEW_BUSY", "Local review busy")
        try:
            result = manual_review(repo, job_id, config=config, create=create, page=page)
            data = result.model_dump_json().encode()
            if len(data) > 65536:
                raise ReviewError("LIMIT")
            return Response(
                data, media_type="application/json", headers={"Cache-Control": "no-store"}
            )
        except ReviewError as exc:
            status, message = _FAILURES[exc.code]
            raise ApiError(status, f"REVIEW_{exc.code}", message) from None
        finally:
            slot.release()

    @router.get(_PATH, response_model=ReviewPage)
    def read_discovery_queue(job_id: str, page: int = Query(1, ge=1, le=13)) -> Response:
        return serve(job_id, False, page)

    @router.post(_PATH, response_model=ReviewPage)
    def create_discovery_queue(job_id: str) -> Response:
        return serve(job_id, True, 1)

    return router
