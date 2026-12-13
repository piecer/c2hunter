"""Global PCAP export routes, mounted in their original registration order."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from threading import BoundedSemaphore
from typing import Annotated, Any, Protocol

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse, Response

from .config import Settings
from .pcap_export_http_access import ExportAccess, MetadataReader
from .pcap_export_http_create import ExportSourceReader, create_export
from .pcap_export_http_download import ContentReader, download_export
from .pcap_export_http_sync import SyncExecution
from .pcap_export_queue import PcapExportQueue
from .pcap_export_service import PcapExportExecutor
from .schemas import PcapExportCancel, PcapExportCreate, PcapExportJobResponse, PcapExportResponse


class PcapExportReader(ExportSourceReader, MetadataReader, ContentReader, Protocol): ...


def pcap_exports_router(
    *,
    config: Settings,
    clock: Callable[[], datetime],
    export_owner_visible: Callable[[dict[str, Any], Request], bool],
    finish_export: Callable[[str], None],
    increment_pcap_export_bytes: Callable[[str, int], None],
    increment_pcap_export_packets: Callable[[str, int], None],
    observe_pcap_export_stage: Callable[[str, float], None],
    pcap_export_executor: PcapExportExecutor,
    pcap_export_queue: PcapExportQueue,
    pcap_export_slots: BoundedSemaphore,
    repo: PcapExportReader,
    request_actor: Callable[[Request], str],
) -> APIRouter:
    router = APIRouter()
    access = ExportAccess(repo, pcap_export_queue, request_actor, export_owner_visible)
    sync = SyncExecution(
        executor=pcap_export_executor,
        finish_export=finish_export,
        increment_bytes=increment_pcap_export_bytes,
        increment_packets=increment_pcap_export_packets,
        observe_stage=observe_pcap_export_stage,
    )

    @router.post(
        "/api/v1/pcap-exports",
        status_code=201,
        response_model=PcapExportResponse | PcapExportJobResponse,
    )
    def create_pcap_export(
        payload: PcapExportCreate,
        request: Request,
        response: Response,
        idempotency_header: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    ) -> dict[str, Any]:
        return create_export(
            repo,
            config,
            pcap_export_queue,
            payload,
            response,
            idempotency_header=idempotency_header,
            actor=lambda: request_actor(request),
            clock=clock,
            slots=pcap_export_slots,
            sync=sync,
        )

    @router.get(
        "/api/v1/pcap-exports/{export_id}",
        response_model=PcapExportResponse | PcapExportJobResponse,
    )
    def get_pcap_export(export_id: str, request: Request) -> dict[str, Any]:
        return access.status(export_id, request)

    @router.post("/api/v1/pcap-exports/{export_id}/cancel")
    def cancel_pcap_export(export_id: str, payload: PcapExportCancel, request: Request) -> Response:
        status, body = access.cancel(export_id, request, payload.reason, finish_export)
        return JSONResponse(status_code=status, content=body)

    @router.get("/api/v1/pcap-exports/{export_id}/download")
    def download_pcap_export(export_id: str, request: Request) -> Response:
        return download_export(access, repo, config, export_id, request)

    return router
