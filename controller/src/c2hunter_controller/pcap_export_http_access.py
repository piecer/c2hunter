"""Owner checks for durable PCAP lifecycles and pre-queue artifacts."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from fastapi import Request

from .api_errors import ApiError
from .pcap_export_queue import ExportQueueStorageError, PcapExportQueue
from .pcap_export_service import adapt_sync_export, public_job
from .repositories import ArtifactStorageError


class MetadataReader(Protocol):
    def get_export_metadata(self, export_id: str) -> dict[str, Any] | None: ...


def not_found() -> ApiError:
    return ApiError(404, "PCAP_EXPORT_NOT_FOUND", "PCAP export를 찾을 수 없습니다")


def storage_error() -> ApiError:
    return ApiError(
        503, "PCAP_EXPORT_STORAGE_ERROR", "PCAP export storage is temporarily unavailable"
    )


@dataclass(frozen=True)
class ExportAccess:
    repo: MetadataReader
    queue: PcapExportQueue
    request_actor: Callable[[Request], str]
    owner_visible: Callable[[dict[str, Any], Request], bool]

    def lifecycle(self, export_id: str) -> dict[str, Any] | None:
        try:
            return self.queue.get(export_id)
        except (ArtifactStorageError, ExportQueueStorageError) as exc:
            raise storage_error() from exc

    def require_owner(self, lifecycle: dict[str, Any], request: Request) -> None:
        if lifecycle.get("principal_scope") != self.request_actor(request):
            raise not_found()

    def metadata(self, export_id: str, request: Request) -> dict[str, Any]:
        try:
            metadata = self.repo.get_export_metadata(export_id)
        except ArtifactStorageError as exc:
            raise storage_error() from exc
        if metadata is None or not self.owner_visible(metadata, request):
            raise not_found()
        return metadata

    def status(self, export_id: str, request: Request) -> dict[str, Any]:
        lifecycle = self.lifecycle(export_id)
        if lifecycle is not None:
            self.require_owner(lifecycle, request)
            return public_job(lifecycle)
        return public_job(adapt_sync_export(self.metadata(export_id, request)))

    def cancel(
        self,
        export_id: str,
        request: Request,
        reason: str | None,
        finish_export: Callable[[str], None],
    ) -> tuple[int, dict[str, Any]]:
        # Cancellation maps queue errors only, unlike status and download reads.
        try:
            visible = self.queue.get(export_id)
        except ExportQueueStorageError as exc:
            raise storage_error() from exc
        if visible is None:
            legacy = self.metadata(export_id, request)
            return _already_finished(legacy["status"])
        self.require_owner(visible, request)
        try:
            current = self.queue.cancel(export_id, reason=reason)
        except KeyError as exc:
            raise not_found() from exc
        except ExportQueueStorageError as exc:
            raise storage_error() from exc
        finish_export(export_id)
        if current["status"] in {"COMPLETED", "FAILED"}:
            return _already_finished(current["status"])
        cancelled = current["status"] == "CANCELLED"
        return (200 if cancelled else 202), {
            "cancelled": cancelled,
            "cancellation_requested": True,
            "status": current["status"],
        }


def _already_finished(status: str) -> tuple[int, dict[str, Any]]:
    return 409, {"cancelled": False, "reason": "already_finished", "status": status}
