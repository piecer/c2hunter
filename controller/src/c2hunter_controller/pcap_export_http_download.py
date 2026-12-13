"""Authorize PCAP downloads and validate both the source and the staged bytes."""

from __future__ import annotations

import hashlib
import hmac
import logging
import tempfile
from collections.abc import Iterator
from contextlib import AbstractContextManager
from typing import Any, Protocol

from fastapi import Request
from fastapi.responses import Response, StreamingResponse

from .api_errors import ApiError
from .capture_sink import staged_capture_readback
from .config import Settings
from .pcap_export_http_access import ExportAccess, not_found, storage_error
from .repositories import ArtifactMissingError, ArtifactStorageError

logger = logging.getLogger("c2hunter_controller.app")


class ContentReader(Protocol):
    def get_export(self, export_id: str) -> tuple[dict[str, Any], bytes] | None: ...
    def open_export_stream(
        self, export_id: str
    ) -> tuple[dict[str, Any], AbstractContextManager[Iterator[bytes]]] | None: ...


def _integrity_error() -> ApiError:
    return ApiError(
        409, "PCAP_EXPORT_INTEGRITY_ERROR", "PCAP export artifact integrity validation failed"
    )


def _staging_error() -> ApiError:
    return ApiError(
        503, "PCAP_EXPORT_STORAGE_ERROR", "PCAP export download staging is temporarily unavailable"
    )


def _require_ready(lifecycle: dict[str, Any]) -> None:
    status = str(lifecycle["status"])
    if status in {"QUEUED", "RUNNING"}:
        raise ApiError(409, "PCAP_EXPORT_NOT_READY", "PCAP export is not ready", {"status": status})
    if status == "CANCELLED":
        raise ApiError(409, "PCAP_EXPORT_CANCELLED", "PCAP export was cancelled")
    raise ApiError(
        409,
        str(lifecycle.get("error_code") or "PCAP_EXPORT_FAILED"),
        str(lifecycle.get("error") or "PCAP export failed"),
    )


def download_export(
    access: ExportAccess, repo: ContentReader, config: Settings, export_id: str, request: Request
) -> Response:
    lifecycle = access.lifecycle(export_id)
    if lifecycle is not None:
        pending = lifecycle["status"] != "COMPLETED"
        access.require_owner(lifecycle, request)
        if pending:
            _require_ready(lifecycle)
    metadata = access.metadata(export_id, request)
    if config.pcap_artifact_io == "legacy":
        return _legacy_download(repo, export_id)
    if metadata["status"] != "COMPLETED":
        raise ApiError(409, "PCAP_NOT_AVAILABLE", "PCAP export가 사용 가능하지 않습니다")
    staged = _stage_download(repo, config, export_id, metadata)
    return _stream_response(staged, export_id, metadata)


def _legacy_download(repo: ContentReader, export_id: str) -> Response:
    stored = repo.get_export(export_id)
    if stored is None:
        raise not_found()
    metadata, content = stored
    if metadata["status"] != "COMPLETED":
        raise ApiError(409, "PCAP_NOT_AVAILABLE", "PCAP export가 사용 가능하지 않습니다")
    expected_size = metadata.get("size_bytes")
    expected_digest = metadata.get("sha256")
    if (expected_size is not None and len(content) != expected_size) or (
        expected_digest is not None
        and not hmac.compare_digest(hashlib.sha256(content).hexdigest(), expected_digest)
    ):
        raise _integrity_error()
    filename = metadata.get("filename", f"c2hunter-{export_id}.pcap")
    return Response(
        content,
        media_type=(
            "application/x-pcapng"
            if metadata.get("capture_format") == "PCAPNG"
            else "application/vnd.tcpdump.pcap"
        ),
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def close_spool_quietly(file: tempfile.SpooledTemporaryFile[bytes]) -> None:
    try:
        file.close()
    except Exception:
        logger.debug("PCAP download spool close failed", exc_info=True)


def _copy_source(
    stream: AbstractContextManager[Iterator[bytes]],
    spool: tempfile.SpooledTemporaryFile[bytes],
    metadata: dict[str, Any],
) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with stream as chunks:
        for chunk in chunks:
            if type(chunk) is not bytes:
                raise ArtifactStorageError("artifact reader returned a non-bytes chunk")
            if not chunk:
                continue
            written = spool.write(chunk)
            if written != len(chunk):
                raise ArtifactStorageError("artifact download spool short write")
            digest.update(chunk)
            size += len(chunk)
    expected_size = int(metadata.get("size_bytes", -1))
    expected_digest = str(metadata.get("sha256", ""))
    if size != expected_size or not hmac.compare_digest(digest.hexdigest(), expected_digest):
        raise _integrity_error()
    return expected_size, expected_digest


def _verify_staged(
    spool: tempfile.SpooledTemporaryFile[bytes], expected_size: int, expected_digest: str
) -> None:
    staged_digest = hashlib.sha256()
    staged_size = 0
    while True:
        read_limit = min(1024 * 1024, expected_size - staged_size + 1)
        if read_limit <= 0:
            read_limit = 1
        staged_chunk = spool.read(read_limit)
        if type(staged_chunk) is not bytes:
            raise ArtifactStorageError("artifact download spool returned non-bytes data")
        if not staged_chunk:
            break
        staged_size += len(staged_chunk)
        staged_digest.update(staged_chunk)
        if staged_size > expected_size:
            break
    if staged_size != expected_size or not hmac.compare_digest(
        staged_digest.hexdigest(), expected_digest
    ):
        raise _integrity_error()


def _stage_download(
    repo: ContentReader, config: Settings, export_id: str, metadata: dict[str, Any]
) -> tempfile.SpooledTemporaryFile[bytes]:
    spool = None
    try:
        opened = repo.open_export_stream(export_id)
        if opened is None:
            raise ArtifactMissingError(f"artifact content is missing: {export_id}")
        _, stream = opened
        spool = tempfile.SpooledTemporaryFile(
            max_size=config.pcap_download_spool_max_memory_bytes,
            mode="w+b",
            dir=config.pcap_download_spool_directory,
        )
        expected_size, expected_digest = _copy_source(stream, spool, metadata)
        with staged_capture_readback(spool) as staged:
            _verify_staged(staged, expected_size, expected_digest)
    except Exception as exc:
        if spool is not None:
            close_spool_quietly(spool)
        if isinstance(exc, ApiError):
            raise
        if isinstance(exc, ArtifactMissingError):
            raise _integrity_error() from exc
        if isinstance(exc, ArtifactStorageError):
            raise storage_error() from exc
        raise _staging_error() from exc
    if spool is None:
        raise _staging_error()
    return spool


def _stream_response(
    staged: tempfile.SpooledTemporaryFile[bytes], export_id: str, metadata: dict[str, Any]
) -> StreamingResponse:
    def response_chunks() -> Iterator[bytes]:
        try:
            while chunk := staged.read(1024 * 1024):
                yield bytes(chunk)
        finally:
            close_spool_quietly(staged)

    extension = "pcapng" if metadata.get("capture_format") == "PCAPNG" else "pcap"
    raw_filename = str(metadata.get("filename", f"c2hunter-{export_id}.{extension}"))
    filename = "".join(
        character for character in raw_filename if character.isalnum() or character in "-_."
    )[:180]
    if not filename:
        filename = f"c2hunter-{export_id}.{extension}"
    media_type = (
        "application/x-pcapng"
        if metadata.get("capture_format") == "PCAPNG"
        else "application/vnd.tcpdump.pcap"
    )
    return StreamingResponse(
        response_chunks(),
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(metadata["size_bytes"]),
            "X-Content-Type-Options": "nosniff",
        },
    )
