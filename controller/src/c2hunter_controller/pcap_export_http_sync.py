"""HTTP-owned synchronous export replay, publication and compensation."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from time import perf_counter, sleep
from typing import Any

from fastapi import Response

from .api_errors import ApiError
from .pcap_export_queue import ExportQueueStorageError, PcapExportQueue
from .pcap_export_service import PcapExportExecutor, public_job
from .schemas import PcapExportCreate

logger = logging.getLogger("c2hunter_controller.app")

PCAP_EXPORT_STAGES = ("source_read", "hash", "frame", "decode", "filter", "write", "save")


def _complete(queue: PcapExportQueue, stored: dict[str, Any], result: dict[str, Any]) -> None:
    try:
        completed = queue.complete(
            str(stored["id"]),
            attempt=1,
            lease_token=str(stored["lease_token"]),
            artifact=result,
        )
        if completed:
            return
        completion_winner = queue.get(str(stored["id"]))
    except ExportQueueStorageError as exc:
        raise ApiError(
            503,
            "PCAP_EXPORT_STORAGE_ERROR",
            "PCAP export completion is temporarily unavailable",
        ) from exc
    if completion_winner is not None and completion_winner.get("status") == "CANCELLED":
        raise ApiError(409, "PCAP_EXPORT_CANCELLED", "PCAP export was cancelled")
    raise ApiError(503, "PCAP_EXPORT_STORAGE_ERROR", "PCAP export completion failed")


def _fail(
    queue: PcapExportQueue,
    stored: dict[str, Any],
    result: dict[str, Any] | None,
    primary: ApiError | None,
) -> None:
    try:
        queue.retry_or_fail(
            str(stored["id"]),
            attempt=1,
            lease_token=str(stored["lease_token"]),
            transient=False,
            error_code=primary.code if primary is not None else "PCAP_EXPORT_FAILED",
            error=primary.message if primary is not None else "PCAP export failed",
        )
    except Exception:
        logger.error("Synchronous PCAP lifecycle terminalization failed", exc_info=True)
    if result is not None:
        try:
            queue.compensate_artifact(
                str(stored["id"]),
                attempt=1,
                lease_token=str(stored["lease_token"]),
                artifact=result,
            )
        except Exception:
            logger.error("Synchronous PCAP artifact compensation failed", exc_info=True)


@dataclass(frozen=True)
class SyncExecution:
    executor: PcapExportExecutor
    finish_export: Callable[[str], None]
    increment_bytes: Callable[[str, int], None]
    increment_packets: Callable[[str, int], None]
    observe_stage: Callable[[str, float], None]

    def await_sync(
        self, queue: PcapExportQueue, existing: dict[str, Any], response: Response
    ) -> dict[str, Any]:
        current = existing
        for _ in range(3000):
            if current.get("status") not in {"QUEUED", "RUNNING"}:
                self.finish_export(str(current["id"]))
                response.status_code = 201
                return public_job(current)
            sleep(0.01)
            refreshed = queue.get(str(current["id"]))
            if refreshed is None:
                break
            current = refreshed
        raise ApiError(503, "PCAP_EXPORT_STORAGE_ERROR", "PCAP export replay unavailable")

    def _record_volume(self, result: dict[str, Any]) -> None:
        packet_counts = {
            "scanned": int(result["scanned_packet_count"]),
            "matched": int(result["matched_packet_count"]),
            "exported": int(result["exported_packet_count"]),
            "omitted": int(result["omitted_packet_count"]),
        }
        byte_counts = {
            "source": int(result["scanned_source_bytes"]),
            "output": int(result["size_bytes"]),
        }
        for kind, count in packet_counts.items():
            self.increment_packets(kind, count)
        for kind, count in byte_counts.items():
            self.increment_bytes(kind, count)

    def execute(
        self,
        queue: PcapExportQueue,
        payload: PcapExportCreate,
        stored: dict[str, Any],
        snapshot: dict[str, Any],
        principal_scope: str,
    ) -> dict[str, Any]:
        stage_seconds: dict[str, float] = {}
        started = perf_counter()
        result: dict[str, Any] | None = None
        try:
            snapshot.update(
                _principal_scope=principal_scope,
                attempt=1,
                lease_token=str(stored["lease_token"]),
            )
            result = self.executor.execute(
                payload,
                stage_seconds,
                export_id=str(stored["id"]),
                source_snapshot=snapshot,
            )
            _complete(queue, stored, result)
            self._record_volume(result)
            return result
        except ApiError as primary:
            _fail(queue, stored, result, primary)
            raise
        except Exception:
            _fail(queue, stored, result, None)
            raise
        finally:
            stage_seconds["total"] = perf_counter() - started
            for stage in (*PCAP_EXPORT_STAGES, "total"):
                if stage in stage_seconds:
                    self.observe_stage(stage, stage_seconds[stage])
            self.finish_export(str(stored["id"]))
