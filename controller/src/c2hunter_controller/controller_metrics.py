"""Per-application metric registration and failure-isolated observation."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import FastAPI
from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram

from .pcap_export_metrics import PcapExportMetrics
from .pcap_export_service import PcapExportExecutor
from .pcap_offset_index_metrics import PcapOffsetIndexMetrics

logger = logging.getLogger("c2hunter_controller.app")


@dataclass(frozen=True, slots=True)
class ControllerMetrics:
    requests: Counter
    latency: Histogram
    offset_index: PcapOffsetIndexMetrics
    ai_latency: Histogram
    ai_depth: Gauge
    ai_failures: Counter
    ai_feedback: Counter
    safe_ai: Callable[[Callable[[], None]], None]
    observe_stage: Callable[[str, float], None]
    count_packets: Callable[[str, int], None]
    count_bytes: Callable[[str, int], None]


def bind_metrics(
    app: FastAPI,
    registry: CollectorRegistry,
    pcap_export_metrics: PcapExportMetrics,
    pcap_export_executor: PcapExportExecutor,
) -> ControllerMetrics:
    pcap_offset_index_metrics = PcapOffsetIndexMetrics(registry)
    requests = Counter(
        "c2hunter_api_requests_total",
        "API requests",
        ["method", "path", "status"],
        registry=registry,
    )
    latency = Histogram(
        "c2hunter_api_request_duration_seconds", "API request latency", ["path"], registry=registry
    )
    pcap_export_stage_duration = Histogram(
        "c2hunter_pcap_export_stage_duration_seconds",
        "PCAP export stage duration",
        ["stage"],
        registry=registry,
    )
    pcap_export_packets = Counter(
        "c2hunter_pcap_export_packets_total",
        "PCAP export packet volume",
        ["kind"],
        registry=registry,
    )
    pcap_export_bytes = Counter(
        "c2hunter_pcap_export_bytes_total",
        "PCAP export byte volume",
        ["kind"],
        registry=registry,
    )
    ai_enqueue_latency = Histogram(
        "c2hunter_ai_enqueue_duration_seconds",
        "Controller AI Run enqueue duration",
        ["provider"],
        buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5),
        registry=registry,
    )
    ai_queue_waiting_depth = Gauge(
        "c2hunter_ai_queue_waiting_depth",
        "AI Runs waiting for a worker",
        registry=registry,
    )
    ai_enqueue_failures = Counter(
        "c2hunter_ai_enqueue_failures_total",
        "Controller AI enqueue failures",
        ["reason"],
        registry=registry,
    )
    ai_feedback = Counter(
        "c2hunter_ai_feedback_total",
        "Immutable analyst feedback records",
        ["verdict"],
        registry=registry,
    )
    ai_queue_waiting_depth.set(0)

    def safe_ai_metric(operation: Callable[[], None]) -> None:
        try:
            operation()
        except Exception:
            # Telemetry must not alter a persisted Run, feedback record, or original exception.
            logger.debug("AI metric update failed", exc_info=True)

    def safe_pcap_export_metric(operation: Callable[[], None]) -> None:
        try:
            operation()
        except Exception:
            # Export telemetry must never alter artifact generation or the original exception.
            logger.debug("PCAP export metric update failed", exc_info=True)

    def observe_pcap_export_stage(stage: str, seconds: float) -> None:
        safe_pcap_export_metric(lambda: pcap_export_stage_duration.labels(stage).observe(seconds))

    def increment_pcap_export_packets(kind: str, count: int) -> None:
        safe_pcap_export_metric(lambda: pcap_export_packets.labels(kind).inc(count))

    def increment_pcap_export_bytes(kind: str, count: int) -> None:
        safe_pcap_export_metric(lambda: pcap_export_bytes.labels(kind).inc(count))

    app.state.ai_metrics = {
        "enqueue_latency": ai_enqueue_latency,
        "queue_waiting_depth": ai_queue_waiting_depth,
        "enqueue_failures": ai_enqueue_failures,
        "feedback": ai_feedback,
    }
    app.state.pcap_export_metrics = pcap_export_metrics
    app.state.pcap_export_executor = pcap_export_executor
    app.state.metrics_registry = registry
    return ControllerMetrics(
        requests,
        latency,
        pcap_offset_index_metrics,
        ai_enqueue_latency,
        ai_queue_waiting_depth,
        ai_enqueue_failures,
        ai_feedback,
        safe_ai_metric,
        observe_pcap_export_stage,
        increment_pcap_export_packets,
        increment_pcap_export_bytes,
    )
