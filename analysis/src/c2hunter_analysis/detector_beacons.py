"""Directional cadence and single-host composite beacon detectors."""

from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import dataclass

from ._detector_common import (
    DIRECTIONAL_BEACON_DETECTOR_VERSION,
    SINGLE_HOST_BEACON_DETECTOR_VERSION,
    _active_sources,
    _base_evidence,
    _groups,
    _policy_views,
    _service_port,
)
from .domain import AnalysisContext, Evidence, Flow, service_address


@dataclass(frozen=True)
class _BeaconStream:
    key: tuple[str, str, str, int, str]
    rows: list[tuple[str, Flow]]
    period: float
    cv: float
    event_count: int
    packet_events: list[list[tuple[str, Flow]]] | None = None


def _packet_beacon_events(
    ordered: list[tuple[str, Flow]], minimum: int
) -> list[list[tuple[str, Flow]]]:
    """One conservative burst partition, without dropping control/data rows.

    This fallback is only for irregular packet-level TCP streams after session
    qualification. Pick the largest separation of gap scales, not the partition
    with the best cadence. Bursts must fit within two seconds and be separated
    by at least five times their entire span. No port or payload value is special.
    """
    if not all(
        flow.protocol.upper() == "TCP"
        and flow.tcp_flags_observed
        and flow.packet_count == 1
        and flow.duration_seconds == 0
        for _, flow in ordered
    ):
        return []
    gaps = [
        (right[1].timestamp - left[1].timestamp).total_seconds()
        for left, right in zip(ordered, ordered[1:], strict=False)
    ]
    positive = sorted(set(gap for gap in gaps if gap > 0))
    splits = [
        (high / low, low)
        for low, high in zip(positive, positive[1:], strict=False)
        if low <= 2 and high >= 5 * low
    ]
    if not splits:
        return []
    _, threshold = max(splits)
    events = [[ordered[0]]]
    for gap, row in zip(gaps, ordered[1:], strict=True):
        if gap > threshold:
            events.append([])
        events[-1].append(row)
    if len(events) < minimum:
        return []
    maximum_span = max(
        (event[-1][1].timestamp - event[0][1].timestamp).total_seconds() for event in events
    )
    minimum_idle = min(gap for gap in gaps if gap > threshold)
    if maximum_span > 2 or minimum_idle < 5 * maximum_span:
        return []
    # A handshake/ACK train alone is not an independent application exchange.
    if not all(any((flow.payload_length or 0) > 0 for _, flow in event) for event in events):
        return []
    return events


def _event_shape_metrics(events: list[list[tuple[str, Flow]]]) -> dict[str, float]:
    """Compare complete exchanges, including every retained control/data row.

    Byte volume alone could hide variable payload. Require both to repeat;
    packet support still uses the existing per-event low-volume bound. Never
    reinterpret the legacy per-row CV. Only the existing conservative
    packet-burst partition may use this path.
    """
    dimensions = {
        "event_size_coefficient_of_variation": [
            sum(flow.total_bytes for _, flow in event) for event in events
        ],
        "event_payload_coefficient_of_variation": [
            sum(flow.payload_length or 0 for _, flow in event) for event in events
        ],
    }
    metrics: dict[str, float] = {}
    for name, values in dimensions.items():
        average = statistics.fmean(values)
        if average <= 0:
            # Missing byte metadata is not evidence of stable exchange volume.
            return {}
        metrics[name] = statistics.pstdev(values) / average
    return metrics


def _stream_direction(context: AnalysisContext, host: str, flow: Flow) -> str:
    direction = flow.direction.upper()
    if direction in {"OUTBOUND", "INBOUND"}:
        return direction
    # Keep ambiguous aggregates distinct from authoritative directional rows.
    # The qualified host key may differ from the spelling on the original Flow.
    source = flow.source_ip
    if context.parameters.get("c2_policy_version") == "service-v1":
        source = service_address(source)
    side = "OUTBOUND" if source == host else "INBOUND"
    return f"{direction}:{side}"


def _regular_beacon_streams(
    context: AnalysisContext, rows: list[tuple[str, Flow]]
) -> list[_BeaconStream]:
    """Measure retained observations per directional service, never per TCP 5-tuple.

    Call only after _groups: session/retry/flood suppression must precede cadence.
    Client ephemeral ports deliberately do not partition repeated connections.
    """
    streams: dict[tuple[str, str, str, int, str], list[tuple[str, Flow]]] = defaultdict(list)
    for host, flow in rows:
        port = _service_port(context, flow)
        key = (
            host,
            flow.sensor_id,
            flow.protocol.upper(),
            port if port is not None else -1,
            _stream_direction(context, host, flow),
        )
        streams[key].append((host, flow))
    minimum = max(2, int(context.parameters.get("periodicity_min_samples", 5)))
    maximum_cv = float(context.parameters.get("maximum_beacon_cv", 0.30))
    regular: list[_BeaconStream] = []
    for key, selected in sorted(streams.items()):
        if len(selected) < minimum:
            continue
        if all(
            flow.protocol.upper() == "TCP"
            and flow.tcp_flags_observed
            and flow.packet_count == 1
            and flow.duration_seconds == 0
            for _, flow in selected
        ) and not any(
            (flow.payload_length or 0) > 0 or flow.payload_hash or flow.tcp_syn_only_count
            for _, flow in selected
        ):
            # Raw response-side control rows alone are not an application
            # exchange. Keep legacy initiating-SYN cadence behavior unchanged.
            continue
        ordered = sorted(selected, key=lambda row: row[1].timestamp)
        times = [flow.timestamp for _, flow in ordered]
        intervals = [
            (right - left).total_seconds() for left, right in zip(times, times[1:], strict=False)
        ]
        mean = statistics.fmean(intervals)
        cv = statistics.pstdev(intervals) / mean if mean else math.inf
        event_count = len(selected)
        events = None
        if mean <= 0 or cv > maximum_cv:
            events = _packet_beacon_events(ordered, minimum)
            if not events:
                continue
            event_count = len(events)
            times = [event[0][1].timestamp for event in events]
            intervals = [
                (right - left).total_seconds()
                for left, right in zip(times, times[1:], strict=False)
            ]
            mean = statistics.fmean(intervals)
            cv = statistics.pstdev(intervals) / mean if mean else math.inf
        if mean > 0 and cv <= maximum_cv:
            regular.append(_BeaconStream(key, ordered, mean, cv, event_count, events))
    return regular


def _beacon_groups(context: AnalysisContext) -> Iterator[tuple[str, list[tuple[str, Flow]]]]:
    """Split after peer-wide TCP gates, before applying observation exceptions."""
    sources = _active_sources(context)
    groups = _groups(context, pre_policy=True)
    if not sources:
        yield from groups.items()
        return
    for candidate, rows in groups.items():
        by_service: dict[tuple[str, str, int] | None, list[tuple[str, Flow]]] = defaultdict(list)
        for row in rows:
            by_service[sources.service_keys.get(id(row[1]))].append(row)
        for selected in by_service.values():
            yield candidate, selected


def _regular_groups(
    context: AnalysisContext, *, single_host: bool = False
) -> Iterator[tuple[str, list[_BeaconStream]]]:
    for candidate, rows in _beacon_groups(context):
        for view in _policy_views(context, rows):
            if single_host and len({host for host, _ in view}) != 1:
                continue
            regular = _regular_beacon_streams(context, view)
            if regular:
                yield candidate, regular
                break


@dataclass(frozen=True)
class PeriodicBeaconDetector:
    name: str = "periodic_beacon"
    version: str = DIRECTIONAL_BEACON_DETECTOR_VERSION

    def analyze(self, context: AnalysisContext) -> list[Evidence]:
        result: list[Evidence] = []
        for candidate, regular in _regular_groups(context):
            # Anchor to one observed cadence instead of averaging unrelated services
            # into a period that no stream exhibits. Ties are input-order independent.
            best = min(
                regular, key=lambda item: (item.cv, -item.event_count, -len(item.rows), item.key)
            )
            # Match against the actual anchor, never a coarse display bin.
            matching = [
                item for item in regular if abs(item.period - best.period) / best.period <= 0.30
            ]
            period = round(best.period / 5) * 5 if best.period >= 5 else best.period
            # Preserve established display rounding only while the anchor
            # itself fits that bin. A 7s cadence must not disappear into 5s.
            if abs(best.period - period) / period > 0.30:
                period = best.period
            cv = statistics.fmean(item.cv for item in matching)
            selected = [row for item in matching for row in item.rows]
            sizes = [size for _, flow in selected for size in flow.packet_sizes] or [
                flow.total_bytes for _, flow in selected
            ]
            size_cv = (
                statistics.pstdev(sizes) / statistics.fmean(sizes)
                if sizes and statistics.fmean(sizes)
                else 0.0
            )
            metrics = {
                "sample_count": len(selected),
                "event_count": sum(item.event_count for item in matching),
                "period_seconds": round(period, 6),
                "coefficient_of_variation": cv,
                "jitter_ratio": cv,
                "autocorrelation": max(0.0, 1.0 - cv),
                "size_similarity": max(0.0, 1.0 - size_cv),
                "matching_hosts": len({host for host, _ in selected}),
                "distinct_sensors": len({flow.sensor_id for _, flow in selected}),
            }
            result.append(
                _base_evidence(
                    candidate,
                    "PERIODIC_BEACON",
                    self.name,
                    15,
                    selected,
                    metrics,
                    "허용 jitter 범위 내 주기 통신",
                )
            )
        return result


@dataclass(frozen=True)
class SingleHostCompositeBeaconDetector:
    name: str = "single_host_composite_beacon"
    version: str = SINGLE_HOST_BEACON_DETECTOR_VERSION

    def analyze(self, context: AnalysisContext) -> list[Evidence]:
        host_mode = context.parameters.get("single_host_detection_enabled") is True
        result: list[Evidence] = []
        for candidate, streams in _regular_groups(context, single_host=not host_mode):
            # Strongest cadence first, then sample support, then stable stream identity.
            # Emit only the first shape-qualified stream, not one bonus per stream.
            regular = sorted(
                streams,
                key=lambda item: (item.cv, -item.event_count, -len(item.rows), item.key),
            )
            for stream in regular:
                selected = stream.rows
                hashes = Counter(flow.payload_hash for _, flow in selected if flow.payload_hash)
                payload_stability = max(hashes.values()) / len(selected) if hashes else 0.0
                sizes = [size for _, flow in selected for size in flow.packet_sizes] or [
                    flow.total_bytes for _, flow in selected
                ]
                average_size = statistics.fmean(sizes) if sizes else 0.0
                size_cv = statistics.pstdev(sizes) / average_size if average_size else math.inf
                average_packets = (
                    sum(flow.packet_count for _, flow in selected) / stream.event_count
                )
                event_metrics = (
                    _event_shape_metrics(stream.packet_events) if stream.packet_events else {}
                )
                stable_events = bool(event_metrics) and all(
                    value <= 0.20 for value in event_metrics.values()
                )
                if (
                    payload_stability < 0.60 and size_cv > 0.20 and not stable_events
                ) or average_packets > 10:
                    continue
                metrics: dict[str, object] = {
                    "sample_count": len(selected),
                    "event_count": stream.event_count,
                    "period_seconds": round(stream.period, 6),
                    "coefficient_of_variation": stream.cv,
                    "payload_stability": payload_stability,
                    "size_coefficient_of_variation": size_cv,
                    "average_packets": average_packets,
                    "distinct_sensors": len({flow.sensor_id for _, flow in selected}),
                }
                metrics.update(event_metrics)
                if host_mode:
                    metrics.update(
                        detection_scope="HOST",
                        internal_host=stream.key[0],
                        service_port=stream.key[3] if stream.key[3] >= 0 else None,
                    )
                result.append(
                    _base_evidence(
                        candidate,
                        "SINGLE_HOST_BEACON",
                        self.name,
                        35,
                        selected,
                        metrics,
                        "단일 내부 호스트의 저용량 주기 통신과 안정된 Payload/크기 패턴",
                        confidence=0.7,
                        warnings=("single_host_hunting_mode", "benign_periodic_traffic_possible")
                        if host_mode
                        else (),
                    )
                )
                break
        return result
