"""Shared detector evidence, directional roles and qualified candidate grouping.

This lower-level module must not import the detector registry or detector families.
"""

from __future__ import annotations

from collections.abc import Mapping
from functools import cached_property

from .domain import AnalysisContext, Evidence, Flow
from .tcp_sessions import _TCPRunContext, qualified_candidate_groups

TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION = "1.2.0"
DIRECTIONAL_BEACON_DETECTOR_VERSION = "1.3.0"
SINGLE_HOST_BEACON_DETECTOR_VERSION = "1.5.0"
_DIRECTIONAL_BEACON_DETECTORS = frozenset({"periodic_beacon", "single_host_composite_beacon"})
_TCP_CONTROL_SUPPRESSION_DETECTORS = frozenset(
    {
        "common_destination",
        "non_well_known_port",
        "periodic_beacon",
        "single_host_composite_beacon",
        "synchronized_communication",
        "command_attack_correlation",
        "persistence_rarity",
        "protocol_similarity",
        "ml_population_anomaly",
        "multi_sensor_context",
        "tcp_session_quality",
    }
)


def _candidate_host(context: AnalysisContext, flow: Flow) -> tuple[str, str] | None:
    direction = flow.direction.upper()
    if direction == "OUTBOUND":
        return flow.destination_ip, flow.source_ip
    if direction == "INBOUND":
        return flow.source_ip, flow.destination_ip

    # BIDIRECTIONAL/UNKNOWN has no authoritative packet-side role. Fall back to
    # configured CIDRs only for those ambiguous records.
    if context.is_internal(flow.source_ip) and not context.is_internal(flow.destination_ip):
        return flow.destination_ip, flow.source_ip
    if context.is_internal(flow.destination_ip) and not context.is_internal(flow.source_ip):
        return flow.source_ip, flow.destination_ip
    return None


class _BuiltinContext(_TCPRunContext):
    """Short-lived view for one uninterrupted run of the built-in detectors."""

    @cached_property
    def groups(self) -> dict[str, list[tuple[str, Flow]]]:
        return qualified_candidate_groups(self)

    @classmethod
    def groups_for(cls, context: AnalysisContext) -> dict[str, list[tuple[str, Flow]]]:
        if not isinstance(context, cls):
            return qualified_candidate_groups(context)
        # Isolate each consumer's containers, not the identity-sensitive Flow objects.
        return {peer: rows.copy() for peer, rows in context.groups.items()}


def _groups(context: AnalysisContext) -> dict[str, list[tuple[str, Flow]]]:
    return _BuiltinContext.groups_for(context)


def _service_port(context: AnalysisContext, flow: Flow) -> int | None:
    direction = flow.direction.upper()
    if direction == "OUTBOUND":
        return flow.destination_port
    if direction == "INBOUND":
        return flow.source_port

    if context.is_internal(flow.source_ip) and not context.is_internal(flow.destination_ip):
        return flow.destination_port
    if context.is_internal(flow.destination_ip) and not context.is_internal(flow.source_ip):
        return flow.source_port
    return None


def _base_evidence(
    candidate: str,
    kind: str,
    detector: str,
    contribution: float,
    rows: list[tuple[str, Flow]],
    metrics: Mapping[str, object],
    description: str,
    *,
    confidence: float = 1.0,
    warnings: tuple[str, ...] = (),
) -> Evidence:
    timestamps = [flow.timestamp for _, flow in rows]
    if detector == "single_host_composite_beacon":
        version = SINGLE_HOST_BEACON_DETECTOR_VERSION
    elif detector in _DIRECTIONAL_BEACON_DETECTORS:
        version = DIRECTIONAL_BEACON_DETECTOR_VERSION
    elif detector in _TCP_CONTROL_SUPPRESSION_DETECTORS:
        version = TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION
    else:
        version = "1.0.0"
    return Evidence(
        candidate,
        kind,
        detector,
        version,
        contribution,
        contribution,
        description,
        tuple(sorted({host for host, _ in rows})),
        tuple(sorted({flow.sensor_id for _, flow in rows})),
        min(timestamps),
        max(timestamps),
        dict(metrics),
        confidence,
        warnings,
    )
