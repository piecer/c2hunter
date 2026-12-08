"""Shared C2 input preparation, independent of transport and publication.

Adapters retain their required-key/default rules, clocks, detector registries,
scoring calls and output serialization. Only their common domain conversion lives
here; packet-local network evidence is deliberately not part of C2 Flow.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import datetime
from typing import Any, TypedDict

from .domain import AllowlistEntry, AnalysisContext, Flow, normalize_tcp_syn_observations

_PACKET_ONLY_FIELDS = (
    "raw_packet_hex",
    "payload_sample_hex",
    "tcp_sequence",
    "tcp_acknowledgment",
    "tcp_window",
    "transport_payload_length",
    "transport_payload_packet_count",
    "ip_ttl",
    "capture_interface_id",
    "packet_evidence_complete",
    "icmp_type",
    "icmp_code",
    "icmp_error",
    "icmp_quoted_flow",
    "ddos_packet_evidence",
)


def normalize_flows(
    records: Iterable[Mapping[str, Any]],
    *,
    require_timestamp: bool,
    parse_timestamp: Callable[[str], datetime] = datetime.fromisoformat,
) -> list[Flow]:
    """Copy records and retain each adapter's missing-timestamp exception contract."""
    flows = []
    for stored in records:
        record = dict(stored)
        record.setdefault("source_port", None)
        record.setdefault("destination_port", None)
        timestamp = record["timestamp"] if require_timestamp else record.get("timestamp")
        if isinstance(timestamp, str):
            record["timestamp"] = parse_timestamp(timestamp)
        record["packet_sizes"] = tuple(record.get("packet_sizes", ()))
        record["tcp_syn_only_observations"] = normalize_tcp_syn_observations(
            record.get("tcp_syn_only_observations")
        )
        for field in _PACKET_ONLY_FIELDS:
            record.pop(field, None)
        flows.append(Flow(**record))
    return flows


def build_context(
    *,
    dataset_id: str,
    start: datetime,
    end: datetime,
    flows: Sequence[Flow],
    selected_sensors: tuple[str, ...],
    internal_cidrs: tuple[str, ...],
    parameters: Mapping[str, Any],
    allowlist: Sequence[AllowlistEntry],
    now: datetime,
) -> AnalysisContext:
    """Build the common context after adapters resolve their own required/default fields.

    Callers must use the returned context.parameters for downstream scoring so
    custom detectors retain the same parameter mapping they previously shared.
    """
    prepared = dict(parameters)
    prepared["trusted_dns_servers"] = [
        entry.value
        for entry in allowlist
        if entry.type.upper() == "TRUSTED_DNS" and entry.is_active(now)
    ]
    prepared["trusted_ntp_servers"] = [
        entry.value
        for entry in allowlist
        if entry.type.upper() == "TRUSTED_NTP" and entry.is_active(now)
    ]
    return AnalysisContext(
        dataset_id, start, end, flows, selected_sensors, internal_cidrs, parameters=prepared
    )


class ScoringOptions(TypedDict):
    single_host_detection_enabled: bool
    high_volume_bytes_threshold: int
    high_volume_packet_threshold: int
    high_volume_penalty: int
    high_volume_tcp_session_bytes_threshold: int
    high_volume_tcp_session_packet_threshold: int
    high_volume_tcp_session_score_cap: int
    detector_weights: dict[str, float]


def scoring_options(parameters: Mapping[str, Any]) -> ScoringOptions:
    """Normalize common scoring options; sample defaults remain adapter-owned."""
    return {
        "single_host_detection_enabled": parameters.get("single_host_detection_enabled") is True,
        "high_volume_bytes_threshold": int(
            parameters.get("high_volume_bytes_threshold", 50 * 1024 * 1024)
        ),
        "high_volume_packet_threshold": int(
            parameters.get("high_volume_packet_threshold", 100_000)
        ),
        "high_volume_penalty": int(parameters.get("high_volume_penalty", 30)),
        "high_volume_tcp_session_bytes_threshold": int(
            parameters.get("high_volume_tcp_session_bytes_threshold", 50 * 1024 * 1024)
        ),
        "high_volume_tcp_session_packet_threshold": int(
            parameters.get("high_volume_tcp_session_packet_threshold", 100_000)
        ),
        "high_volume_tcp_session_score_cap": int(
            parameters.get("high_volume_tcp_session_score_cap", 20)
        ),
        "detector_weights": {
            str(name): float(weight)
            for name, weight in dict(parameters.get("detector_weights", {})).items()
        },
    }
