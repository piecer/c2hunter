"""Shared C2 input preparation, independent of transport and publication.

Adapters retain their required-key/default rules, clocks, detector registries,
scoring calls and output serialization. Only their common domain conversion lives
here; packet-local network evidence is deliberately not part of C2 Flow.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address
from typing import Any, TypedDict

from .domain import (
    AllowlistEntry,
    AnalysisContext,
    Flow,
    ServiceAddressPool,
    normalize_tcp_syn_observations,
    service_address,
)
from .protocol_observations import ObservationBudget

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


@dataclass(frozen=True, kw_only=True)
class ObservedFlow(Flow):
    """Keep the exact compact evidence out of legacy Flow and its fixed history schema."""

    c2_observation: str


def _flow(record: dict[str, Any], budget: ObservationBudget) -> Flow:
    factory: type[Flow] = Flow
    if "c2_observation" in record:
        budget.admit(record)
        factory = ObservedFlow
    for field in _PACKET_ONLY_FIELDS:
        record.pop(field, None)
    return factory(**record)


def _working_record(
    stored: Mapping[str, Any], service_v1: bool, addresses: ServiceAddressPool
) -> dict[str, Any]:
    # One private Flow per occurrence, shared by gating, provenance and scoring.
    record = dict(stored)
    if service_v1:
        record["source_ip"] = addresses.admit(record.get("source_ip"))
        record["destination_ip"] = addresses.admit(record.get("destination_ip"))
    return record


def normalize_flows(
    records: Iterable[Mapping[str, Any]],
    *,
    require_timestamp: bool,
    parse_timestamp: Callable[[str], datetime] = datetime.fromisoformat,
    service_v1: bool = False,
) -> list[Flow]:
    """Copy records and retain each adapter's missing-timestamp exception contract."""
    flows: list[Flow] = []
    budget = ObservationBudget()
    addresses = ServiceAddressPool()
    for stored in records:
        record = _working_record(stored, service_v1, addresses)
        record.setdefault("source_port", None)
        record.setdefault("destination_port", None)
        timestamp = record["timestamp"] if require_timestamp else record.get("timestamp")
        if isinstance(timestamp, str):
            record["timestamp"] = parse_timestamp(timestamp)
        record["packet_sizes"] = tuple(record.get("packet_sizes", ()))
        record["tcp_syn_only_observations"] = normalize_tcp_syn_observations(
            record.get("tcp_syn_only_observations")
        )
        flows.append(_flow(record, budget))
    return flows


def normalize_target_ip(value: object) -> str | None:
    """Accept one unscoped IP literal, or None to remove the analysis target."""
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 45 or "%" in value:
        raise ValueError("target_ip must be one IPv4 or IPv6 address")
    return str(ip_address(value))


def select_target_records(
    records: Sequence[Mapping[str, Any]], parameters: Mapping[str, Any]
) -> Sequence[Mapping[str, Any]]:
    """Select raw input without projecting away packet or transport evidence."""
    target = normalize_target_ip(parameters.get("target_ip"))
    if target is None:
        return records
    address = ip_address(target)
    return [
        record
        for record in records
        if ip_address(record["source_ip"]) == address
        or ip_address(record["destination_ip"]) == address
    ]


def _prepare_infrastructure(parameters: dict[str, Any]) -> None:
    if parameters.get("c2_policy_version") != "service-v1":
        return
    for key in (
        "trusted_dns_servers",
        "trusted_ntp_servers",
        "public_dns_ntp_servers",
        "trusted_infrastructure_ips",
    ):
        if key in parameters:
            parameters[key] = [service_address(str(value)) for value in parameters[key]]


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
    target = normalize_target_ip(prepared.get("target_ip"))
    if target is not None:
        address = ip_address(target)
        flows = [
            flow
            for flow in flows
            if ip_address(flow.source_ip) == address or ip_address(flow.destination_ip) == address
        ]
        prepared["target_ip"] = target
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
    _prepare_infrastructure(prepared)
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
