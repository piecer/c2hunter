from __future__ import annotations

from typing import Any

from .schemas import FlowRecord

_TCP_COUNTER_FIELDS = (
    "tcp_flags.fin",
    "tcp_flags.syn",
    "tcp_flags.rst",
    "tcp_flags.psh",
    "tcp_flags.ack",
    "tcp_flags.urg",
    "tcp_flags.ece",
    "tcp_flags.cwr",
)

_TCP_SESSION_COUNTER_FIELDS = (
    "tcp_syn_count",
    "tcp_ack_count",
    "tcp_rst_count",
    "tcp_syn_only_count",
    "tcp_syn_ack_count",
    "tcp_ack_only_count",
)


_PACKET_SAMPLES = (
    "ddos_packet_evidence",
    "raw_packet_hex",
    "capture_interface_id",
    "payload_hash",
    "last_payload_hash",
    "payload_prefix_hash",
    "payload_sample_hex",
    "payload_length",
    "payload_entropy",
    "payload_printable_ratio",
    "payload_simhash",
    "payload_feature_version",
    "tls_fingerprint",
    "certificate_fingerprint",
    "domain",
    "transport_payload_length",
    "tcp_sequence",
    "tcp_acknowledgment",
    "tcp_window",
    "icmp_type",
    "icmp_code",
    "icmp_quoted_flow",
)


def _positive_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def attach_packet_limit_warning(job: dict[str, Any]) -> None:
    """Describe this dataset's cut, not a prior attempt or the selected subset."""
    summary = job.get("capture_limit")
    if not isinstance(summary, dict):
        return
    retained = _positive_int(summary.get("retained_packets"))
    discarded = _positive_int(summary.get("discarded_packets"))
    if retained is None or discarded is None:
        return
    warning = (
        "capture.max_packets 제한으로 분석 데이터셋을 "
        f"{retained} packets로 절단했습니다 ({discarded} packets 제외)"
    )
    warnings = job.setdefault("warnings", [])
    if warning not in warnings:
        warnings.append(warning)


def allocate_sensor_limit(
    configured_limit: object, sensor_ids: list[str], sensor_id: str
) -> int | None:
    """Return this sensor's share of an analysis-wide hard limit.

    The existing wire protocol interprets zero as unlimited, so callers must
    omit a capture job when this function returns zero. Sorting makes the
    quotient/remainder allocation deterministic across controller processes.
    """

    limit = _positive_int(configured_limit)
    if limit is None:
        return None
    sensors = sorted(set(sensor_ids))
    if not sensors or sensor_id not in sensors:
        return 0
    quotient, remainder = divmod(limit, len(sensors))
    index = sensors.index(sensor_id)
    return quotient + (1 if index < remainder else 0)


def limit_flow_records(
    records: list[dict[str, Any]], configured_max_packets: object
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Apply a final analysis-wide packet cap to aggregated flow records.

    Sensors enforce their assigned quotas while capturing. This controller
    guard is still required for mixed agent versions, sensor restarts and
    batches already in flight. When the boundary falls inside an aggregated
    flow, packet_count and total_bytes are reduced proportionally.
    """

    limit = _positive_int(configured_max_packets)
    observed_packets = sum(_record_packets(record) for record in records)
    if limit is None or observed_packets <= limit:
        copied = [dict(record) for record in records]
        return copied, {
            "configured_max_packets": limit or 0,
            "observed_packets": observed_packets,
            "retained_packets": observed_packets,
            "discarded_packets": 0,
        }

    remaining = limit
    retained: list[dict[str, Any]] = []
    retained_packets = 0
    for record in records:
        packet_count = _record_packets(record)
        if remaining <= 0:
            break
        item = dict(record)
        if packet_count <= remaining:
            retained.append(item)
            remaining -= packet_count
            retained_packets += packet_count
            continue

        item["packet_count"] = remaining
        total_bytes = _record_bytes(item)
        item["total_bytes"] = total_bytes * remaining // packet_count
        item["average_packet_size"] = _average_size(item["total_bytes"], remaining)
        _clear_packet_telemetry(item)
        # Only the boundary row was transformed. Validate it before freezing;
        # count-only inputs to the quota helper are not sensor records.
        if "sensor_id" in item:
            FlowRecord.model_validate(item)
        retained.append(item)
        retained_packets += remaining
        remaining = 0

    return retained, {
        "configured_max_packets": limit,
        "observed_packets": observed_packets,
        "retained_packets": retained_packets,
        "discarded_packets": observed_packets - retained_packets,
    }


def _clear_packet_telemetry(item: dict[str, Any]) -> None:
    # A sample is not necessarily a prefix, even if its count would fit.
    item.pop("c2_observation", None)
    for field in _PACKET_SAMPLES:
        if field in item:
            item[field] = None
    item["packet_sizes"] = []
    item["hop_limit_min"] = None
    item["hop_limit_max"] = None
    item["hop_limit_mode"] = None
    item["hop_limit_distinct_count"] = 0
    item["ip_id_observed_count"] = 0
    item["ip_id_zero_count"] = 0
    item["ip_id_distinct_count"] = 0
    item["ip_id_monotonic_transitions"] = 0
    item["ip_id_transition_count"] = 0
    item["ip_id_values_truncated"] = True
    item["ip_ttl"] = None
    item["transport_payload_packet_count"] = None
    item["packet_evidence_complete"] = False
    item["icmp_error"] = False
    item["bidirectional"] = False
    # Derived ratios and connection counts are as uncertain as raw flags.
    if isinstance(item.get("tcp_flags"), dict):
        item["tcp_flags"] = {}
    if item.get("tcp_flags_observed"):
        # The schema requires numeric defaults, but they are not measurements.
        # An observation array (even empty) would also require observed flags.
        item["tcp_flags_observed"] = False
        for field in _TCP_SESSION_COUNTER_FIELDS:
            item[field] = 0
        item["tcp_syn_only_observations"] = None
        item["tcp_syn_only_observations_truncated"] = False


def _average_size(total: int, count: int) -> float | None:
    # FlowRecord bounds the optional average but not the byte total.
    return total / count if total <= 65535 * count else None


def _record_packets(record: dict[str, Any]) -> int:
    value: object = record.get("packet_count", 1)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return 1
    return value


def _record_bytes(record: dict[str, Any]) -> int:
    value: object = record.get("total_bytes", 0)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value
