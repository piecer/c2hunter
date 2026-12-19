import hashlib
import json
from copy import deepcopy
from pathlib import Path

import pytest
from c2hunter_analysis.c2_input import normalize_flows
from pydantic import ValidationError

from c2hunter_controller.capture_limits import limit_flow_records
from c2hunter_controller.flow_batch_delivery import decode_delivery_batch
from c2hunter_controller.flow_review import decorate_flow
from c2hunter_controller.schemas import AnalysisParameters, FlowRecord


def tcp_record(**overrides: object) -> dict[str, object]:
    record: dict[str, object] = {
        "sensor_id": "sensor-a",
        "timestamp": "2026-08-07T00:00:00+00:00",
        "source_ip": "10.0.0.10",
        "destination_ip": "203.0.113.10",
        "source_port": 50000,
        "destination_port": 443,
        "protocol": "TCP",
        "direction": "OUTBOUND",
        "packet_count": 3,
        "total_bytes": 180,
        "tcp_flags_observed": True,
        "tcp_syn_count": 1,
        "tcp_ack_count": 1,
        "tcp_syn_only_count": 1,
        "tcp_ack_only_count": 1,
        "bidirectional": True,
    }
    record.update(overrides)
    return record


def test_flow_record_preserves_bounded_network_identity_statistics() -> None:
    parsed = FlowRecord.model_validate(
        tcp_record(
            average_packet_size=60.0,
            packet_sizes=[40, 80],
            hop_limit_min=63,
            hop_limit_max=64,
            hop_limit_mode=64,
            hop_limit_distinct_count=2,
            ip_id_observed_count=3,
            ip_id_zero_count=1,
            ip_id_distinct_count=3,
            ip_id_monotonic_transitions=1,
            ip_id_transition_count=2,
        )
    )
    assert parsed.hop_limit_mode == 64
    assert parsed.ip_id_monotonic_transitions == 1
    assert parsed.packet_sizes == (40, 80)


def test_flow_record_accepts_consistent_tcp_metadata() -> None:
    parsed = FlowRecord.model_validate(
        tcp_record(
            packet_count=4,
            tcp_syn_count=4,
            tcp_ack_count=0,
            tcp_syn_only_count=4,
            tcp_ack_only_count=0,
            bidirectional=False,
            duration_seconds=12,
            tcp_syn_only_observations=[
                {"offset_us": 0, "sequence": 12345},
                {"offset_us": 2_000_000, "sequence": 12345},
                {"offset_us": 6_000_000, "sequence": 12345},
                {"offset_us": 12_000_000, "sequence": 12345},
            ],
        )
    )
    assert parsed.tcp_syn_only_count == 4
    assert parsed.tcp_ack_only_count == 0
    assert parsed.bidirectional is False
    assert [item.offset_us for item in parsed.tcp_syn_only_observations or []] == [
        0,
        2_000_000,
        6_000_000,
        12_000_000,
    ]


def test_flow_record_rejects_mutually_exclusive_tcp_shape_counters() -> None:
    with pytest.raises(ValidationError, match="mutually exclusive"):
        FlowRecord.model_validate(
            tcp_record(
                packet_count=10,
                tcp_ack_count=10,
                tcp_ack_only_count=10,
                tcp_rst_count=10,
            )
        )
    with pytest.raises(ValidationError, match="mutually exclusive"):
        FlowRecord.model_validate(
            tcp_record(
                packet_count=10,
                tcp_syn_count=10,
                tcp_ack_count=10,
                tcp_syn_only_count=8,
                tcp_syn_ack_count=2,
                tcp_ack_only_count=8,
                tcp_rst_count=0,
            )
        )


def test_flow_record_bounds_authoritative_payload_packet_count() -> None:
    parsed = FlowRecord.model_validate(tcp_record(transport_payload_packet_count=0))
    assert parsed.transport_payload_packet_count == 0
    with pytest.raises(ValidationError, match="payload packet count"):
        FlowRecord.model_validate(tcp_record(packet_count=1, transport_payload_packet_count=2))


def test_flow_record_normalizes_tcp_flag_names_and_preserves_duration() -> None:
    parsed = FlowRecord.model_validate(
        tcp_record(
            packet_count=3,
            tcp_flags={" SYN ": 2, "ACK": 1},
            duration_seconds=6.4,
        )
    )

    assert parsed.tcp_flags == {"syn": 2, "ack": 1}
    assert parsed.duration_seconds == 6.4

    sensor_aggregate = FlowRecord.model_validate(
        tcp_record(
            tcp_flags={
                "NS": 1,
                "rst_ratio": 0.5,
                "syn_ack_ratio": 2.0,
                "connection_count": 2,
            }
        )
    )
    assert sensor_aggregate.tcp_flags == {
        "ns": 1,
        "rst_ratio": 0.5,
        "syn_ack_ratio": 2.0,
        "connection_count": 2,
    }


def test_flow_record_rejects_duplicate_tcp_flag_names() -> None:
    with pytest.raises(ValidationError, match="duplicate TCP flag"):
        FlowRecord.model_validate(tcp_record(tcp_flags={"SYN": 1, "syn": 1}))


def test_flow_record_rejects_fractional_tcp_flag_counts() -> None:
    with pytest.raises(ValidationError, match="must be an integer count"):
        FlowRecord.model_validate(tcp_record(tcp_flags={"syn": 0.5}))


@pytest.mark.parametrize(
    "overrides",
    [
        {"duration_seconds": float("inf")},
        {"duration_seconds": 1e308},
        {"tcp_flags": {"syn": float("inf")}},
    ],
)
def test_flow_record_rejects_non_finite_or_unbounded_numeric_metadata(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        FlowRecord.model_validate(tcp_record(**overrides))


@pytest.mark.parametrize("count", [2**64 - 2, 2**64 - 1])
def test_flow_record_preserves_uint64_tcp_flag_boundaries(count: int) -> None:
    parsed = FlowRecord.model_validate(tcp_record(tcp_flags={"syn": count}))

    assert parsed.tcp_flags == {"syn": count}


def test_flow_record_rejects_oversized_integer_as_validation_error() -> None:
    with pytest.raises(ValidationError, match="exceeds uint64"):
        FlowRecord.model_validate(tcp_record(tcp_flags={"syn": 10**1_000}))


def test_tcp_session_gating_defaults_are_safe_and_configurable() -> None:
    defaults = AnalysisParameters()
    configured = AnalysisParameters(
        tcp_session_gating_enabled=False,
        tcp_allow_legacy_without_flags=False,
        tcp_scan_min_targets=12,
        tcp_scan_probe_ratio=0.9,
    )

    assert defaults.tcp_session_gating_enabled is True
    assert defaults.tcp_allow_legacy_without_flags is True
    assert defaults.tcp_scan_min_targets == 8
    assert defaults.tcp_scan_probe_max_packets == 4
    assert defaults.tcp_scan_probe_ratio == 0.8
    assert defaults.tcp_syn_retry_detection_enabled is True
    assert defaults.tcp_syn_retry_min_intervals == 3
    assert defaults.tcp_syn_retry_min_interval_ms == 500
    assert defaults.tcp_syn_retry_max_interval_ms == 120_000
    assert configured.tcp_session_gating_enabled is False
    assert configured.tcp_allow_legacy_without_flags is False
    assert configured.tcp_scan_min_targets == 12
    assert configured.tcp_scan_probe_ratio == 0.9


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("tcp_outbound_initiated_contribution", 16),
        ("tcp_established_contribution", -1),
        ("tcp_scan_min_targets", 1),
        ("tcp_scan_probe_max_packets", 0),
        ("tcp_scan_probe_ratio", 1.1),
        ("tcp_syn_retry_min_intervals", 2),
        ("tcp_syn_retry_min_interval_ms", 0),
        ("tcp_syn_retry_max_interval_ms", 300_001),
        ("tcp_syn_retry_tolerance_ratio", 0.51),
        ("tcp_syn_retry_max_interval_multiple", 33),
    ],
)
def test_tcp_session_gating_rejects_unsafe_parameters(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        AnalysisParameters(**{field: value})


def test_syn_retry_interval_bounds_must_be_ordered() -> None:
    with pytest.raises(ValidationError, match="maximum interval"):
        AnalysisParameters(
            tcp_syn_retry_min_interval_ms=5000,
            tcp_syn_retry_max_interval_ms=2000,
        )


def test_flow_record_rejects_tcp_counters_without_observation_marker() -> None:
    with pytest.raises(ValidationError):
        FlowRecord.model_validate(tcp_record(tcp_flags_observed=False))


def test_flow_record_rejects_impossible_combination_totals() -> None:
    with pytest.raises(ValidationError):
        FlowRecord.model_validate(tcp_record(tcp_syn_count=0))


@pytest.mark.parametrize(
    "overrides",
    [
        {
            "hop_limit_min": 32,
            "hop_limit_max": 128,
            "hop_limit_mode": 64,
            "hop_limit_distinct_count": 4,
        },
        {"ip_id_observed_count": 4},
    ],
)
def test_flow_record_rejects_network_identity_counts_above_packet_count(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(ValidationError, match="packet count"):
        FlowRecord.model_validate(tcp_record(**overrides))


def test_packet_limit_clears_uncertain_tcp_session_metadata() -> None:
    record = tcp_record(
        packet_count=10,
        total_bytes=1000,
        duration_seconds=2,
        tcp_syn_count=2,
        tcp_syn_only_count=2,
        tcp_ack_count=8,
        tcp_ack_only_count=8,
        tcp_syn_only_observations=[
            {"offset_us": 0, "sequence": 1},
            {"offset_us": 2_000_000, "sequence": 1},
        ],
    )
    FlowRecord.model_validate(record)
    limited, summary = limit_flow_records([record], 3)
    FlowRecord.model_validate(limited[0])
    assert limited[0]["packet_count"] == 3
    # Zero counters are placeholders, not observed absence. Even an empty truncated
    # SYN array would assert that TCP flags were observed for the retained subset.
    assert limited[0]["tcp_flags_observed"] is False
    assert limited[0]["tcp_ack_count"] == 0
    assert limited[0]["tcp_ack_only_count"] == 0
    assert limited[0]["bidirectional"] is False
    assert limited[0]["tcp_syn_only_observations"] is None
    assert limited[0]["tcp_syn_only_observations_truncated"] is False
    assert summary["retained_packets"] == 3


def test_quota_cannot_assign_the_go_wire_syn_or_ack_to_a_one_packet_slice() -> None:
    raw = (Path(__file__).parent / "fixtures/flow_batch_delivery/go-wire-v1.json").read_bytes()
    batch = decode_delivery_batch(
        raw,
        hashlib.sha256(raw).hexdigest(),
        expected_sensor_id="sensor-a",
        max_body_bytes=len(raw),
        preserve_capture_time=True,
    )
    (line,) = batch.projected_records
    row = json.loads(line)
    original = deepcopy(row)
    assert row["tcp_flags_observed"] and row["domain"] and row["payload_hash"]
    assert row["tcp_syn_only_count"] == row["tcp_ack_only_count"] == 1
    (whole, partial), summary = limit_flow_records([row, row], 3)
    assert row == whole == original
    assert summary["discarded_packets"] == 1
    parsed = FlowRecord.model_validate(partial)
    assert (parsed.packet_count, parsed.total_bytes, parsed.tcp_flags) == (1, 60, {})
    assert parsed.tcp_flags_observed is False
    (flow,) = normalize_flows([partial], require_timestamp=True)
    assert flow.tcp_flags_observed is False
    assert parsed.tcp_syn_count == parsed.tcp_ack_count == 0
    assert parsed.tcp_syn_only_observations is None
    assert parsed.tcp_syn_only_observations_truncated is False
    public = decorate_flow("quota", partial, ["10.0.0.0/8"])
    assert public["has_payload"] is False
    assert "domain" not in public


def test_partial_aggregate_cannot_retain_protocol_samples_without_flag_metadata() -> None:
    # The sensor exports the last nonempty metadata, not a guaranteed prefix.
    samples = {
        "capture_interface_id": 1,
        "tcp_sequence": 42,
        "tcp_acknowledgment": 23,
        "tcp_window": 4096,
        "ip_ttl": 64,
        "transport_payload_length": 3,
        "transport_payload_packet_count": 1,
        "payload_sample_hex": "010203",
    }
    record = tcp_record(
        **samples,
        tls_fingerprint="hello",
        certificate_fingerprint="certificate",
        domain="last.example",
        tcp_flags_observed=False,
        tcp_syn_count=0,
        tcp_ack_count=0,
        tcp_syn_only_count=0,
        tcp_ack_only_count=0,
    )
    FlowRecord.model_validate(record)
    (trimmed,), _ = limit_flow_records([record], 1)
    parsed = FlowRecord.model_validate(trimmed)
    assert parsed.bidirectional is False
    assert parsed.tls_fingerprint is parsed.certificate_fingerprint is parsed.domain is None
    assert all(trimmed[field] is None for field in samples)
    assert limit_flow_records([record], 3)[0] == [record]


def test_partial_aggregate_cannot_retain_an_icmp_packet_or_its_quote() -> None:
    record = FlowRecord(
        sensor_id="sensor-a",
        timestamp="2026-08-07T00:00:00Z",
        source_ip="203.0.113.10",
        destination_ip="10.0.0.10",
        protocol="ICMP",
        direction="INBOUND",
        packet_count=2,
        total_bytes=200,
        icmp_type=3,
        icmp_code=1,
        icmp_error=True,
        icmp_quoted_flow={
            "source_ip": "10.0.0.10",
            "destination_ip": "203.0.113.10",
            "source_port": 50000,
            "destination_port": 443,
            "protocol": "TCP",
        },
        packet_evidence_complete=True,
    ).model_dump(mode="json")
    (trimmed,), _ = limit_flow_records([record], 1)
    parsed = FlowRecord.model_validate(trimmed)
    assert parsed.packet_evidence_complete is False
    assert parsed.icmp_error is False
    assert parsed.icmp_type is parsed.icmp_code is parsed.icmp_quoted_flow is None


def test_packet_limit_clears_partial_flow_network_identity_metadata() -> None:
    limited, _summary = limit_flow_records(
        [
            tcp_record(
                packet_count=10,
                total_bytes=1001,
                packet_sizes=[60, 64, 72],
                average_packet_size=100.1,
                hop_limit_min=48,
                hop_limit_max=64,
                hop_limit_mode=64,
                hop_limit_distinct_count=3,
                ip_id_observed_count=10,
                ip_id_zero_count=2,
                ip_id_distinct_count=8,
                ip_id_monotonic_transitions=7,
                ip_id_transition_count=9,
            )
        ],
        3,
    )

    item = limited[0]
    assert item["total_bytes"] == 300
    assert item["average_packet_size"] == 100.0
    assert item["packet_sizes"] == []
    assert item["hop_limit_min"] is None
    assert item["hop_limit_max"] is None
    assert item["hop_limit_mode"] is None
    assert item["hop_limit_distinct_count"] == 0
    assert item["ip_id_observed_count"] == 0
    assert item["ip_id_zero_count"] == 0
    assert item["ip_id_distinct_count"] == 0
    assert item["ip_id_monotonic_transitions"] == 0
    assert item["ip_id_transition_count"] == 0
    assert item["ip_id_values_truncated"] is True
    FlowRecord.model_validate(item)


@pytest.mark.parametrize(
    "observations",
    [
        [{"offset_us": -1, "sequence": 1}],
        [{"offset_us": 0, "sequence": 2**32}],
        [{"offset_us": index, "sequence": 1} for index in range(17)],
        [{"offset_us": 2, "sequence": 1}, {"offset_us": 1, "sequence": 1}],
    ],
)
def test_flow_record_rejects_invalid_syn_observations(
    observations: list[dict[str, int]],
) -> None:
    with pytest.raises(ValidationError):
        FlowRecord.model_validate(
            tcp_record(
                tcp_syn_count=len(observations),
                tcp_syn_only_count=len(observations),
                tcp_syn_only_observations=observations,
            )
        )


def test_flow_record_rejects_complete_syn_observation_count_mismatch() -> None:
    with pytest.raises(ValidationError, match="must match SYN-only count"):
        FlowRecord.model_validate(
            tcp_record(
                tcp_syn_count=2,
                tcp_syn_only_count=2,
                tcp_syn_only_observations=[{"offset_us": 0, "sequence": 1}],
            )
        )


def test_packet_limit_does_not_mutate_original_nested_tcp_flags() -> None:
    original = tcp_record(packet_count=10, tcp_flags={"syn": 1, "ack": 1})

    limited, _summary = limit_flow_records([original], 3)

    assert original["tcp_flags"] == {"syn": 1, "ack": 1}
    assert limited[0]["tcp_flags"] == {}
