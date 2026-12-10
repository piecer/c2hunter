"""Exact endpoint targeting must reach every detector without losing replies."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from c2hunter_analysis import c2_input
from c2hunter_analysis.domain import Flow

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def context(rows, **parameters):
    return c2_input.build_context(
        dataset_id="target-data",
        start=NOW,
        end=NOW + timedelta(minutes=5),
        flows=rows,
        selected_sensors=("sensor",),
        internal_cidrs=("10.0.0.0/8", "2001:db8:1::/64"),
        parameters=parameters,
        allowlist=[],
        now=NOW,
    )


def sample():
    return Flow(
        sensor_id="sensor",
        timestamp=NOW,
        source_ip="10.0.0.1",
        destination_ip="203.0.113.1",
        source_port=50000,
        destination_port=443,
        protocol="TCP",
        direction="OUTBOUND",
        tcp_flags={"ack": 1},
        payload_hash="unchanged-evidence",
    )


def test_exact_target_keeps_both_directions_and_excludes_other_hosts():
    request = sample()
    reply = replace(
        request,
        source_ip=request.destination_ip,
        destination_ip=request.source_ip,
        source_port=443,
        destination_port=50000,
        direction="INBOUND",
    )
    other = replace(request, source_ip="10.0.0.10")
    rows = [request, reply, other]
    selected = context(rows, target_ip="10.0.0.1")
    assert selected.flows == [request, reply]
    assert selected.flows[0] is request
    assert rows == [request, reply, other]
    assert context(rows).flows is rows
    assert context(rows, target_ip=None).flows is rows


@pytest.mark.parametrize("target", ["203.0.113.1", "10.0.0.1"])
def test_raw_record_selection_preserves_packet_evidence_and_source(target):
    rows = [
        {"source_ip": "10.0.0.1", "destination_ip": "203.0.113.1", "raw_packet_hex": "aabb"},
        {"source_ip": "203.0.113.1", "destination_ip": "10.0.0.1", "tcp_sequence": 37},
        {"source_ip": "10.0.0.10", "destination_ip": "203.0.113.10"},
    ]
    assert hasattr(c2_input, "select_target_records")
    result = c2_input.select_target_records(rows, {"target_ip": target})
    assert result == rows[:2]
    assert result[0] is rows[0]
    assert len(rows) == 3
    assert c2_input.select_target_records(rows, {}) is rows


def test_target_ipv6_is_compared_by_address_not_spelling():
    row = replace(sample(), source_ip="2001:0db8:0001:0:0:0:0:1")
    selected = context([row, sample()], target_ip="2001:db8:1::1")
    assert selected.flows == [row]
    assert context([row], target_ip="2001:db8:1::2").flows == []


@pytest.mark.parametrize(
    "value", ["", "10.0.0.1/32", "example.test", " 10.0.0.1", "fe80::1%eth0", 1, True, [], {}]
)
def test_target_refuses_nonliteral_or_ambiguous_values(value):
    with pytest.raises(ValueError):
        c2_input.normalize_target_ip(value)
