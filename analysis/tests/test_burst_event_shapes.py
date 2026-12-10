"""Composite beacons compare complete, conservatively partitioned exchanges."""

import statistics
from dataclasses import replace

import pytest
from test_packet_beacons import EXCHANGE, START, packet_context

from c2hunter_analysis.detectors import (
    PeriodicBeaconDetector,
    SingleHostCompositeBeaconDetector,
    run_detectors,
)
from c2hunter_analysis.scoring import score_candidates


def exchanges_with_payload_sizes(sizes):
    """Keep all control rows and valid sequence/ACK offsets; vary payload content."""
    return [
        tuple(
            (
                offset,
                inbound,
                flags,
                bytes([index + 1]) * size if payload else b"",
                {1008: 1001 + size}.get(seq, seq),
                {1008: 1001 + size, 2009: 2001 + size}.get(ack, ack),
            )
            for offset, inbound, flags, payload, seq, ack in EXCHANGE
        )
        for index, size in enumerate(sizes)
    ]


@pytest.mark.parametrize("port", [80, 443])
@pytest.mark.parametrize("enabled", [False, True])
def test_stable_mixed_packet_sizes_retain_composite_exchange_evidence(port, enabled):
    analysis = replace(
        packet_context(exchanges=exchanges_with_payload_sizes([200] * 6), port=port),
        parameters={"single_host_detection_enabled": enabled},
    )
    original = tuple(analysis.flows)
    evidence = run_detectors(analysis)
    single = [item for item in evidence if item.type == "SINGLE_HOST_BEACON"]
    assert len(single) == 1
    item = single[0]
    assert item.metrics["period_seconds"] == 30
    assert item.metrics["sample_count"] == 24
    assert item.metrics["event_count"] == 6
    assert item.metrics["average_packets"] == 4
    assert item.metrics["payload_stability"] < 0.60
    sizes = [
        size for flow in original if flow.direction == "OUTBOUND" for size in flow.packet_sizes
    ]
    assert item.metrics["size_coefficient_of_variation"] == pytest.approx(
        statistics.pstdev(sizes) / statistics.fmean(sizes)
    )
    assert item.metrics["size_coefficient_of_variation"] > 0.20
    assert item.metrics["event_size_coefficient_of_variation"] == 0

    assert item.metrics["event_payload_coefficient_of_variation"] == 0
    assert item.first_seen == START
    assert item.last_seen == max(
        flow.timestamp for flow in original if flow.direction == "OUTBOUND"
    )
    assert item.contribution == 35
    assert score_candidates(evidence, single_host_detection_enabled=enabled)[0].score == (
        65 if enabled else 55
    )
    assert tuple(analysis.flows) == original
    assert (
        SingleHostCompositeBeaconDetector().analyze(
            replace(analysis, flows=list(reversed(analysis.flows)))
        )
        == single
    )


@pytest.mark.parametrize("port", [80, 443])
@pytest.mark.parametrize(
    "times,sizes",
    [
        ((0, 30, 60, 90, 120, 150), (200, 400, 600, 800, 1000, 1200)),
        ((0, 7, 27, 100, 210, 500), (200,) * 6),
    ],
)
def test_exchange_shape_does_not_rehabilitate_variable_volume_or_irregular_timing(
    port, times, sizes
):
    analysis = replace(
        packet_context(times=times, exchanges=exchanges_with_payload_sizes(sizes), port=port),
        parameters={"single_host_detection_enabled": True},
    )
    assert SingleHostCompositeBeaconDetector().analyze(analysis) == []


def test_packet_event_shape_does_not_change_aggregate_flow_shape_semantics():
    from test_directional_beacons import context, requests

    rows = [replace(row, packet_sizes=(54, 254), total_bytes=308) for row in requests()]
    analysis = context(rows, single_host_detection_enabled=True)
    assert len(PeriodicBeaconDetector().analyze(analysis)) == 1
    assert SingleHostCompositeBeaconDetector().analyze(analysis) == []


def test_persistent_connection_mixed_sizes_keeps_all_records_and_counts_events():
    exchanges = [
        tuple(
            sorted(
                (EXCHANGE[:3] if index == 0 else ())
                + (
                    (
                        0.3,
                        False,
                        24,
                        bytes([index + 1]) * 200,
                        1001 + index * 400,
                        2001 + index * 200,
                    ),
                    (
                        0.4,
                        False,
                        24,
                        bytes([index + 11]) * 200,
                        1201 + index * 400,
                        2001 + index * 200,
                    ),
                    (
                        1.3,
                        True,
                        24,
                        bytes([index + 21]) * 200,
                        2001 + index * 200,
                        1401 + index * 400,
                    ),
                    (1.4, False, 16, b"", 1401 + index * 400, 2201 + index * 200),
                )
            )
        )
        for index in range(6)
    ]
    analysis = packet_context(exchanges=exchanges, persistent=True)
    original = tuple(analysis.flows)
    item = SingleHostCompositeBeaconDetector().analyze(analysis)[0]
    assert item.metrics["event_count"] == 6
    assert item.metrics["sample_count"] > item.metrics["event_count"]
    assert item.metrics["period_seconds"] == pytest.approx(30, abs=0.3)
    assert item.metrics["event_size_coefficient_of_variation"] < 0.20
    assert item.metrics["size_coefficient_of_variation"] > 0.20
    assert tuple(analysis.flows) == original


def test_many_shape_qualified_streams_keep_one_bounded_best_composite():
    analysis = replace(
        packet_context(exchanges=exchanges_with_payload_sizes([200] * 6)),
        parameters={"single_host_detection_enabled": True},
    )
    rows = [
        replace(row, sensor_id=sensor) for sensor in ("s1", "s2", "s3") for row in analysis.flows
    ]
    analysis = replace(analysis, flows=rows)
    evidence = SingleHostCompositeBeaconDetector().analyze(analysis)
    assert len(evidence) == 1
    assert evidence[0].sensors == ("s1",)
    assert evidence[0].metrics["sample_count"] == 24
    assert evidence[0].contribution == 35
    assert (
        SingleHostCompositeBeaconDetector().analyze(replace(analysis, flows=list(reversed(rows))))
        == evidence
    )


def test_missing_event_bytes_cannot_supply_positive_shape_evidence():
    analysis = packet_context(exchanges=exchanges_with_payload_sizes([200] * 6))
    analysis = replace(analysis, flows=[replace(row, total_bytes=0) for row in analysis.flows])
    assert SingleHostCompositeBeaconDetector().analyze(analysis) == []


@pytest.mark.parametrize("stable_total_bytes", [False, True])
def test_event_shape_checks_both_complete_bytes_and_payload_volume(stable_total_bytes):
    # Four 54-byte control packets exactly offset 216 bytes of payload.
    # Constant total bytes must not conceal changing application volume, and
    # constant application volume must not conceal changing control volume.
    sizes = [200, 416] * 3 if stable_total_bytes else [200] * 6
    exchanges = []
    for index, (size, exchange) in enumerate(
        zip(sizes, exchanges_with_payload_sizes(sizes), strict=True)
    ):
        extras = (4 if stable_total_bytes else 8) if index % 2 == 0 else 0
        controls = tuple(
            (
                (1.35 if inbound else 0.5) + number * 0.05,
                inbound,
                16,
                b"",
                (2001 if inbound else 1001) + size,
                (1001 if inbound else 2001) + size,
            )
            for inbound in (False, True)
            for number in range(extras)
        )
        exchanges.append(tuple(sorted(exchange + controls)))
    analysis = packet_context(exchanges=exchanges)
    assert len(PeriodicBeaconDetector().analyze(analysis)) == 1
    assert SingleHostCompositeBeaconDetector().analyze(analysis) == []


def test_stable_bulk_exchanges_do_not_bypass_original_average_packet_bound():
    exchanges = [
        tuple(
            sorted(
                exchange
                + tuple(
                    (
                        0.4 + number * 0.01,
                        inbound,
                        24,
                        bytes([index + 1]) * 200,
                        3000 + number * 200,
                        1001,
                    )
                    for inbound in (False, True)
                    for number in range(12)
                )
            )
        )
        for index, exchange in enumerate(exchanges_with_payload_sizes([200] * 6))
    ]
    analysis = packet_context(exchanges=exchanges)
    assert len(PeriodicBeaconDetector().analyze(analysis)) == 1
    assert SingleHostCompositeBeaconDetector().analyze(analysis) == []


@pytest.mark.parametrize("gating", [False, True])
@pytest.mark.parametrize("flag", [2, 1, 4], ids=["syn", "fin", "rst"])
def test_event_shape_never_rehabilitates_packet_control_floods(gating, flag):
    exchanges = [
        tuple((index * 0.001, False, flag, b"", 1000 + index, 0) for index in range(40))
        for _ in range(6)
    ]
    analysis = replace(
        packet_context(times=(0, 0.1, 0.2, 0.3, 0.4, 0.5), exchanges=exchanges),
        parameters={"single_host_detection_enabled": True, "tcp_session_gating_enabled": gating},
    )
    assert run_detectors(analysis) == []
