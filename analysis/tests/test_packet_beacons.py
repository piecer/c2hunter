"""Byte-PCAP regressions: cadence counts exchanges, not handshake packets."""

import struct
from dataclasses import fields, replace
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

import pytest

from c2hunter_analysis.detectors import (
    PeriodicBeaconDetector,
    SingleHostCompositeBeaconDetector,
    run_detectors,
)
from c2hunter_analysis.domain import AnalysisContext, Flow, normalize_tcp_syn_observations
from c2hunter_analysis.pcap import parse_pcap
from c2hunter_analysis.scoring import score_candidates

START = datetime(2026, 7, 20, tzinfo=UTC)
HOST = "10.0.0.1"
PEER = "203.0.113.44"
# offset, inbound, flags, payload, sequence, acknowledgment
EXCHANGE = (
    (0, False, 2, b"", 1000, 0),
    (0.1, True, 18, b"", 2000, 1001),
    (0.2, False, 16, b"", 1001, 2001),
    (0.3, False, 24, b"request", 1001, 2001),
    (1.3, True, 24, b"response", 2001, 1008),
    (1.4, False, 16, b"", 1008, 2009),
)


def packet_context(times=(0, 30, 60, 90, 120, 150), *, exchanges=None, port=443, persistent=False):
    raw = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for index, second in enumerate(times):
        exchange = EXCHANGE if exchanges is None else exchanges[index]
        for offset, inbound, flags, payload, seq, ack in exchange:
            src, dst = (PEER, HOST) if inbound else (HOST, PEER)
            client_port = 50000 if persistent else 50000 + index
            sport, dport = (port, client_port) if inbound else (client_port, port)
            tcp = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 65535, 0, 0)
            tcp += payload
            ip = struct.pack(
                "!BBHHHBBH4s4s",
                0x45,
                0,
                20 + len(tcp),
                1,
                0,
                64,
                6,
                0,
                ip_address(src).packed,
                ip_address(dst).packed,
            )
            frame = bytes.fromhex("0200000000020200000000010800") + ip + tcp
            micros = round((second + offset) * 1_000_000)
            raw.extend(
                struct.pack(
                    "<IIII",
                    int(START.timestamp()) + micros // 1_000_000,
                    micros % 1_000_000,
                    len(frame),
                    len(frame),
                )
            )
            raw.extend(frame)
    parsed = parse_pcap(
        bytes(raw),
        sensor_id="s1",
        internal_networks=["10.0.0.0/8"],
        retain_packet_bytes=False,
    )
    allowed = {field.name for field in fields(Flow)}
    flows = []
    for record in parsed.records:
        values = {key: value for key, value in record.items() if key in allowed}
        if isinstance(values["timestamp"], str):
            values["timestamp"] = datetime.fromisoformat(values["timestamp"])
        values["packet_sizes"] = tuple(values.get("packet_sizes", ()))
        values["tcp_syn_only_observations"] = normalize_tcp_syn_observations(
            values.get("tcp_syn_only_observations")
        )
        flows.append(Flow(**values))
    return AnalysisContext(
        "packet-beacons",
        START,
        START + timedelta(hours=1),
        flows,
        internal_cidrs=("10.0.0.0/8",),
    )


def test_real_six_connections_36_packets_produce_one_beacon_per_detector():
    context = packet_context()
    original = tuple(context.flows)
    assert len(original) == 36
    evidence = run_detectors(context)
    for name in ("periodic_beacon", "single_host_composite_beacon"):
        selected = [item for item in evidence if item.detector == name]
        assert len(selected) == 1
        assert selected[0].metrics["period_seconds"] == 30
    periodic = next(item for item in evidence if item.detector == "periodic_beacon")
    single = next(item for item in evidence if item.detector == "single_host_composite_beacon")
    assert periodic.metrics["sample_count"] == 36
    assert periodic.metrics["event_count"] == 12  # six per direction
    assert single.metrics["sample_count"] == 24
    assert single.metrics["event_count"] == 6
    assert single.metrics["average_packets"] == 4
    assert single.last_seen == START + timedelta(seconds=151.4)
    quality = next(item for item in evidence if item.type == "TCP_SESSION_QUALITY")
    assert quality.metrics["sample_count"] == 36
    assert score_candidates(evidence)[0].score >= 40
    assert tuple(context.flows) == original


def test_stream_support_counts_events_not_duplicate_packet_rows():
    # The six-event s1 stream has more packet rows than the seven-event s2
    # stream. Packet multiplication must not win the cadence tie-break.
    first = packet_context()
    second = packet_context(times=(0, 30, 60, 90, 120, 150, 180))
    extra = [
        replace(flow, sensor_id="s2", packet_count=3, payload_length=7)
        for flow in second.flows
        if flow.tcp_syn_only_count
    ]
    analysis = replace(first, flows=list(first.flows) + extra)
    evidence = SingleHostCompositeBeaconDetector().analyze(analysis)
    assert evidence[0].sensors == ("s2",)
    assert evidence[0].metrics["event_count"] == 7


@pytest.mark.parametrize("period", [6.6, 7, 7.4])
def test_actual_anchor_cadence_cannot_be_erased_by_five_second_rounding(period):
    flows = [
        Flow(
            "s1",
            START + timedelta(seconds=index * cadence),
            host,
            PEER,
            50000 + index,
            443,
            "TCP",
            "OUTBOUND",
            packet_count=3,
            total_bytes=240,
            packet_sizes=(80, 80, 80),
            payload_length=40,
            tcp_flags_observed=True,
            tcp_syn_count=1,
            tcp_syn_only_count=1,
            tcp_ack_count=2,
            tcp_ack_only_count=2,
        )
        for host, cadence in ((HOST, period), ("10.0.0.2", 30), ("10.0.0.3", 30))
        for index in range(6)
    ]
    analysis = replace(packet_context(), flows=flows)
    evidence = PeriodicBeaconDetector().analyze(analysis)
    assert len(evidence) == 1
    assert evidence[0].metrics["period_seconds"] == period
    assert evidence[0].hosts == (HOST,)
    assert score_candidates(run_detectors(analysis))[0].score >= 50


@pytest.mark.parametrize("port", [443, 80, 8443])
@pytest.mark.parametrize("period, scale", [(30, 1), (0.5, 0.01)])
def test_packet_bursts_are_port_independent_and_preserve_subsecond_cadence(port, period, scale):
    exchanges = [
        tuple(
            (offset * scale, inbound, flags, payload, seq, ack)
            for offset, inbound, flags, payload, seq, ack in EXCHANGE
        )
        for _ in range(6)
    ]
    analysis = packet_context(
        times=tuple(i * period for i in range(6)), exchanges=exchanges, port=port
    )
    for detector in (PeriodicBeaconDetector(), SingleHostCompositeBeaconDetector()):
        evidence = detector.analyze(analysis)
        assert len(evidence) == 1
        assert evidence[0].metrics["period_seconds"] == period
        assert detector.analyze(replace(analysis, flows=list(reversed(analysis.flows)))) == evidence


@pytest.mark.parametrize("count", [1, 2, 3, 4])
def test_packet_rows_cannot_substitute_for_minimum_independent_events(count):
    analysis = packet_context(times=tuple(i * 30 for i in range(count)))
    for detector in (PeriodicBeaconDetector(), SingleHostCompositeBeaconDetector()):
        assert detector.analyze(analysis) == []


@pytest.mark.parametrize("times", [(0, 7, 27, 100, 210, 500), (0, 30, 60, 90, 120, 700)])
def test_irregular_packet_bursts_do_not_gain_regular_cadence(times):
    analysis = packet_context(times=times)
    assert PeriodicBeaconDetector().analyze(analysis) == []
    assert SingleHostCompositeBeaconDetector().analyze(analysis) == []


def test_payload_free_handshake_trains_are_not_normalized_as_application_events():
    analysis = packet_context(exchanges=[EXCHANGE[:3]] * 6)
    assert PeriodicBeaconDetector().analyze(analysis) == []
    assert SingleHostCompositeBeaconDetector().analyze(analysis) == []


def test_packet_burst_minimum_and_cv_parameters_still_apply():
    analysis = packet_context(times=(0, 29, 61, 90, 122, 150))
    for detector in (PeriodicBeaconDetector(), SingleHostCompositeBeaconDetector()):
        assert len(detector.analyze(analysis)) == 1
        assert detector.analyze(replace(analysis, parameters={"maximum_beacon_cv": 0.01})) == []
        assert detector.analyze(replace(analysis, parameters={"periodicity_min_samples": 7})) == []


def test_retransmissions_remain_rows_but_never_add_independent_events_or_bonus():
    exchanges = [tuple(sorted(EXCHANGE + (EXCHANGE[3], EXCHANGE[4]))) for _ in range(6)]
    analysis = packet_context(exchanges=exchanges)
    baseline = run_detectors(packet_context())
    evidence = run_detectors(analysis)
    for name in ("periodic_beacon", "single_host_composite_beacon"):
        item = next(item for item in evidence if item.detector == name)
        previous = next(item for item in baseline if item.detector == name)
        assert item.metrics["event_count"] == previous.metrics["event_count"]
        assert item.contribution == previous.contribution
        assert item.metrics["sample_count"] > previous.metrics["sample_count"]
    assert (
        next(item for item in evidence if item.detector == "single_host_composite_beacon").metrics[
            "average_packets"
        ]
        == 5
    )


def test_bulk_packet_bursts_do_not_pass_low_volume_by_counting_rows_as_events():
    exchange = tuple(
        sorted(
            EXCHANGE
            + tuple(
                (0.4 + index * 0.01, inbound, 24, b"small", 1100 + index, 2001)
                for inbound in (False, True)
                for index in range(12)
            )
        )
    )
    analysis = packet_context(exchanges=[exchange] * 6)
    periodic = PeriodicBeaconDetector().analyze(analysis)
    assert len(periodic) == 1  # timing alone is deliberately not a low-volume claim
    assert periodic[0].metrics["event_count"] == 12
    assert periodic[0].metrics["sample_count"] == len(analysis.flows)
    assert SingleHostCompositeBeaconDetector().analyze(analysis) == []


def test_variable_ciphertext_with_stable_small_sizes_can_qualify_without_hash_match():
    exchanges = [
        tuple(
            (offset, inbound, flags, bytes([index + 1]) * len(payload), seq, ack)
            for offset, inbound, flags, payload, seq, ack in EXCHANGE
        )
        for index in range(6)
    ]
    analysis = packet_context(exchanges=exchanges)
    item = SingleHostCompositeBeaconDetector().analyze(analysis)[0]
    assert item.metrics["payload_stability"] < 0.60
    assert item.metrics["size_coefficient_of_variation"] <= 0.20


def test_variable_large_payload_sizes_cannot_hide_behind_regular_handshakes():
    exchanges = [
        tuple(
            (
                offset,
                inbound,
                flags,
                bytes([index + 1]) * ((index + 1) * 200) if payload else b"",
                seq,
                ack,
            )
            for offset, inbound, flags, payload, seq, ack in EXCHANGE
        )
        for index in range(6)
    ]
    analysis = packet_context(exchanges=exchanges)
    assert len(PeriodicBeaconDetector().analyze(analysis)) == 1
    assert SingleHostCompositeBeaconDetector().analyze(analysis) == []


def test_persistent_connection_keeps_multiple_data_records_in_each_event():
    exchanges = [
        tuple(
            sorted(
                (EXCHANGE[:3] if index == 0 else ())
                + (
                    (0.3, False, 24, bytes([index + 1]) * 7, 1001 + index * 14, 2001 + index * 8),
                    (0.4, False, 24, bytes([index + 11]) * 7, 1008 + index * 14, 2001 + index * 8),
                    (1.3, True, 24, bytes([index + 21]) * 8, 2001 + index * 8, 1015 + index * 14),
                    (1.4, False, 16, b"", 1015 + index * 14, 2009 + index * 8),
                )
            )
        )
        for index in range(6)
    ]
    analysis = packet_context(exchanges=exchanges, persistent=True)
    original = tuple(analysis.flows)
    for detector in (PeriodicBeaconDetector(), SingleHostCompositeBeaconDetector()):
        item = detector.analyze(analysis)[0]
        assert item.metrics["period_seconds"] == pytest.approx(30, abs=0.3)
        assert item.metrics["event_count"] >= 6
        assert item.metrics["sample_count"] > item.metrics["event_count"]
    assert tuple(analysis.flows) == original


@pytest.mark.parametrize("gating", [True, False])
def test_packet_control_floods_stay_suppressed_before_event_normalization(gating):
    exchanges = [
        tuple((index * 0.001, False, 2, b"", 1000 + index, 0) for index in range(40))
        for _ in range(6)
    ]
    analysis = packet_context(times=(0, 0.1, 0.2, 0.3, 0.4, 0.5), exchanges=exchanges)
    analysis = replace(analysis, parameters={"tcp_session_gating_enabled": gating})
    assert run_detectors(analysis) == []


def test_unanswered_packet_connections_are_not_rehabilitated_by_event_normalization():
    # PSH without ACK: an ACK-bearing payload is already a completion signal
    # under the existing session policy, so it is not an unanswered control.
    exchanges = [((0, False, 2, b"", 1000, 0), (0.3, False, 8, b"data", 1001, 0))] * 6
    analysis = packet_context(exchanges=exchanges)
    analysis = replace(analysis, parameters={"tcp_require_established_outbound": True})
    assert run_detectors(analysis) == []


def test_long_or_poorly_separated_bursts_are_not_adaptively_fitted():
    for scale, period in ((3, 60), (1, 5)):
        exchanges = [
            tuple(
                (offset * scale, inbound, flags, payload, seq, ack)
                for offset, inbound, flags, payload, seq, ack in EXCHANGE
            )
            for _ in range(6)
        ]
        analysis = packet_context(times=tuple(i * period for i in range(6)), exchanges=exchanges)
        assert PeriodicBeaconDetector().analyze(analysis) == []
        assert SingleHostCompositeBeaconDetector().analyze(analysis) == []
