"""Beacon cadence belongs to a directional service stream, not a whole peer."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from c2hunter_analysis.detectors import (
    TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION,
    NonWellKnownPortDetector,
    PeriodicBeaconDetector,
    SingleHostCompositeBeaconDetector,
    run_detectors,
)
from c2hunter_analysis.domain import AnalysisContext, Flow
from c2hunter_analysis.scoring import score_candidates

START = datetime(2026, 7, 20, tzinfo=UTC)
HOST = "10.0.0.1"
PEER = "203.0.113.44"


def requests(port: int = 443, times: tuple[float, ...] = (0, 30, 60, 90, 120, 150)) -> list[Flow]:
    return [
        Flow(
            "s1",
            START + timedelta(seconds=second),
            HOST,
            PEER,
            50000 + index,
            port,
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
        for index, second in enumerate(times)
    ]


def responses(rows: list[Flow], delays: tuple[float, ...] = (1,)) -> list[Flow]:
    return [
        replace(
            row,
            timestamp=row.timestamp + timedelta(seconds=delay),
            source_ip=row.destination_ip,
            destination_ip=row.source_ip,
            source_port=row.destination_port,
            destination_port=row.source_port,
            direction="INBOUND",
            packet_count=2,
            total_bytes=160,
            packet_sizes=(80, 80),
            tcp_syn_count=1,
            tcp_syn_only_count=0,
            tcp_syn_ack_count=1,
            tcp_ack_count=2,
            tcp_ack_only_count=1,
        )
        for row in rows
        for delay in delays
    ]


def context(rows: list[Flow], **parameters: object) -> AnalysisContext:
    return AnalysisContext(
        "directional-beacons",
        START,
        START + timedelta(hours=1),
        rows,
        internal_cidrs=("10.0.0.0/8",),
        parameters=parameters,
    )


@pytest.mark.parametrize("port", [443, 8443])
def test_request_response_periodicity_uses_directional_intervals(port: int) -> None:
    outgoing = requests(port)
    rows = outgoing + responses(outgoing)
    evidence = PeriodicBeaconDetector().analyze(context(rows))

    assert len(evidence) == 1
    item = evidence[0]
    assert item.metrics["period_seconds"] == 30
    assert item.metrics["coefficient_of_variation"] == 0
    assert item.metrics["sample_count"] == 12
    assert item.metrics["matching_hosts"] == 1
    assert item.hosts == (HOST,)
    assert item.first_seen == START
    assert item.last_seen == START + timedelta(seconds=151)
    assert item.contribution == 15


@pytest.mark.parametrize("port, expected_score", [(443, 55), (8443, 80)])
def test_single_host_uses_one_best_stream_without_losing_session_context(
    port: int,
    expected_score: int,
) -> None:
    outgoing = requests(port)
    incoming = [replace(row, packet_count=20) for row in responses(outgoing)]
    rows = outgoing + incoming
    evidence = run_detectors(context(rows))
    single = [item for item in evidence if item.detector == "single_host_composite_beacon"]

    assert len(single) == 1
    assert single[0].metrics["sample_count"] == 6
    assert single[0].metrics["average_packets"] == 3
    assert single[0].metrics["period_seconds"] == 30
    assert single[0].first_seen == START
    assert single[0].last_seen == START + timedelta(seconds=150)
    assert single[0].contribution == 35
    quality = next(item for item in evidence if item.type == "TCP_SESSION_QUALITY")
    assert quality.metrics["sample_count"] == 12
    assert quality.contribution == 15
    assert score_candidates(evidence)[0].score == expected_score
    assert SingleHostCompositeBeaconDetector().analyze(context(list(reversed(rows)))) == single


def test_unrelated_regular_stream_does_not_erase_or_contaminate_best_cadence() -> None:
    outgoing = requests()
    other = [
        replace(row, sensor_id="s2", packet_sizes=(5000,), total_bytes=5000)
        for row in requests(8443, (0, 90, 180, 270, 360, 450))
    ]
    rows = outgoing + other
    evidence = PeriodicBeaconDetector().analyze(context(rows))

    assert len(evidence) == 1
    item = evidence[0]
    assert item.metrics["period_seconds"] == 30
    assert item.metrics["sample_count"] == 6
    assert item.metrics["matching_hosts"] == 1
    assert item.metrics["distinct_sensors"] == 1
    assert item.metrics["size_similarity"] == 1
    assert item.sensors == ("s1",)
    assert item.last_seen == START + timedelta(seconds=150)
    assert PeriodicBeaconDetector().analyze(context(list(reversed(rows)))) == evidence


def test_directional_semantics_are_versioned_without_bumping_other_detectors() -> None:
    analysis = context(requests(8443))
    for detector in (PeriodicBeaconDetector(), SingleHostCompositeBeaconDetector()):
        assert detector.version != TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION
        assert detector.analyze(analysis)[0].version == detector.version
    unchanged = NonWellKnownPortDetector()
    assert unchanged.version == TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION
    assert unchanged.analyze(analysis)[0].version == unchanged.version


@pytest.mark.parametrize("direction", ["UNKNOWN", "BIDIRECTIONAL"])
def test_ambiguous_direction_keeps_network_role_sides_separate(direction: str) -> None:
    outgoing = requests()
    rows = [replace(row, direction=direction) for row in outgoing + responses(outgoing)]
    for detector in (PeriodicBeaconDetector(), SingleHostCompositeBeaconDetector()):
        evidence = detector.analyze(context(rows))
        assert len(evidence) == 1
        assert evidence[0].metrics["period_seconds"] == 30


@pytest.mark.parametrize("dimension", ["sensor", "port", "protocol", "direction", "host"])
def test_sparse_streams_cannot_pool_samples_into_an_artificial_beacon(dimension: str) -> None:
    rows = requests()
    for index in (1, 3, 5):
        row = rows[index]
        if dimension == "sensor":
            rows[index] = replace(row, sensor_id="s2")
        elif dimension == "port":
            rows[index] = replace(row, destination_port=8443)
        elif dimension == "protocol":
            rows[index] = replace(row, protocol="UDP")
        elif dimension == "host":
            rows[index] = replace(row, source_ip="10.0.0.2")
        else:
            rows[index] = replace(responses([row], (0,))[0], bidirectional=True)
    for detector in (PeriodicBeaconDetector(), SingleHostCompositeBeaconDetector()):
        assert detector.analyze(context(rows)) == []


@pytest.mark.parametrize("port", [443, 8443])
def test_response_bursts_do_not_contaminate_request_shape_or_sample_count(port: int) -> None:
    outgoing = requests(port)
    incoming = [
        replace(row, packet_sizes=(20, 5000), packet_count=20, total_bytes=5020)
        for row in responses(outgoing, (1, 1.1, 1.2))
    ]
    analysis = context(outgoing + incoming)
    periodic = PeriodicBeaconDetector().analyze(analysis)[0]
    single = SingleHostCompositeBeaconDetector().analyze(analysis)[0]
    for item in (periodic, single):
        assert item.metrics["sample_count"] == 6
        assert item.last_seen == START + timedelta(seconds=150)
    assert periodic.metrics["size_similarity"] == 1
    assert single.metrics["size_coefficient_of_variation"] == 0
    quality = next(item for item in run_detectors(analysis) if item.type == "TCP_SESSION_QUALITY")
    assert quality.metrics["sample_count"] == 24


@pytest.mark.parametrize("port", [443, 8443])
def test_directional_jitter_respects_existing_cv_threshold(port: int) -> None:
    outgoing = requests(port, (0, 29, 61, 90, 122, 150))
    rows = outgoing + responses(outgoing)
    for detector in (PeriodicBeaconDetector(), SingleHostCompositeBeaconDetector()):
        evidence = detector.analyze(context(rows))
        assert len(evidence) == 1
        assert 0 < evidence[0].metrics["coefficient_of_variation"] < 0.30
        assert detector.analyze(context(rows, maximum_beacon_cv=0.01)) == []


@pytest.mark.parametrize("port", [443, 8443])
def test_irregular_requests_and_responses_do_not_receive_beacon_evidence(port: int) -> None:
    outgoing = requests(port, (0, 1, 8, 50, 120, 300))
    analysis = context(outgoing + responses(outgoing))
    for detector in (PeriodicBeaconDetector(), SingleHostCompositeBeaconDetector()):
        assert detector.analyze(analysis) == []
    if port == 443:
        # Session quality alone still cannot create a candidate on a standard port.
        assert run_detectors(analysis) == []


def test_multiple_matching_streams_count_unique_hosts_without_extra_single_host_bonus() -> None:
    rows = []
    for host in (HOST, "10.0.0.2", "10.0.0.3"):
        outgoing = [replace(row, source_ip=host) for row in requests()]
        rows.extend(outgoing + responses(outgoing))
    analysis = context(rows)
    evidence = PeriodicBeaconDetector().analyze(analysis)
    assert len(evidence) == 1
    assert evidence[0].metrics["matching_hosts"] == 3
    assert evidence[0].metrics["sample_count"] == 36
    assert len(evidence[0].hosts) == 3
    assert evidence[0].contribution == 15
    assert SingleHostCompositeBeaconDetector().analyze(analysis) == []


def test_many_streams_of_one_host_emit_one_fixed_bonus_per_detector() -> None:
    rows = []
    for sensor in ("s1", "s2"):
        for port in (443, 8443):
            outgoing = [replace(row, sensor_id=sensor) for row in requests(port)]
            rows.extend(outgoing + responses(outgoing))
    detectors = (PeriodicBeaconDetector(), SingleHostCompositeBeaconDetector())
    evidence = run_detectors(context(rows), detectors)
    assert len(evidence) == 2
    assert [item.contribution for item in evidence] == [15, 35]
    assert evidence[0].metrics["matching_hosts"] == 1
    assert evidence[0].metrics["sample_count"] == len(rows)
    assert evidence[1].metrics["sample_count"] == 6
    assert score_candidates(evidence)[0].score == 40
    assert run_detectors(context(list(reversed(rows))), detectors) == evidence


@pytest.mark.parametrize("gating", [True, False])
@pytest.mark.parametrize("flag", ["syn", "fin", "rst"])
def test_control_flood_is_suppressed_before_directional_cadence(flag: str, gating: bool) -> None:
    rows = [
        replace(
            row,
            timestamp=START + timedelta(seconds=index / 10),
            packet_count=40,
            payload_length=None,
            packet_sizes=(),
            total_bytes=2400,
            tcp_flags={flag: 40},
            tcp_flags_observed=True,
            tcp_syn_count=0,
            tcp_syn_only_count=0,
            tcp_ack_count=0,
            tcp_ack_only_count=0,
        )
        for index, row in enumerate(requests())
    ]
    assert run_detectors(context(rows, tcp_session_gating_enabled=gating)) == []


def test_unanswered_tcp_is_not_rehabilitated_by_directional_cadence() -> None:
    rows = [
        replace(
            row,
            payload_length=None,
            tcp_ack_count=0,
            tcp_ack_only_count=0,
            packet_count=1,
            packet_sizes=(60,),
            total_bytes=60,
        )
        for row in requests()
    ]
    assert run_detectors(context(rows, tcp_require_established_outbound=True)) == []


def test_mixed_flood_udp_ack_and_tcp_payload_keep_only_qualified_stream_samples() -> None:
    outgoing = requests()
    flood = [
        replace(
            row,
            source_port=51000,
            timestamp=START + timedelta(seconds=index / 10),
            packet_count=400,
            total_bytes=24000,
            payload_length=None,
            packet_sizes=(),
            tcp_flags={"syn": 400},
            tcp_syn_count=400,
            tcp_syn_only_count=400,
            tcp_ack_count=0,
            tcp_ack_only_count=0,
        )
        for index, row in enumerate(outgoing)
    ]
    udp = [replace(row, protocol="UDP", payload_hash="udp") for row in outgoing]
    ack = [
        replace(
            row,
            destination_port=8443,
            payload_length=None,
            packet_count=1,
            tcp_syn_count=0,
            tcp_syn_only_count=0,
            tcp_ack_count=1,
            tcp_ack_only_count=1,
        )
        for row in requests(times=(0, 1, 8, 50, 120, 300))
    ]
    analysis = context(outgoing + responses(outgoing) + flood + udp + ack)
    periodic = PeriodicBeaconDetector().analyze(analysis)[0]
    single = SingleHostCompositeBeaconDetector().analyze(analysis)[0]
    assert periodic.metrics["sample_count"] == 18
    assert periodic.metrics["matching_hosts"] == 1
    assert single.metrics["sample_count"] == 6
    assert single.metrics["average_packets"] <= 3


def test_outbound_only_443_score_and_minimum_sample_policy_are_preserved() -> None:
    assert score_candidates(run_detectors(context(requests())))[0].score == 45
    outgoing = requests(times=(0, 30, 60, 90))
    rows = outgoing + responses(outgoing)
    for detector in (PeriodicBeaconDetector(), SingleHostCompositeBeaconDetector()):
        assert detector.analyze(context(rows)) == []
        assert len(detector.analyze(context(rows, periodicity_min_samples=4))) == 1
