"""Opt-in host-local C2 hunting must not pool or inflate peer evidence."""

from dataclasses import replace
from datetime import timedelta

import pytest
from test_directional_beacons import HOST, START, context, requests

from c2hunter_analysis.detectors import SingleHostCompositeBeaconDetector, run_detectors
from c2hunter_analysis.scoring import score_candidates


def test_host_mode_recovers_beacon_hidden_by_another_client_on_shared_https_peer() -> None:
    beacon = requests()
    browsing = [
        replace(row, source_ip="10.0.0.2") for row in requests(times=(0, 1, 8, 50, 120, 300))
    ]
    rows = beacon + browsing
    detector = SingleHostCompositeBeaconDetector()
    assert detector.analyze(context(rows)) == []
    evidence = detector.analyze(context(rows, single_host_detection_enabled=True))
    assert len(evidence) == 1
    assert evidence[0].hosts == (HOST,)
    assert evidence[0].metrics["period_seconds"] == 30
    assert evidence[0].metrics["sample_count"] == len(beacon)
    assert evidence[0].contribution == 35
    assert (
        detector.analyze(context(list(reversed(rows)), single_host_detection_enabled=True))
        == evidence
    )


def test_opt_in_evidence_records_host_scope_and_benign_polling_risk() -> None:
    detector = SingleHostCompositeBeaconDetector()
    ordinary = detector.analyze(context(requests()))[0]
    enabled = detector.analyze(context(requests(), single_host_detection_enabled=True))[0]
    assert "detection_scope" not in ordinary.metrics
    assert ordinary.warnings == ()
    assert enabled.metrics["detection_scope"] == "HOST"
    assert enabled.metrics["internal_host"] == HOST
    assert enabled.metrics["service_port"] == 443
    assert "single_host_hunting_mode" in enabled.warnings
    assert "benign_periodic_traffic_possible" in enabled.warnings
    assert enabled.version == detector.version


@pytest.mark.parametrize("value", [False, None, 1, "true", "false"])
def test_only_explicit_true_enables_host_local_search(value: object) -> None:
    rows = requests() + [replace(row, source_ip="10.0.0.2") for row in requests()]
    assert (
        SingleHostCompositeBeaconDetector().analyze(
            context(rows, single_host_detection_enabled=value)
        )
        == []
    )


@pytest.mark.parametrize("dimension", ["host", "sensor", "port", "protocol", "direction"])
def test_host_mode_cannot_pool_sparse_streams(dimension: str) -> None:
    rows = requests()
    for index in (1, 3, 5):
        row = rows[index]
        if dimension == "host":
            rows[index] = replace(row, source_ip="10.0.0.2")
        elif dimension == "sensor":
            rows[index] = replace(row, sensor_id="s2")
        elif dimension == "port":
            rows[index] = replace(row, destination_port=8443)
        elif dimension == "protocol":
            rows[index] = replace(row, protocol="UDP")
        else:
            rows[index] = replace(row, direction="UNKNOWN")
    assert (
        SingleHostCompositeBeaconDetector().analyze(
            context(rows, single_host_detection_enabled=True)
        )
        == []
    )


def test_many_regular_hosts_emit_one_bounded_best_host_evidence() -> None:
    rows = [
        replace(row, source_ip=host)
        for host in (HOST, "10.0.0.2", "10.0.0.3")
        for row in requests()
    ]
    detector = SingleHostCompositeBeaconDetector()
    evidence = detector.analyze(context(rows, single_host_detection_enabled=True))
    assert len(evidence) == 1
    assert evidence[0].hosts == (HOST,)
    assert evidence[0].metrics["sample_count"] == 6
    assert evidence[0].contribution == 35


def test_host_mode_does_not_exempt_non_composite_single_host_evidence() -> None:
    rows = [replace(row, packet_sizes=(40, 5000)) for row in requests()]
    evidence = run_detectors(context(rows, single_host_detection_enabled=True))
    assert all(item.type != "SINGLE_HOST_BEACON" for item in evidence)
    candidate = score_candidates(evidence, single_host_detection_enabled=True)[0]
    assert any(item.kind == "SINGLE_HOST" and item.points == -20 for item in candidate.adjustments)
    assert all(item.kind != "SINGLE_HOST_HUNTING_MODE" for item in candidate.adjustments)


@pytest.mark.parametrize("gating", [False, True])
@pytest.mark.parametrize("flag", ["syn", "fin", "rst"])
def test_host_mode_never_rehabilitates_outbound_control_floods(gating: bool, flag: str) -> None:
    rows = [
        replace(
            row,
            timestamp=START + timedelta(seconds=index / 10),
            packet_count=40,
            payload_length=None,
            packet_sizes=(),
            total_bytes=2400,
            tcp_flags={flag: 40},
            tcp_syn_count=0,
            tcp_syn_only_count=0,
            tcp_ack_count=0,
            tcp_ack_only_count=0,
        )
        for index, row in enumerate(requests())
    ]
    assert (
        run_detectors(
            context(rows, single_host_detection_enabled=True, tcp_session_gating_enabled=gating)
        )
        == []
    )
