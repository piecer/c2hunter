"""Beacon output and registry contracts characterized before the module move."""

import importlib
import importlib.util
import os
import subprocess
import sys
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from inspect import signature
from pathlib import Path

import pytest

from c2hunter_analysis import _detector_common, detectors
from c2hunter_analysis.domain import AnalysisContext, Candidate, Evidence, Flow, ScoreAdjustment
from c2hunter_analysis.scoring import score_candidates

START = datetime(2026, 7, 20, tzinfo=UTC)
HOST = "10.0.0.1"
PEER = "203.0.113.44"


def _context(*, host_count=1, enabled=False) -> AnalysisContext:
    outgoing = [
        Flow(
            "s1",
            START + timedelta(seconds=second),
            f"10.0.0.{host}",
            PEER,
            50000 + index,
            443,
            "TCP",
            "OUTBOUND",
            packet_count=3,
            total_bytes=240,
            packet_sizes=(80, 80, 80),
            payload_length=40,
            payload_hash="stable-payload",
            tcp_flags_observed=True,
            tcp_syn_count=1,
            tcp_syn_only_count=1,
            tcp_ack_count=2,
            tcp_ack_only_count=2,
        )
        for host in range(1, host_count + 1)
        for index, second in enumerate((0, 30, 60, 90, 120, 150))
    ]
    incoming = [
        replace(
            row,
            timestamp=row.timestamp + timedelta(seconds=1),
            source_ip=row.destination_ip,
            destination_ip=row.source_ip,
            source_port=row.destination_port,
            destination_port=row.source_port,
            direction="INBOUND",
            packet_count=2,
            total_bytes=160,
            packet_sizes=(80, 80),
            tcp_syn_only_count=0,
            tcp_syn_ack_count=1,
            tcp_ack_only_count=1,
        )
        for row in outgoing
    ]
    return AnalysisContext(
        "beacon-module-contract",
        START,
        START + timedelta(hours=1),
        outgoing + incoming,
        internal_cidrs=("10.0.0.0/8",),
        parameters={"single_host_detection_enabled": enabled},
    )


def _expected_periodic(host_count: int) -> Evidence:
    return Evidence(
        PEER,
        "PERIODIC_BEACON",
        "periodic_beacon",
        "1.3.0",
        15,
        15,
        "허용 jitter 범위 내 주기 통신",
        tuple(f"10.0.0.{host}" for host in range(1, host_count + 1)),
        ("s1",),
        START,
        START + timedelta(seconds=151),
        {
            "sample_count": 12 * host_count,
            "event_count": 12 * host_count,
            "period_seconds": 30,
            "coefficient_of_variation": 0.0,
            "jitter_ratio": 0.0,
            "autocorrelation": 1.0,
            "size_similarity": 1.0,
            "matching_hosts": host_count,
            "distinct_sensors": 1,
        },
        1.0,
        (),
    )


def _expected_single(enabled) -> Evidence:
    metrics = {
        "sample_count": 6,
        "event_count": 6,
        "period_seconds": 30.0,
        "coefficient_of_variation": 0.0,
        "payload_stability": 1.0,
        "size_coefficient_of_variation": 0.0,
        "average_packets": 2.0,
        "distinct_sensors": 1,
    }
    if enabled is True:
        metrics.update(detection_scope="HOST", internal_host=HOST, service_port=443)
    return Evidence(
        PEER,
        "SINGLE_HOST_BEACON",
        "single_host_composite_beacon",
        "1.5.0",
        35,
        35,
        "단일 내부 호스트의 저용량 주기 통신과 안정된 Payload/크기 패턴",
        (HOST,),
        ("s1",),
        START + timedelta(seconds=1),
        START + timedelta(seconds=151),
        metrics,
        0.7,
        ("single_host_hunting_mode", "benign_periodic_traffic_possible") if enabled is True else (),
    )


@pytest.mark.parametrize("host_count", [1, 2])
@pytest.mark.parametrize("enabled", [False, True, 1], ids=["off", "on", "truthy-not-bool"])
def test_beacon_family_preserves_complete_evidence_and_candidates(host_count, enabled) -> None:
    context = _context(host_count=host_count, enabled=enabled)
    before = deepcopy(context)
    family = (detectors.PeriodicBeaconDetector(), detectors.SingleHostCompositeBeaconDetector())
    expected = [_expected_periodic(host_count)]
    if host_count == 1 or enabled is True:
        expected.append(_expected_single(enabled))
    assert family[0].analyze(context) == expected[:1]
    assert family[1].analyze(context) == expected[1:]
    assert detectors.run_detectors(context, family) == expected
    assert (
        detectors.run_detectors(replace(context, flows=list(reversed(context.flows))), family)
        == expected
    )
    assert context == before

    if host_count == 1:
        if enabled is True:
            score, adjustments = (
                50,
                (
                    ScoreAdjustment(
                        "SINGLE_HOST_HUNTING_MODE",
                        0,
                        "단일 호스트 기준 탐지: 복합 비콘 조건을 통과하여 단일 호스트 감점 제외",
                    ),
                ),
            )
        else:
            score, adjustments = 40, (ScoreAdjustment("SINGLE_HOST", -10, "단일 내부 호스트 관찰"),)
    else:
        score, adjustments = (50 if enabled is True else 15), ()
    assert score_candidates(expected, single_host_detection_enabled=enabled) == [
        Candidate(
            PEER,
            score,
            "MEDIUM" if score >= 40 else "LOW",
            tuple(expected),
            adjustments,
            expected[0].hosts,
            ("s1",),
            START,
            START + timedelta(seconds=151),
            "C2",
        )
    ]


@pytest.mark.parametrize("gating", [True, False])
@pytest.mark.parametrize("flag", ["syn", "fin", "rst"])
def test_beacon_family_preserves_tcp_control_suppression(gating, flag) -> None:
    context = _context(enabled=True)
    rows = [
        replace(
            row,
            timestamp=START + timedelta(seconds=index / 10),
            packet_count=40,
            payload_length=None,
            payload_hash=None,
            packet_sizes=(),
            total_bytes=2400,
            tcp_flags={flag: 40},
            tcp_syn_count=0,
            tcp_syn_only_count=0,
            tcp_ack_count=0,
            tcp_ack_only_count=0,
        )
        for index, row in enumerate(context.flows[:6])
    ]
    context = replace(
        context,
        flows=rows,
        parameters={"single_host_detection_enabled": True, "tcp_session_gating_enabled": gating},
    )
    for detector in (
        detectors.PeriodicBeaconDetector(),
        detectors.SingleHostCompositeBeaconDetector(),
    ):
        assert detector.analyze(context) == []
    assert detectors.run_detectors(context) == []


@pytest.mark.parametrize("host_count", [0, 3])
def test_default_run_qualifies_once_and_matches_independent_detectors(monkeypatch, host_count):
    context = _context(host_count=host_count, enabled=True)
    # An arbitrary iterable can change inputs between yields; use it as the uncached control.
    expected = detectors.run_detectors(context, iter(detectors.DEFAULT_DETECTORS))
    assert bool(expected) == bool(host_count)
    qualify = _detector_common.qualified_candidate_groups
    calls = 0

    def counted(actual):
        nonlocal calls
        calls += 1
        return qualify(actual)

    monkeypatch.setattr(_detector_common, "qualified_candidate_groups", counted)
    assert detectors.run_detectors(context) == expected
    assert calls == 1
    assert isinstance(context.flows, list)
    context.flows.clear()
    assert detectors.run_detectors(context) == []
    assert calls == 2


def test_appended_plugin_gets_original_context_after_one_builtin_qualification(monkeypatch):
    context = _context(host_count=3)
    expected = detectors.run_detectors(context, iter(detectors.DEFAULT_DETECTORS))
    qualify = _detector_common.qualified_candidate_groups
    calls = []

    def counted(actual):
        calls.append(actual.flows)
        return qualify(actual)

    class Plugin:
        name = "custom"
        version = "1"

        def analyze(self, context: AnalysisContext) -> list[Evidence]:
            assert context is original
            context.parameters["plugin_ran"] = True
            return []

    original = context
    monkeypatch.setattr(_detector_common, "qualified_candidate_groups", counted)
    registry = (*detectors.DEFAULT_DETECTORS, Plugin())
    assert detectors.run_detectors(context, registry) == expected
    assert context.parameters["plugin_ran"]
    assert len(calls) == 1
    assert calls[0] is context.flows


def test_replaced_registry_cannot_opt_in_custom_detectors_to_shared_groups(monkeypatch):
    original = _context(host_count=3)
    first = detectors.DEFAULT_DETECTORS[0]

    class Plugin:
        name = "custom"
        version = "1"

        def analyze(self, context: AnalysisContext) -> list[Evidence]:
            assert context is original
            assert isinstance(context.flows, list)
            context.flows.clear()
            return []

    expected = first.analyze(original)
    assert expected
    registry = (first, Plugin(), first)
    monkeypatch.setattr(detectors, "DEFAULT_DETECTORS", registry)
    assert detectors.run_detectors(original, registry) == expected


def test_interleaved_mutations_are_visible_to_later_detectors():
    first = detectors.DEFAULT_DETECTORS[0]
    context = _context(host_count=3)
    expected = first.analyze(context)
    assert expected

    class ClearFlows:
        name = "clear_flows"
        version = "1"

        def analyze(self, context: AnalysisContext) -> list[Evidence]:
            assert isinstance(context.flows, list)
            context.flows.clear()
            return []

    assert detectors.run_detectors(context, (first, ClearFlows(), first)) == expected
    context = _context(host_count=3)

    def changing_registry():
        yield first
        assert isinstance(context.flows, list)
        context.flows.clear()
        yield first

    assert detectors.run_detectors(context, changing_registry()) == expected


def test_standalone_groups_accept_context_keyword_and_return_fresh_rows():
    context = _context(host_count=3)
    groups = detectors._groups(context=context)
    assert groups
    peer = next(iter(groups))
    expected = groups[peer].copy()
    groups[peer].clear()
    fresh = detectors._groups(context)
    assert fresh[peer] == expected
    assert fresh[peer][0][1] is expected[0][1]


def test_nested_run_does_not_displace_outer_groups(monkeypatch):
    outer, inner = _context(host_count=3), _context(host_count=0)
    expected = detectors.run_detectors(outer, iter(detectors.DEFAULT_DETECTORS))
    qualify = _detector_common.qualified_candidate_groups
    calls = []

    def nested(actual):
        calls.append(actual.flows)
        if actual.flows is outer.flows:
            assert detectors.run_detectors(inner) == []
        return qualify(actual)

    monkeypatch.setattr(_detector_common, "qualified_candidate_groups", nested)
    assert detectors.run_detectors(outer) == expected
    assert calls == [outer.flows, inner.flows]


def test_default_registry_order_versions_classes_and_bound_instances_are_preserved() -> None:
    classes = (
        detectors.CommonDestinationDetector,
        detectors.NonWellKnownPortDetector,
        detectors.PeriodicBeaconDetector,
        detectors.SingleHostCompositeBeaconDetector,
        detectors.AnalystPayloadSignatureDetector,
        detectors.SynchronizedCommunicationDetector,
        detectors.CommandAttackDetector,
        detectors.PersistenceRarityDetector,
        detectors.ProtocolSimilarityDetector,
        detectors.MultiSensorDetector,
        detectors.PopulationAnomalyDetector,
        detectors.TCPCommunicationAttemptDetector,
        detectors.TCPSessionQualityDetector,
    )
    assert tuple(type(item) for item in detectors.DEFAULT_DETECTORS) == classes
    assert [(item.name, item.version) for item in detectors.DEFAULT_DETECTORS] == [
        ("common_destination", "1.2.0"),
        ("non_well_known_port", "1.2.0"),
        ("periodic_beacon", "1.3.0"),
        ("single_host_composite_beacon", "1.5.0"),
        ("analyst_payload_signature", "1.0.0"),
        ("synchronized_communication", "1.2.0"),
        ("command_attack_correlation", "1.2.0"),
        ("persistence_rarity", "1.2.0"),
        ("protocol_similarity", "1.2.0"),
        ("multi_sensor_context", "1.2.0"),
        ("ml_population_anomaly", "1.2.0"),
        ("tcp_communication_attempt", "1.1.0"),
        ("tcp_session_quality", "1.2.0"),
    ]
    assert (
        signature(detectors.run_detectors).parameters["detectors"].default
        is detectors.DEFAULT_DETECTORS
    )
    registry = detectors.DEFAULT_DETECTORS
    detectors.run_detectors(_context())
    assert all(
        left is right for left, right in zip(registry, detectors.DEFAULT_DETECTORS, strict=True)
    )


def test_beacon_module_owns_implementation_and_facade_reexports_identical_classes() -> None:
    name = "c2hunter_analysis.detector_beacons"
    assert importlib.util.find_spec(name) is not None, "beacon family needs an independent module"
    beacons = importlib.import_module(name)
    assert detectors.PeriodicBeaconDetector is beacons.PeriodicBeaconDetector
    assert detectors.SingleHostCompositeBeaconDetector is beacons.SingleHostCompositeBeaconDetector
    assert beacons.PeriodicBeaconDetector.__module__ == name
    assert beacons.SingleHostCompositeBeaconDetector.__module__ == name
    for helper in ("_BeaconStream", "_packet_beacon_events", "_regular_beacon_streams"):
        assert getattr(beacons, helper).__module__ == name
        assert getattr(detectors, helper) is getattr(beacons, helper)
    assert detectors.run_detectors(
        _context(enabled=True),
        (beacons.PeriodicBeaconDetector(), beacons.SingleHostCompositeBeaconDetector()),
    ) == [_expected_periodic(1), _expected_single(True)]


def test_shared_helpers_are_owned_below_both_detector_modules() -> None:
    name = "c2hunter_analysis._detector_common"
    assert importlib.util.find_spec(name) is not None, "shared helpers need a lower-level module"
    common = importlib.import_module(name)
    beacons = importlib.import_module("c2hunter_analysis.detector_beacons")
    for helper in ("_base_evidence", "_candidate_host", "_groups", "_service_port"):
        assert getattr(common, helper).__module__ == name
        assert getattr(detectors, helper) is getattr(common, helper)
    for helper in ("_base_evidence", "_groups", "_service_port"):
        assert getattr(beacons, helper) is getattr(common, helper)
    assert common.TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION == "1.2.0"
    assert common.DIRECTIONAL_BEACON_DETECTOR_VERSION == "1.3.0"
    assert common.SINGLE_HOST_BEACON_DETECTOR_VERSION == "1.5.0"


@pytest.mark.parametrize("module", ["_detector_common", "detector_beacons"])
def test_lower_level_modules_import_without_loading_registry_facade(module) -> None:
    name = f"c2hunter_analysis.{module}"
    assert importlib.util.find_spec(name) is not None, "independent implementation module missing"
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import importlib, sys; "
            "importlib.import_module(sys.argv[1]); "
            "assert 'c2hunter_analysis.detectors' not in sys.modules; "
            "print('independent import OK')",
            name,
        ],
        env={**os.environ, "PYTHONPATH": str(Path(detectors.__file__).parents[1])},
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "independent import OK\n"


def test_persistence_still_uses_actual_facade_groups_monkeypatch(monkeypatch) -> None:
    context = _context()
    rows = [
        (HOST, replace(row, timestamp=START + timedelta(seconds=index * 120)))
        for index, row in enumerate(context.flows[:6])
    ]
    calls = []

    def selected_groups(actual):
        calls.append(actual)
        return {PEER: rows}

    monkeypatch.setattr(detectors, "_groups", selected_groups)
    analysis = replace(context, parameters={"minimum_distinct_clients": 1})
    assert detectors.PersistenceRarityDetector().analyze(analysis) == [
        Evidence(
            PEER,
            "LOW_VOLUME_PERSISTENCE_RARITY",
            "persistence_rarity",
            "1.2.0",
            5,
            5,
            "저용량 연결이 장기간 안정적으로 지속",
            (HOST,),
            ("s1",),
            START,
            START + timedelta(seconds=600),
            {
                "duration_seconds": 600.0,
                "average_packets": 3.0,
                "destination_stability": 1.0,
                "rarity": 1.0,
                "sample_count": 6,
            },
            1.0,
            (),
        )
    ]
    assert calls == [analysis]
