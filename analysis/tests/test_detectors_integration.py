from dataclasses import replace
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

import c2hunter_analysis.detectors as detectors_module
from c2hunter_analysis.detectors import (
    AnalystPayloadSignatureDetector,
    CommandAttackDetector,
    CommonDestinationDetector,
    MultiSensorDetector,
    NonWellKnownPortDetector,
    PeriodicBeaconDetector,
    PersistenceRarityDetector,
    ProtocolSimilarityDetector,
    SingleHostCompositeBeaconDetector,
    SynchronizedCommunicationDetector,
    run_detectors,
)
from c2hunter_analysis.domain import AnalysisContext, Flow
from c2hunter_analysis.payload_features import extract_payload_features
from c2hunter_analysis.scoring import score_candidates

START = datetime(2026, 7, 20, tzinfo=UTC)
C2 = "203.0.113.44"


def flow(
    second: float,
    host: str,
    *,
    sensor: str = "s1",
    destination: str = C2,
    direction: str = "OUTBOUND",
    packets: int = 1,
    size: int = 60,
    port: int = 4444,
    payload: str | None = "sig",
) -> Flow:
    if direction == "INBOUND":
        return Flow(
            sensor,
            START + timedelta(seconds=second),
            destination,
            host,
            port,
            50000,
            "TCP",
            direction,
            packets,
            size,
            payload,
        )
    return Flow(
        sensor,
        START + timedelta(seconds=second),
        host,
        destination,
        50000,
        port,
        "TCP",
        direction,
        packets,
        size,
        payload,
    )


def context(flows: list[Flow], **parameters: object) -> AnalysisContext:
    return AnalysisContext(
        "dataset", START, START + timedelta(minutes=20), flows, parameters=parameters
    )


def test_common_destination_requires_multiple_internal_hosts() -> None:
    flows = [flow(i, f"10.0.0.{i}") for i in range(1, 6)]
    evidence = CommonDestinationDetector().analyze(context(flows, minimum_distinct_clients=3))
    assert evidence[0].candidate_ip == C2
    assert evidence[0].metrics["distinct_hosts"] == 5
    assert 0 < evidence[0].contribution <= 20
    assert (
        CommonDestinationDetector().analyze(
            context([flow(1, "10.0.0.1")], minimum_distinct_clients=3)
        )
        == []
    )


def test_non_well_known_port_is_bounded_and_high_volume_is_penalized() -> None:
    low_volume = [flow(index, "10.0.0.1", port=4444, packets=2, size=300) for index in range(3)]
    low_context = context(low_volume)
    evidence = NonWellKnownPortDetector().analyze(low_context)

    assert evidence[0].metrics["dominant_port"] == 4444
    assert evidence[0].contribution == 25
    candidate = score_candidates(
        evidence,
        traffic_profiles=low_context.candidate_traffic_profiles(),
        high_volume_bytes_threshold=10_000,
        high_volume_packet_threshold=1_000,
    )[0]
    assert candidate.score == 5  # port evidence 25 - single-host adjustment 20

    high_volume = [
        flow(index, "10.0.0.1", port=4444, packets=1_000, size=10_000) for index in range(3)
    ]
    high_context = context(high_volume)
    high_evidence = NonWellKnownPortDetector().analyze(high_context)
    high_candidate = score_candidates(
        high_evidence,
        traffic_profiles=high_context.candidate_traffic_profiles(),
        high_volume_bytes_threshold=10_000,
        high_volume_packet_threshold=1_000,
    )[0]
    assert high_candidate.score == 0
    assert any(item.kind == "HIGH_VOLUME" for item in high_candidate.adjustments)

    standard = [flow(index, "10.0.0.1", port=443) for index in range(3)]
    assert NonWellKnownPortDetector().analyze(context(standard)) == []


def test_periodic_beacon_accepts_jitter_and_rejects_irregular_samples() -> None:
    periodic = [flow(index * 30 + (-2 if index % 2 else 2), "10.0.0.1") for index in range(8)]
    evidence = PeriodicBeaconDetector().analyze(context(periodic, periodicity_min_samples=5))
    assert evidence[0].metrics["period_seconds"] == 30.0
    assert evidence[0].metrics["coefficient_of_variation"] < 0.2
    irregular = [flow(value, "10.0.0.1") for value in (1, 4, 40, 45, 180, 190)]
    assert PeriodicBeaconDetector().analyze(context(irregular, periodicity_min_samples=5)) == []


def test_periodic_beacon_preserves_meaningful_sub_five_second_period() -> None:
    short_period = [flow(index, "10.0.0.1") for index in range(5)]

    evidence = PeriodicBeaconDetector().analyze(context(short_period, periodicity_min_samples=5))

    assert evidence[0].metrics["period_seconds"] == 1.0
    assert evidence[0].metrics["matching_hosts"] == 1


def test_single_host_composite_beacon_remains_a_hunting_candidate() -> None:
    flows = [flow(index * 30, "10.0.0.1", packets=2) for index in range(6)]

    evidence = SingleHostCompositeBeaconDetector().analyze(
        context(flows, periodicity_min_samples=5)
    )
    candidate = score_candidates(evidence, minimum_samples=5)[0]

    assert evidence[0].metrics["payload_stability"] == 1.0
    assert candidate.score == 25
    assert candidate.severity == "LOW"
    assert candidate.adjustments[0].points == -10
    irregular = [flow(second, "10.0.0.1") for second in (1, 2, 50, 55, 180, 181)]
    assert (
        SingleHostCompositeBeaconDetector().analyze(context(irregular, periodicity_min_samples=5))
        == []
    )


def test_analyst_payload_signature_distinguishes_exact_structural_and_context() -> None:
    source = extract_payload_features(b"BOT|CMD=PING|ID=123456")
    changed = extract_payload_features(b"BOT|CMD=PING|ID=654321")
    assert source is not None and changed is not None
    signature = {
        "id": "signature-1",
        "name": "confirmed beacon",
        "version": 1,
        "enabled": True,
        "protocol": "TCP",
        "direction": "OUTBOUND",
        "service_port": 4444,
        **source.as_dict(),
    }
    exact_flow = replace(flow(1, "10.0.0.1"), **source.as_dict())
    structural_flow = replace(flow(2, "10.0.0.2"), **changed.as_dict())
    detector = AnalystPayloadSignatureDetector()

    exact = detector.analyze(context([exact_flow], payload_signatures=[signature]))
    structural = detector.analyze(context([structural_flow], payload_signatures=[signature]))

    assert exact[0].metrics["match_mode"] == "EXACT"
    assert exact[0].confidence == 1.0
    assert score_candidates(exact)[0].score == 80
    assert structural[0].metrics["match_mode"] == "STRUCTURAL"
    assert structural[0].metrics["comparisons"][0]["simhash_distance"] == 8
    assert structural[0].confidence == 0.7
    wrong_port = replace(structural_flow, destination_port=443)
    assert detector.analyze(context([wrong_port], payload_signatures=[signature])) == []

    later_exact = replace(exact_flow, payload_hash="0" * 64, last_payload_hash=source.payload_hash)
    later = detector.analyze(context([later_exact], payload_signatures=[signature]))
    assert later[0].metrics["match_mode"] == "EXACT"
    assert later[0].metrics["comparisons"][0]["matched_payload_position"] == "LAST"

    disabled = {**signature, "enabled": False}
    assert detector.analyze(context([exact_flow], payload_signatures=[disabled])) == []


@pytest.mark.parametrize("direction", ["INBOUND", "OUTBOUND"])
@pytest.mark.parametrize("position", ["FIRST", "LAST"])
def test_payload_only_requires_matching_bytes_not_just_a_port_or_similarity(
    direction: str, position: str
) -> None:
    source = extract_payload_features(b"status report: client=example")
    assert source is not None
    signature = dict(
        id="saved",
        enabled=True,
        protocol="TCP",
        direction=direction,
        service_port=443,
        **source.as_dict(),
    )
    other = replace(flow(1, "10.0.0.1", port=8443, direction=direction), **source.as_dict())
    if position == "LAST":
        other = replace(other, payload_hash="0" * 64, last_payload_hash=source.payload_hash)
    detector = AnalystPayloadSignatureDetector()
    (weak,) = detector.analyze(context([other, other], payload_signatures=[signature]))
    assert weak.version == detector.version == "1.2.0"
    assert weak.metrics["match_mode"] == "PAYLOAD_ONLY"
    assert weak.metrics["match_weight"] == 0.2 and weak.contribution == 16
    assert weak.metrics["signature_service_port"] == 443
    assert weak.metrics["action"] == "monitor" and not weak.metrics["analyst_confirmed"]
    assert weak.warnings == ("payload_only_match_review",)
    comparison = weak.metrics["comparisons"][0]
    assert comparison["service_port"] == 8443
    assert comparison["matched_payload_position"] == position
    assert weak.metrics["sample_count"] == 2
    candidate = score_candidates([weak], minimum_samples=3)[0]
    assert {a.kind for a in candidate.adjustments} == {"LOW_SAMPLE", "SINGLE_HOST"}
    assert candidate.score == 0
    for bad in (
        replace(other, protocol="UDP"),
        replace(other, direction="UNKNOWN"),
        replace(other, payload_hash=None, last_payload_hash=None),
        replace(other, payload_hash="1" * 64, last_payload_hash=None),
    ):
        assert not detector.analyze(context([bad], payload_signatures=[signature]))

    same = replace(flow(2, "10.0.0.2", port=443, direction=direction), **source.as_dict())
    for rows in ([other, same], [same, other]):
        (strong,) = detector.analyze(context(rows, payload_signatures=[signature]))
        assert strong.metrics["match_mode"] == "EXACT" and strong.metrics["match_weight"] == 1.0
        assert strong.contribution == 80 and strong.metrics["sample_count"] == 1
        assert strong.hosts == ("10.0.0.2",)
        assert score_candidates([strong], minimum_samples=3)[0].score == 80
    just_port = flow(3, "10.0.0.3", port=443, direction=direction, payload=None)
    assert not detector.analyze(context([just_port], payload_signatures=[signature]))


def test_signature_structural_basis_and_weak_precedence() -> None:
    source = extract_payload_features(b"BOT|CMD=PING|ID=123456")
    changed = extract_payload_features(b"BOT|CMD=PING|ID=654321")
    assert source and changed
    signature = dict(id="saved", enabled=True, service_port=443, **source.as_dict())
    same_port = replace(flow(1, "10.0.0.1", port=443), **changed.as_dict())
    cross_port = replace(flow(2, "10.0.0.2", port=8443), **source.as_dict())
    detector = AnalystPayloadSignatureDetector()
    for rows in ([same_port, cross_port], [cross_port, same_port]):
        (item,) = detector.analyze(context(rows, payload_signatures=[signature]))
        assert item.metrics["match_mode"] == "STRUCTURAL"
        assert item.metrics["comparisons"][0]["similarity_basis"] == "SIMHASH"
        assert item.contribution == 60 and item.hosts == ("10.0.0.1",)
    header = b"shared application record header" * 2
    base = extract_payload_features(header + b"A" * 96)
    different = extract_payload_features(header + b"B" * 96)
    assert base and different
    signature.update(base.as_dict())
    for features, basis in ((different, "PREFIX"), (base, "PREFIX_AND_SIMHASH")):
        record = replace(same_port, **features.as_dict())
        record = replace(record, payload_hash=None)
        (item,) = detector.analyze(context([record], payload_signatures=[signature]))
        assert item.metrics["comparisons"][0]["similarity_basis"] == basis

    # A prefix-only decision must remain visible even outside the example slice.
    first = replace(same_port, **base.as_dict())
    first = replace(first, payload_hash=None)
    tail = replace(same_port, **different.as_dict())
    (group,) = detector.analyze(context([first] * 20 + [tail], payload_signatures=[signature]))
    assert len(group.metrics["comparisons"]) == 20
    assert group.metrics["similarity_basis_counts"] == {"PREFIX_AND_SIMHASH": 20, "PREFIX": 1}
    assert group.metrics["matched_flow_count"] == 21
    assert not group.metrics["analyst_confirmed"]
    assert "structural_match_review" in group.warnings


@pytest.mark.parametrize(
    "mode,basis,field",
    [
        ("EXACT", None, "exact_match_weight"),
        ("PAYLOAD_ONLY", None, "payload_only_weight"),
        ("STRUCTURAL", "SIMHASH", "simhash_weight"),
        ("STRUCTURAL", "PREFIX_AND_SIMHASH", "simhash_weight"),
        ("STRUCTURAL", "PREFIX", "prefix_only_weight"),
    ],
)
def test_signature_weights_are_independent_and_zero_cannot_fall_through(mode, basis, field):
    saved = extract_payload_features(b"report status example").as_dict()
    signature = dict(id="weight", enabled=True, service_port=443, **saved)
    port = 8443 if mode == "PAYLOAD_ONLY" else 443
    row = replace(flow(0, "10.0.0.1", port=port), **saved)
    if basis:
        row = replace(row, payload_hash="d" * 64)
    if basis == "PREFIX":
        row = replace(row, payload_simhash=None)
    if basis == "SIMHASH":
        row = replace(row, payload_prefix_hash=None)
    detector = AnalystPayloadSignatureDetector()
    for weight in (0.35, 1, 0):
        signature[field] = weight
        items = detector.analyze(context([row], payload_signatures=[signature]))
        if weight == 0:
            assert not items
            continue
        (item,) = items
        assert item.metrics["match_mode"] == mode
        assert item.metrics["match_weight"] == weight
        assert item.metrics["analyst_confirmed"] is (mode == "EXACT")
        assert item.contribution == 80 * weight
        assert item.metrics["comparisons"][0].get("similarity_basis") == basis


@pytest.mark.parametrize("reverse", [False, True])
def test_signature_picks_one_enabled_tier_without_borrowing_other_samples(reverse):
    features = extract_payload_features(b"status protocol test").as_dict()
    signature = dict(
        id="mixed",
        enabled=True,
        service_port=443,
        exact_match_weight=0.1,
        simhash_weight=0.45,
        prefix_only_weight=0.35,
        payload_only_weight=0.25,
        **features,
    )
    exact = replace(flow(0, "10.0.0.1", port=443), **features)
    both = replace(exact, source_ip="10.0.0.2", payload_hash="a" * 64)
    prefix = replace(both, source_ip="10.0.0.3", payload_simhash=None)
    weak = replace(exact, source_ip="10.0.0.4", destination_port=4444)
    rows = [exact, prefix, both, weak]
    if reverse:
        rows.reverse()
    for field, host, points in (
        ("simhash_weight", both.source_ip, 36),
        ("prefix_only_weight", prefix.source_ip, 28),
        ("payload_only_weight", weak.source_ip, 20),
        ("exact_match_weight", exact.source_ip, 8),
    ):
        (hit,) = AnalystPayloadSignatureDetector().analyze(
            context(rows, payload_signatures=[signature])
        )
        assert hit.hosts == (host,) and hit.contribution == points
        assert hit.metrics["sample_count"] == 1
        signature[field] = 0
    assert not AnalystPayloadSignatureDetector().analyze(
        context(rows, payload_signatures=[signature])
    )


def test_equal_signature_weights_prefer_exact_then_structural_then_payload_only():
    payload = extract_payload_features(b"status protocol test")
    assert payload is not None
    features = payload.as_dict()
    signature = dict(
        id="tie",
        enabled=True,
        service_port=443,
        exact_match_weight=0.28,
        simhash_weight=0.28,
        payload_only_weight=0.28,
        **features,
    )
    exact = replace(flow(0, "10.0.0.1", port=443), **features)
    structural = replace(exact, source_ip="10.0.0.2", payload_hash="a" * 64)
    weak = replace(exact, source_ip="10.0.0.3", destination_port=4444)
    rows = [weak, structural, exact]
    for mode in ("EXACT", "STRUCTURAL", "PAYLOAD_ONLY"):
        (hit,) = AnalystPayloadSignatureDetector().analyze(
            context(rows, payload_signatures=[signature])
        )
        assert hit.metrics["match_mode"] == mode and hit.hosts == (rows[-1].source_ip,)
        assert hit.contribution == 22.4
        rows.pop()


def test_synchronization_needs_repeated_multi_host_windows() -> None:
    flows = [
        flow(base + offset / 10, f"10.0.0.{offset + 1}")
        for base in (10, 40, 70)
        for offset in range(4)
    ]
    evidence = SynchronizedCommunicationDetector().analyze(
        context(flows, synchronization_window_seconds=2)
    )
    assert evidence[0].metrics["repetition_count"] == 3
    assert evidence[0].metrics["synchronized_hosts"] == 4


def test_command_then_attack_correlates_direction_target_and_increase() -> None:
    commands = [flow(10, f"10.0.0.{i}", direction="INBOUND", size=40) for i in range(1, 5)]
    baseline = [flow(5, f"10.0.0.{i}", destination="198.51.100.99", packets=1) for i in range(1, 5)]
    attacks = [
        flow(12, f"10.0.0.{i}", destination="198.51.100.99", packets=100, size=6000, port=53)
        for i in range(1, 5)
    ]
    evidence = CommandAttackDetector().analyze(
        context(commands + baseline + attacks, minimum_distinct_clients=3)
    )
    assert evidence[0].candidate_ip == C2
    assert evidence[0].metrics["attack_target"] == "198.51.100.99"
    assert evidence[0].metrics["increase_ratio"] >= 100
    unknown = [Flow(**{**item.__dict__, "direction": "UNKNOWN"}) for item in commands]
    assert (
        CommandAttackDetector().analyze(context(unknown + attacks, minimum_distinct_clients=3))
        == []
    )


@pytest.mark.parametrize("peers", [1, 32, 128, 512])
def test_command_correlation_does_not_rescan_scoped_rows_per_peer(monkeypatch, peers):
    hosts = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    commands = [
        flow(60, host, direction="INBOUND", destination=f"2001:db8::{i + 1:x}")
        for i in range(peers)
        for host in hosts
    ]

    class TrackedRows(list):
        scans = 0

        def __iter__(self):
            self.scans += 1
            return super().__iter__()

    class TrackedTime(datetime):
        subtractions = 0

        def __sub__(self, other):
            type(self).subtractions += 1
            return super().__sub__(other)

    outside = flow(91, hosts[0])
    outside = replace(outside, timestamp=TrackedTime.fromisoformat(outside.timestamp.isoformat()))
    rows = TrackedRows(commands + [outside] * (12_000 - len(commands)))
    monkeypatch.setattr(AnalysisContext, "scoped_flows", lambda self: rows)
    assert CommandAttackDetector().analyze(context(rows)) == []
    # Qualification, inbound collection and indexing may each traverse the input.
    assert rows.scans <= 4
    # Grouping by host alone still rescans all of that host's out-of-window rows.
    assert TrackedTime.subtractions <= 2 * len(rows)


@pytest.mark.parametrize(
    ("hour", "offsets", "ratio"),
    [(6, [5, -1], 3.0), (5, [3605, 10], 15.0), (6, [5, -1, 10], 4.0)],
)
def test_command_windows_preserve_elapsed_and_baseline_across_clock_fold(hour, offsets, ratio):
    seed = datetime(2026, 11, 1, hour, tzinfo=UTC)
    local = ZoneInfo("America/New_York")
    hosts = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    commands = [replace(flow(0, host, direction="INBOUND"), timestamp=seed) for host in hosts]
    attacks = [
        replace(
            flow(0, host, destination="198.51.100.1", packets=5),
            timestamp=(seed + timedelta(seconds=offset)).astimezone(local),
        )
        for host, seconds in zip(hosts, [offsets, [5], [5]], strict=True)
        for offset in seconds
    ]
    scope = AnalysisContext(
        "fold", seed - timedelta(minutes=1), seed + timedelta(hours=2), commands + attacks
    )
    (match,) = CommandAttackDetector().analyze(scope)
    assert match.metrics["increase_ratio"] == ratio
    assert match.metrics["sample_count"] == 5 + sum(1 <= offset <= 30 for offset in offsets)


def test_command_windows_keep_original_target_tie_order_and_ip_only_baseline():
    a, b = "10.0.0.1", "10.0.0.2"
    target, other = "198.51.100.1", "198.51.100.2"
    first = flow(90, b, destination=target, packets=4)
    commands = [flow(70, b, direction="INBOUND"), flow(60, a, direction="INBOUND")]
    rows = [
        first,
        *commands,
        *[flow(61, a, destination=other)] * 3,
        flow(61, a, destination=target, packets=4),
        first,
        replace(flow(30, a, destination=target, port=53, packets=4), protocol="UDP"),
        flow(29.999999, b, destination=target, packets=100),
        flow(60, b, destination=target, packets=100),
        flow(60.999999, b, destination=other),
        flow(90.000001, b, destination=other),
        flow(70, a, destination=C2),
        flow(65, "10.0.0.3", destination=other),
        flow(65, b, destination=other, sensor="other"),
    ]
    scoped = replace(context(rows, minimum_distinct_clients=2), selected_sensors=("s1",))
    (evidence,) = CommandAttackDetector().analyze(scoped)
    assert evidence.metrics == {
        "command_size": 120,
        "affected_hosts": 2,
        "increase_ratio": 3.0,
        "attack_target": target,
        "target_port": 4444,
        "target_protocol": "TCP",
        "sample_count": 8,
    }
    assert (evidence.first_seen, evidence.last_seen) == (
        commands[1].timestamp,
        commands[0].timestamp,
    )


def test_persistence_similarity_and_multi_sensor_use_real_flow_features() -> None:
    flows = [
        flow(index * 120, f"10.0.0.{host}", sensor=sensor)
        for index in range(6)
        for host in range(1, 4)
        for sensor in ("s1", "s2")
    ]
    persistence = PersistenceRarityDetector().analyze(context(flows, minimum_distinct_clients=3))
    similarity = ProtocolSimilarityDetector().analyze(context(flows, minimum_distinct_clients=3))
    multi = MultiSensorDetector().analyze(context(flows, minimum_distinct_clients=3))
    assert persistence[0].metrics["duration_seconds"] >= 600
    assert similarity[0].metrics["dominant_feature_ratio"] == 1.0
    assert multi[0].metrics["distinct_sensors"] == 2
    assert multi[0].metrics["independent_hosts"] == 3


def test_persistence_rarity_groups_flows_only_once(monkeypatch) -> None:
    flows = [
        flow(
            index * 120,
            f"10.0.{candidate}.{host}",
            destination=f"203.0.113.{candidate}",
        )
        for candidate in range(1, 4)
        for index in range(6)
        for host in range(1, 4)
    ]
    original_groups = detectors_module._groups
    group_calls = 0

    def counted_groups(analysis_context: AnalysisContext):
        # 후보 수와 무관하게 전체 Flow grouping은 한 번만 수행해야 한다.
        nonlocal group_calls
        group_calls += 1
        return original_groups(analysis_context)

    monkeypatch.setattr(detectors_module, "_groups", counted_groups)

    evidence = PersistenceRarityDetector().analyze(context(flows, minimum_distinct_clients=3))

    assert len(evidence) == 3
    assert group_calls == 1


def test_synthetic_pipeline_combines_all_detector_evidence() -> None:
    flows = [
        flow(index * 30, f"10.0.0.{host}", sensor=("s1", "s2")[host % 2])
        for index in range(8)
        for host in range(1, 7)
    ]
    evidence = run_detectors(context(flows, minimum_distinct_clients=3, periodicity_min_samples=5))
    candidate = score_candidates(evidence, minimum_samples=5)[0]
    assert candidate.candidate_ip == C2
    assert candidate.score >= 60
    assert {item.type for item in candidate.evidence} >= {
        "COMMON_DESTINATION",
        "PERIODIC_BEACON",
        "SYNCHRONIZED_COMMUNICATION",
        "PROTOCOL_PAYLOAD_SIMILARITY",
        "MULTI_SENSOR_CONTEXT",
    }
