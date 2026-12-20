"""Synthetic job-local cohorts. The comparison is not a threat verdict."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone

import pytest

from c2hunter_analysis.behavior_discovery import discover_behavior_candidates
from c2hunter_analysis.domain import AnalysisContext, Flow

START = datetime(2026, 1, 1, tzinfo=UTC)
PEER = "203.0.113.42"
HOST = "10.0.0.8"


def stream(
    peer: str = PEER,
    *,
    host: str = HOST,
    sensor: str = "local",
    port: int = 443,
    regular: bool = True,
) -> list[Flow]:
    times = range(0, 240, 30) if regular else (0, 1, 3, 11, 43, 171, 683, 2731)
    return [
        Flow(
            sensor_id=sensor,
            source_ip=host,
            destination_ip=peer,
            source_port=50000,
            destination_port=port,
            protocol="TCP",
            direction="OUTBOUND",
            timestamp=START + timedelta(seconds=t),
            total_bytes=120 if regular else (64, 128, 256, 512)[i % 4],
        )
        for i, t in enumerate(times)
    ]


def population(count: int = 7, *, port: int = 443) -> list[Flow]:
    return [
        row
        for n in range(1, count + 1)
        for row in stream(f"198.51.100.{n}", port=port, regular=False)
    ]


def context(rows: list[Flow]) -> AnalysisContext:
    return AnalysisContext(
        dataset_id="synthetic",
        start=START,
        end=START + timedelta(hours=2),
        flows=rows,
        parameters={"c2_policy_version": "service-v1"},
        clock_offsets_ms={"local": 0.0},
    )


@pytest.mark.parametrize("other_port", [53, 123, 8443])
def test_shared_peer_secondary_is_visible_only_in_opt_in_and_owns_its_evidence(other_port):
    other = stream(host="10.0.0.1", port=other_port, regular=False)
    other = [replace(row, protocol="UDP") for row in other + other[:1]]
    target = stream()
    rows = population() + target + other
    ctx = context(rows)
    legacy = discover_behavior_candidates(replace(ctx, parameters={}))
    explicit = replace(ctx, parameters={"c2_policy_version": "legacy"})
    assert legacy == discover_behavior_candidates(explicit)
    assert not legacy.candidates
    result = discover_behavior_candidates(ctx)
    assert [item.candidate_ip for item in result.candidates] == [PEER]
    assert result == discover_behavior_candidates(context(rows[::-1]))
    assert (result.examined_peer_count, result.excluded_peer_count) == (8, 0)
    winner = result.candidates[0]
    assert winner.internal_hosts == (HOST,)
    assert winner.protocols == ("TCP",)
    assert winner.ports == (443,)
    assert (winner.first_seen, winner.last_seen) == (START, target[-1].timestamp)
    assert "PRIMARY_STREAM_ONLY" not in winner.limitations
    assert "MULTISTREAM_BEST_ONLY" in winner.limitations
    assert all(f.metrics["record_count"] == 8 for f in winner.factors)
    if other_port == 8443:
        assert "INSUFFICIENT_SERVICE_COHORT" in result.warnings
    else:
        assert "COMMON_SERVICES_EXCLUDED" in result.warnings
    trusted = discover_behavior_candidates(ctx, trusted_peers={PEER})
    assert not trusted.candidates
    assert (trusted.examined_peer_count, trusted.excluded_peer_count) == (7, 1)
    assert "TRUSTED_PEERS_EXCLUDED" in trusted.warnings


def inbound(row: Flow) -> Flow:
    return replace(
        row,
        direction="INBOUND",
        source_ip=row.destination_ip,
        source_port=row.destination_port,
        destination_ip=row.source_ip,
        destination_port=row.source_port,
    )


@pytest.mark.parametrize("competing", [7, 8])
def test_only_eligible_retained_streams_compete_for_eight_slots(competing):
    target = stream()
    rows = population() + target
    # The last tie sorts before the target by host only in the nine-stream case.
    for n in range(competing):
        rows += stream(host=f"10.0.0.{n}", port=9000 + n)
    common = stream(port=53) + stream(port=123)
    sparse = stream(port=22)[:7]
    rows += common * 2 + sparse + [inbound(r) for r in sparse]
    flood = replace(target[0], destination_port=80, packet_count=1000, tcp_flags={"syn": 1000})
    rows += [flood] * 9
    result = discover_behavior_candidates(context(rows))
    assert result == discover_behavior_candidates(context(rows[::-1]))
    assert (result.examined_peer_count, result.excluded_peer_count) == (8, 0)
    assert {
        "SUPPRESSED_CONTROL_OR_RETRY_ROWS",
        "COMMON_SERVICES_EXCLUDED",
        "INSUFFICIENT_STREAM_SAMPLES",
    } <= set(result.warnings)
    assert bool(result.candidates) is (competing == 7)
    assert ("STREAM_BUDGET_PARTIAL" in result.warnings) is (competing == 8)
    # An inbound row on the target raises its retained count without adding an outbound sample.
    promoted = discover_behavior_candidates(context(rows + [inbound(target[0])]))
    assert [item.candidate_ip for item in promoted.candidates] == [PEER]
    assert ("STREAM_BUDGET_PARTIAL" in promoted.warnings) is (competing == 8)


def test_cohort_uses_median_per_peer_not_first_stream_or_stream_count():
    rows = stream()
    for index, deviation in enumerate((50, 50, 50, 70, 70, 70, 40, 60, 90)):
        peer = f"198.51.100.{min(index, 6)}"
        samples = stream(peer, host=f"10.1.0.{index}", regular=False)
        rows += [
            replace(row, total_bytes=100 + (-1) ** i * deviation) for i, row in enumerate(samples)
        ]
    result = discover_behavior_candidates(context(rows))
    assert result.examined_peer_count == 8
    assert [item.candidate_ip for item in result.candidates] == [PEER]
    metrics = {f.name: f.metrics for f in result.candidates[0].factors}
    assert metrics["RELATIVE_RECORD_SIZE_STABILITY"]["cohort_median"] == pytest.approx(0.55)
    assert {m["cohort_peers"] for m in metrics.values()} == {8}
    assert result == discover_behavior_candidates(context(rows[::-1]))


@pytest.mark.parametrize("missing", ["peer", "timing", "alias"])
def test_duplicate_streams_and_coincident_times_cannot_pad_a_cohort(missing):
    rows = population(5) + stream()
    rows += stream("2001:db8::1", regular=False)
    rows += stream("2001:db8::1", host="10.1.0.1", regular=False)
    if missing == "timing":
        rows += [replace(r, timestamp=START) for r in stream("198.51.100.9", regular=False)]
    elif missing == "alias":
        rows += stream("2001:0db8:0:0:0:0:0:1", host="10.1.0.2", regular=False)
    result = discover_behavior_candidates(context(rows))
    assert not result.candidates
    assert result == discover_behavior_candidates(context(rows[::-1]))
    if missing == "timing":
        assert result.examined_peer_count == 8
        assert "INSUFFICIENT_FEATURE_COHORT" in result.warnings
        assert "INSUFFICIENT_DISTINCT_TIMESTAMPS" in result.warnings
    else:
        assert result.examined_peer_count == 7
        assert "INSUFFICIENT_SERVICE_COHORT" in result.warnings


@pytest.mark.parametrize(
    ("offset", "host"),
    [(0.0, "10.0.0.1"), (2000.0, "10.0.0.1"), (-2001.0, HOST), (float("inf"), HOST)],
)
def test_single_best_is_chosen_after_clock_penalty_then_by_key(offset, host):
    rows = population() + stream() + stream(host="10.0.0.1", sensor="remote")
    ctx = replace(context(rows), clock_offsets_ms={"local": 0.0, "remote": offset})
    result = discover_behavior_candidates(ctx)
    assert len(result.candidates) == 1
    winner = result.candidates[0]
    assert winner.internal_hosts == (host,)
    reference = discover_behavior_candidates(context(rows[:-8]))
    assert winner.anomaly_score == reference.candidates[0].anomaly_score
    assert {f.metrics["cohort_peers"] for f in winner.factors} == {8}
    assert ("CAPTURE_CLOCK_UNCERTAINTY" in result.warnings) is (host == HOST)
    assert "CAPTURE_CLOCK_UNCERTAINTY" not in winner.limitations
    assert result == discover_behavior_candidates(replace(ctx, flows=rows[::-1]))


def test_partial_quality_is_visible_even_without_a_candidate():
    rows = [replace(r, timestamp=START) for r in stream(sensor="remote")] + stream()
    ctx = replace(context(rows), clock_offsets_ms={"remote": -3000.0})
    result = discover_behavior_candidates(ctx)
    assert not result.candidates
    assert {
        "CAPTURE_CLOCK_UNCERTAINTY",
        "CAPTURE_CLOCK_UNOBSERVED",
        "INSUFFICIENT_DISTINCT_TIMESTAMPS",
        "INSUFFICIENT_SERVICE_COHORT",
    } <= set(result.warnings)


def test_non_ascii_protocol_is_not_an_unbounded_uppercase_stream_identity():
    rows = population() + stream()
    unusual = replace(rows[0], protocol="\U00010000" + "\u0390" * 250, destination_ip="192.0.2.1")
    result = discover_behavior_candidates(context([*rows, unusual]))
    assert "INVALID_FLOW_ROWS_SKIPPED" in result.warnings
    assert (result.examined_peer_count, result.excluded_peer_count) == (8, 0)
    assert result.candidates == discover_behavior_candidates(context(rows)).candidates


def test_expanded_trusted_ipv6_literal_applies_to_every_stream_of_same_peer():
    rows = population() + stream("2001:db8::9")
    trusted = {"2001:db8:0:0:0:0:0:9"}
    result = discover_behavior_candidates(context(rows), trusted_peers=trusted)
    assert not result.candidates
    assert (result.examined_peer_count, result.excluded_peer_count) == (7, 1)
    assert "TRUSTED_PEERS_EXCLUDED" in result.warnings


def test_equal_instants_have_stable_wire_timestamps_after_reversal():
    rows = population() + stream()
    last = rows[-1]
    rows.append(replace(last, timestamp=last.timestamp.astimezone(timezone(timedelta(hours=9)))))
    forward = discover_behavior_candidates(context(rows)).candidates[0]
    reverse = discover_behavior_candidates(context(rows[::-1])).candidates[0]
    assert forward.last_seen.isoformat() == reverse.last_seen.isoformat()


def test_job_budget_does_not_override_the_stricter_row_budget(monkeypatch):
    from c2hunter_analysis import behavior_discovery as discovery

    assert discovery.MAX_JOB_STREAMS == 2048
    assert discovery.MAX_INPUT_FLOWS // discovery.MIN_RECORDS == 1024
    # The production job ceiling is unreachable under the row ceiling. Exercise
    # the final slot and +1 without raising any of the original admission limits.
    monkeypatch.setattr(discovery, "MAX_JOB_STREAMS", 8)
    rows = population() + stream()
    result = discover_behavior_candidates(context(rows))
    assert result.candidates and "STREAM_BUDGET_PARTIAL" not in result.warnings
    rows += stream("203.0.113.99", regular=False)
    capped = discover_behavior_candidates(context(rows))
    assert capped.candidates == result.candidates
    assert (capped.examined_peer_count, capped.excluded_peer_count) == (8, 1)
    assert "STREAM_BUDGET_PARTIAL" in capped.warnings
    assert capped == discover_behavior_candidates(context(rows[::-1]))
