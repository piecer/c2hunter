"""Synthetic Flow aggregates only; exercise the real detector entrypoint."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from c2hunter_analysis.detectors import CommandAttackDetector, run_detectors
from c2hunter_analysis.domain import AnalysisContext, Evidence, Flow

START = datetime(2026, 1, 1, tzinfo=UTC)
PEER = "203.0.113.10"
TARGET = "198.51.100.20"
HOSTS = ("10.0.0.1", "10.0.0.2", "10.0.0.3")


def command(host: str, second: float) -> Flow:
    return Flow(
        "s1",
        START + timedelta(seconds=second),
        PEER,
        host,
        4444,
        5555,
        "UDP",
        "INBOUND",
        total_bytes=40,
    )


def outbound(host: str, second: float, packets: int = 1) -> Flow:
    return Flow(
        "s1",
        START + timedelta(seconds=second),
        host,
        TARGET,
        5555,
        80,
        "UDP",
        "OUTBOUND",
        packet_count=packets,
    )


def detect(rows: list[Flow], **params: object) -> list[Evidence]:
    ctx = AnalysisContext("synthetic", START, START + timedelta(hours=1), rows, parameters=params)
    return run_detectors(ctx, detectors=(CommandAttackDetector(),))


def service(rows: list[Flow], **params: object) -> list[Evidence]:
    return detect(rows, c2_policy_version="service-v1", **params)


def test_later_commands_can_explain_a_shared_effect_only_when_opted_in() -> None:
    rows = [command(HOSTS[0], 1)]
    rows.extend(command(host, 60) for host in HOSTS)
    rows.extend(outbound(host, 61) for host in HOSTS)
    assert detect(rows) == detect(rows, c2_policy_version="legacy") == []
    found = service(rows)
    assert len(found) == 1
    match = found[0]
    assert match.type == "COMMAND_ATTACK_CORRELATION"
    assert (match.candidate_ip, match.hosts, match.contribution) == (PEER, HOSTS, 25)
    assert match.first_seen == match.last_seen == START + timedelta(seconds=60)
    assert match.metrics["service_port"] == 4444
    assert match.metrics["service_protocol"] == "UDP"
    assert match.version != CommandAttackDetector().version
    assert service(list(reversed(rows))) == found


def test_episode_uses_first_command_per_host_with_inclusive_one_second_spread() -> None:
    a, b, c = HOSTS
    first = command(a, 60)
    repeated = outbound(a, 61)
    rows = [
        first,
        replace(first, sensor_id="s2", total_bytes=100),
        command(a, 60.75),
        command(b, 60.5),
        command(c, 61),
        repeated,
        repeated,
        outbound(b, 61.5),
        outbound(c, 71),
    ]
    found = service(rows)
    assert len(found) == 1
    assert service(rows[::-1]) == found
    assert found[0].sensors == ("s1",)
    assert found[0].metrics["effect_packets"] == 4
    assert found[0].metrics["sample_count"] == 7
    assert found[0].metrics["command_size"] == 120
    assert service([*rows[:4], command(c, 61.000001), *rows[5:]]) == []
    assert service([*rows[:-1], outbound(c, 61.999999)]) == []
    assert service([*rows[:-1], outbound(c, 71.000001)]) == []
    # A third host commanded much later cannot lend its earlier effect to this episode.
    past = [command(a, 60), command(b, 60), command(c, 65)]
    past.extend(outbound(host, 62) for host in HOSTS)
    assert len(detect(past)) == 1
    assert service(past) == []


@pytest.mark.parametrize("window", [1, 4, 10, 30])
def test_window_compares_only_effect_hosts_and_the_full_target(window: int) -> None:
    a, b, c = HOSTS
    idle = "10.0.0.4"
    rows = [
        command(a, 60),
        command(b, 60),
        command(c, 61),
        command(idle, 60),
        outbound(a, 60 - window),
        outbound(c, 61 - window),
        outbound(c, 60.999999),
        outbound(c, 61 - window - 0.000001, 50),
        outbound(idle, 59, 50),
        outbound(b, 60, 50),
        replace(outbound(b, 59, 50), protocol="TCP"),
        replace(outbound(b, 59, 50), destination_port=81),
        outbound(a, 60 + window, 3),
        outbound(b, 61, 3),
        outbound(c, 61 + window, 3),
        outbound(c, 61 + window + 0.000001, 50),
    ]
    opts = {"command_correlation_window_seconds": window}
    assert service([*rows, outbound(b, 59.999999)], **opts) == []
    (match,) = service(rows, **opts)
    assert match.hosts == HOSTS
    assert match.metrics["window_seconds"] == window
    assert match.metrics["baseline_packets"] == 3
    assert match.metrics["effect_packets"] == 9
    assert match.metrics["increase_ratio"] == 3.0
    assert match.metrics["affected_hosts"] == 3
    assert match.metrics["sample_count"] == 6
    assert service(rows[::-1], **opts) == [match]


def test_one_best_episode_beats_the_dominant_but_unqualified_target() -> None:
    hosts = (*HOSTS, "10.0.0.4")
    rows: list[Flow] = []
    for second in (60, 120):
        for port in (4444, 4445):
            rows.extend(replace(command(h, second), source_port=port) for h in hosts)
        # ports: each row represents a distinct effect per affected host
        for target, n, baseline, packets in (
            (80, 4, 2, 6),  # tie winner (port, service and anchor)
            (81, 4, 2, 6),
            (82, 4, 1, 3),  # equal ratio but fewer packets
            (83, 4, 4, 10),  # below threshold despite volume
            (84, 3, 0, 100),  # fewer hosts
            (85, 4, 5, 15),  # same ratio, more packets
            (86, 4, 1, 5),  # better ratio than any previous target
            (87, 4, 1, 4),  # lower ratio
        ):
            for host in hosts[:n]:
                if baseline:
                    rows.append(
                        replace(outbound(host, second - 1, baseline), destination_port=target)
                    )
                rows.append(replace(outbound(host, second + 1, packets), destination_port=target))
        noise = replace(outbound(hosts[0], second + 2, 100), destination_ip="198.51.100.9")
        rows.extend([noise] * 10)
    assert detect(rows) == []
    for cutoff, expected in ((87, 86), (85, 85), (84, 80)):
        cohort = [
            r for r in rows if r.direction == "INBOUND" or (r.destination_port or 0) <= cutoff
        ]
        (winner,) = service(cohort)
        assert winner.metrics["target_port"] == expected
        assert winner.metrics["service_port"] == 4444
        assert winner.first_seen == START + timedelta(seconds=60)
        assert winner.contribution == 25
        assert service(cohort[::-1]) == [winner]


def test_elapsed_windows_across_fold_do_not_merge_wall_clock_instants() -> None:
    zone = ZoneInfo("America/New_York")
    seed = datetime(2026, 11, 1, 5, 59, 59, tzinfo=UTC)
    rows = [
        replace(row, timestamp=(seed + (row.timestamp - START)).astimezone(zone))
        for host in HOSTS
        for row in (command(host, 0), outbound(host, 1))
    ]
    ctx = AnalysisContext(
        "fold",
        seed - timedelta(hours=1),
        seed + timedelta(hours=1),
        rows,
        parameters={"c2_policy_version": "service-v1"},
    )
    found = CommandAttackDetector().analyze(ctx)
    assert len(found) == 1
    assert found[0].metrics["effect_packets"] == 3


def valid_rows() -> list[Flow]:
    return [row for host in HOSTS for row in (command(host, 60), outbound(host, 61))]


def assert_fallback(rows: list[Flow], **params: object) -> None:
    warnings = {"SERVICE_POLICY_APPLIED"}
    legacy = detect(rows, **params)
    assert service(rows, _c2_policy_warnings=warnings, **params) == legacy
    assert warnings == {"SERVICE_POLICY_APPLIED", "COMMAND_LEGACY_FALLBACK"}


@pytest.mark.parametrize("window", [0, 31, True, 1.0, "10", None])
def test_unsupported_window_restores_legacy_even_without_evidence(window: object) -> None:
    rows = valid_rows()
    assert len(detect(rows)) == 1
    assert_fallback(rows, command_correlation_window_seconds=window)
    assert_fallback([], command_correlation_window_seconds=window)
    assert service(rows, command_correlation_window_seconds=window) == detect(rows)


def assert_admitted(rows: list[Flow]) -> None:
    warnings: set[str] = set()
    found = service(rows, _c2_policy_warnings=warnings)
    assert not warnings
    assert any(item.candidate_ip == PEER and item.version == "2.0.0" for item in found)


def test_raw_input_limit_precedes_indexing_even_when_spare_rows_are_out_of_scope() -> None:
    rows = valid_rows()
    outside = outbound(HOSTS[0], 4000)
    rows.extend([outside] * (8192 - len(rows)))
    assert_admitted(rows)
    assert_fallback([*rows, outside])


@pytest.mark.parametrize("per_peer", [True, False])
def test_service_stream_budget_is_per_peer_and_per_job(per_peer: bool) -> None:
    def stream(i: int) -> Flow:
        row = command(HOSTS[0], 60)
        if per_peer:
            return replace(row, source_port=4444 + i)
        return replace(row, source_ip=f"2001:db8::{i:x}")

    limit = 8 if per_peer else 2048
    rows = valid_rows() + [stream(i) for i in range(1, limit)]
    assert_admitted([*rows, stream(1)])
    assert_fallback([*rows, stream(limit)])


@pytest.mark.parametrize("per_peer", [True, False])
def test_distinct_anchor_limit_counts_across_service_streams(per_peer: bool) -> None:
    def anchor(i: int) -> Flow:
        row = command(HOSTS[0], 60 + i)
        peer = PEER if per_peer else f"2001:db8::{1 + i // 100:x}"
        return replace(row, source_ip=peer, source_port=4444 + i % 2)

    limit = 128 if per_peer else 2048
    rows = valid_rows() + [anchor(i) for i in range(1, limit)]
    assert_admitted([*rows, anchor(1)])
    assert_fallback([*rows, anchor(limit)])


@pytest.mark.parametrize("second", [59, 61])
def test_target_budget_counts_unique_full_keys_across_the_episode(second: int) -> None:
    def extra(i: int) -> Flow:
        return replace(
            outbound(HOSTS[i % 3], second), destination_ip="198.51.100.9", destination_port=i
        )

    rows = valid_rows() + [extra(i) for i in range(1, 2048)]
    assert_admitted([*rows, extra(1)])
    assert_fallback([*rows, extra(2048)])


def test_sparse_windows_do_not_rescan_unrelated_rows_for_each_anchor() -> None:
    class TrackedTime(datetime):
        calls = 0

        def __sub__(self, other):
            type(self).calls += 1
            return super().__sub__(other)

    outside = outbound(HOSTS[0], 3000)
    outside = replace(outside, timestamp=TrackedTime.fromisoformat(outside.timestamp.isoformat()))
    rows = valid_rows() + [command(host, 100 + i * 20) for i in range(120) for host in HOSTS]
    rows.extend([outside] * 2000)
    assert_admitted(rows)
    assert TrackedTime.calls <= 4 * len(rows)


def test_overlapping_anchors_do_not_rebuild_the_same_command_cohort() -> None:
    class Host(str):
        calls = 0

        def __hash__(self) -> int:
            type(self).calls += 1
            return super().__hash__()

    host = Host(HOSTS[0])
    rows = valid_rows() + [command(host, 80 + i / 1000) for i in range(127)]
    assert_admitted(rows)
    assert Host.calls < 20 * len(rows)


@pytest.mark.parametrize("second", [200.5, 202])
def test_work_exhaustion_including_discarded_visits_rolls_back_every_peer(second: float) -> None:
    rows = valid_rows()
    rows.extend(
        replace(command(host, 200 + i / 1000), source_ip="203.0.113.11")
        for i in range(64)
        for host in HOSTS
    )
    repeated = outbound(HOSTS[0], second)
    assert_admitted([*rows, *([repeated] * 100)])
    # More than 131072 overlapping visits, even when every matching row is too early.
    rows.extend([repeated] * 2049)
    assert len(detect(rows)) == 1
    assert_fallback(rows)
    assert_fallback(rows[::-1])
    assert_admitted(valid_rows())


@pytest.mark.parametrize(
    "extra",
    [
        replace(command(HOSTS[0], 100), protocol="X" * 33),
        replace(outbound(HOSTS[0], 100), protocol="test.example"),
        replace(command(HOSTS[0], 100), total_bytes=2**53 + 1),
        outbound(HOSTS[0], 100, 2**53 + 1),
    ],
)
def test_unsupported_index_scalars_refuse_the_entire_lane(extra: Flow) -> None:
    rows = valid_rows()
    assert_admitted([*rows, replace(extra, protocol="UDP", packet_count=2**53, total_bytes=2**53)])
    assert_fallback([*rows, extra])


def test_measured_counts_exclude_unqualified_commands_and_do_not_pool_services() -> None:
    a, b, c = HOSTS
    commands = [replace(command(h, 60), protocol="TCP") for h in HOSTS]
    effects = [outbound(h, 61, 3) for h in HOSTS]
    # TCP gate admits historical no-flags rows only when explicitly allowed or by default.
    strict = {"tcp_allow_legacy_without_flags": False}
    assert service(commands + effects, **strict) == []
    assert service([*commands[:2], command(c, 60), *effects]) == []
    assert service([*commands[:2], replace(commands[2], source_port=4445), *effects]) == []
    assert service([*commands, *effects[:2], replace(effects[2], protocol="TCP")]) == []
    assert service([*commands, *effects[:2], replace(effects[2], destination_port=81)]) == []
    assert service([*commands, *[replace(r, destination_ip=PEER) for r in effects]]) == []
    rows = [
        *commands,
        command(a, 60),
        command(a, 120),
        command(b, 120),
        command(c, 120),
        command("10.0.0.4", 120),
        replace(command(c, 120), source_port=4445),
        outbound(a, 121),
        outbound(b, 121),
        outbound(c, 121),
        replace(outbound(a, 121), destination_port=81),
        replace(outbound(a, 121), destination_ip=PEER),
    ]
    (item,) = service(rows, **strict)
    assert item.metrics["streams_examined"] == 2
    assert item.metrics["anchors_examined"] == 3
    assert item.metrics["episode_hosts"] == 4
    assert item.metrics["episode_targets"] == 2
    assert item.metrics["effect_count"] == item.metrics["affected_hosts"] == 3
    assert item.hosts == HOSTS
    assert service(rows[::-1], **strict) == [item]
    (tcp,) = service(commands + effects)
    assert tcp.metrics["service_protocol"] == "TCP"
    assert tcp.metrics["streams_examined"] == tcp.metrics["anchors_examined"] == 1


def test_invalid_ports_cannot_alias_missing_port_tie_keys() -> None:
    rows = valid_rows()
    missing = [replace(r, source_port=None) if r.direction == "INBOUND" else r for r in rows]
    assert_admitted(missing)
    assert_admitted([replace(r, source_port=0, destination_port=65535) for r in rows])
    assert_fallback([*missing, replace(command(HOSTS[0], 60), source_port=-1)])
    assert_fallback([*rows, replace(outbound(HOSTS[0], 61), destination_port=65536)])


def test_oversized_direction_refuses_the_lane_before_case_conversion() -> None:
    rows = valid_rows()
    assert_admitted([*rows, replace(rows[0], direction="UNKNOWN")])
    assert_fallback([*rows, replace(rows[0], direction="X" * 4096)])
