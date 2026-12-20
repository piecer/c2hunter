"""Direct command invocation with immutable, noncanonical IPv6 Flow objects."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from c2hunter_analysis.detectors import CommandAttackDetector
from c2hunter_analysis.domain import AnalysisContext, Evidence, Flow

START = datetime(2026, 1, 1, tzinfo=UTC)
PEER = "2001:db8::1"
ALIAS = "2001:0DB8:0:0:0:0:0:1"
TARGET = "2001:db8::2"
TARGET_ALIAS = "2001:0DB8::0002"
HOSTS = ("fd00::1", "fd00::2", "fd00::3")


def _episode(hosts=HOSTS, target=TARGET) -> list[Flow]:
    commands = [
        Flow("s", START + timedelta(seconds=60), PEER, host, 4444, 5555, "UDP", "INBOUND")
        for host in hosts
    ]
    effects = [
        Flow("s", START + timedelta(seconds=61), host, target, 5555, 80, "UDP", "OUTBOUND")
        for host in hosts
    ]
    return commands + effects


def _detect(rows: list[Flow], warnings: set[str] | None = None) -> list[Evidence]:
    context = AnalysisContext(
        "fixture",
        START,
        START + timedelta(hours=1),
        rows,
        parameters={"c2_policy_version": "service-v1", "_c2_policy_warnings": warnings},
    )
    return CommandAttackDetector().analyze(context)


def test_tcp_command_qualification_uses_the_numeric_connection():
    rows = _episode()
    commands = [
        replace(row, protocol="TCP", tcp_flags_observed=True, tcp_ack_count=1, tcp_ack_only_count=1)
        for row in rows[:3]
    ]

    def replies(peer: str) -> list[Flow]:
        return [
            replace(
                row,
                source_ip=row.destination_ip,
                destination_ip=peer,
                source_port=row.destination_port,
                destination_port=row.source_port,
                direction="OUTBOUND",
            )
            for row in commands
        ]

    (winner,) = _detect([*commands, *replies(PEER), *rows[3:]])
    assert _detect([*commands, *replies(TARGET), *rows[3:]]) == []
    aliases = replies(ALIAS)
    assert _detect([*commands, *aliases, *rows[3:]]) == [winner]
    assert all(row.destination_ip == ALIAS for row in aliases)


def test_aliases_cannot_supply_distinct_commanded_hosts():
    rows = _episode(("fd00::1", "FD00:0::1", "fd00::0001"))
    assert _detect(rows) == _detect(rows[::-1]) == []


def test_fallback_changes_the_window_algorithm_not_endpoint_identity():
    def fallback(rows: list[Flow]) -> list[Evidence]:
        warnings: set[str] = set()
        extra = [replace(rows[0], source_port=7000 + i) for i in range(8)]
        result = _detect([*rows, *extra], warnings)
        assert warnings == {"COMMAND_LEGACY_FALLBACK"}
        return result

    (winner,) = fallback(_episode())
    assert winner.version == CommandAttackDetector().version
    assert fallback(_episode(("fd00::1", "FD00:0::1", "fd00::0001"))) == []
    assert fallback(_episode(target=ALIAS)) == []
    rows = _episode()
    rows[1] = replace(rows[1], source_ip=ALIAS, destination_ip="FD00::02")
    rows[3] = replace(rows[3], destination_ip=TARGET_ALIAS)
    assert fallback(rows) == [winner]
    prior = replace(rows[4], destination_ip=TARGET_ALIAS, timestamp=START + timedelta(seconds=59))
    assert fallback([*rows, replace(prior, packet_count=10)]) == []


def test_host_effects_cannot_target_the_command_peer_by_another_name():
    assert _detect(_episode(target=ALIAS)) == []


def test_effects_match_numeric_host_and_target():
    rows = _episode()
    rows[3] = replace(rows[3], source_ip="FD00::01", destination_ip=TARGET_ALIAS)
    assert _detect(rows) == _detect(rows[::-1]) == _detect(_episode())


def test_baseline_matches_the_full_numeric_target():
    rows = _episode()
    baseline = replace(
        rows[3],
        timestamp=START + timedelta(seconds=59),
        destination_ip=TARGET_ALIAS,
        packet_count=4,
    )
    assert _detect([*rows, baseline]) == []
    other_port = replace(baseline, destination_port=81)
    (winner,) = _detect([*rows, other_port])
    assert [winner] == _detect([*rows, replace(other_port, destination_ip=TARGET)])
    assert winner.metrics["baseline_packets"] == 0 and winner.metrics["episode_targets"] == 2


def test_aliases_compete_for_one_deterministic_winner_without_mutating_commands():
    rows = _episode()
    duplicate = [replace(row, source_ip=ALIAS, source_port=4443) for row in rows[:3]]
    combined = rows + duplicate
    (winner,) = _detect(combined)
    assert _detect(combined[::-1]) == [winner]
    assert winner.candidate_ip == PEER and winner.hosts == HOSTS
    assert winner.metrics["service_port"] == 4443
    assert winner.metrics["streams_examined"] == winner.metrics["anchors_examined"] == 2
    assert all(row.source_ip == ALIAS for row in duplicate)


@pytest.mark.parametrize("cap", [8, 128])
def test_command_stream_and_anchor_budgets_span_aliases(cap):
    rows = _episode()
    for i in range(1, cap + 1):
        rows.append(
            replace(
                rows[0],
                source_ip=ALIAS if i % 2 else PEER,
                source_port=4444 + i if cap == 8 else 4444,
                timestamp=rows[0].timestamp + timedelta(seconds=i),
            )
        )
    warnings: set[str] = set()
    (match,) = _detect(rows[:-1], warnings)
    assert not warnings and match.version == "2.0.0"
    assert match.metrics["anchors_examined"] == cap
    assert match.metrics["streams_examined"] == (8 if cap == 8 else 1)
    (legacy,) = _detect(rows, warnings)
    assert warnings == {"COMMAND_LEGACY_FALLBACK"}
    assert legacy.version == CommandAttackDetector().version


def test_aliases_do_not_consume_extra_global_stream_or_target_slots():
    rows = _episode()
    peers = [replace(rows[0], source_ip=f"2001:db8:1::{n:x}") for n in range(1, 2048)]
    targets = [replace(rows[3], destination_ip=f"2001:db8:2::{n:x}") for n in range(1, 2048)]
    warnings: set[str] = set()
    aliases = [replace(rows[0], source_ip=ALIAS), replace(rows[3], destination_ip=TARGET_ALIAS)]
    (match,) = _detect([*rows, *peers, *targets, *aliases], warnings)
    assert not warnings
    assert match.metrics["streams_examined"] == match.metrics["anchors_examined"] == 1
    assert match.metrics["episode_targets"] == 2048
    assert match.metrics["attack_target"] == TARGET and match.metrics["effect_count"] == 4
