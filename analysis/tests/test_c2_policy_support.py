"""Boundary controls for the scoped detector gate and fallback."""

from dataclasses import replace
from datetime import timedelta

import pytest
from test_c2_policy_scope import PEER, START, Plugin, beacon, context, legacy
from test_tcp_session_gating import context as tcp_context
from test_tcp_session_gating import tcp_flow

from c2hunter_analysis import _detector_common, command_episodes
from c2hunter_analysis._detector_common import _base_evidence, _EvidenceSources, _sources
from c2hunter_analysis.c2_policy import service_scores
from c2hunter_analysis.detectors import DEFAULT_DETECTORS, run_detectors
from c2hunter_analysis.domain import AllowlistEntry, Evidence


def two_services():
    return beacon() + [
        replace(row, source_ip="10.0.0.2", timestamp=row.timestamp + timedelta(seconds=10))
        for row in beacon(80)
    ]


@pytest.mark.parametrize("budget", ["items", "links", "plugin"])
def test_overflow_uses_unscoped_gate_once_without_repeating_plugins(monkeypatch, budget):
    ctx = context(two_services(), minimum_distinct_clients=2)
    old = replace(ctx, parameters={"minimum_distinct_clients": 2})
    extra = Evidence("192.0.2.40", "CUSTOM", "plugin", "1", 12, 12, "fixture")
    plugin = Plugin(extra)
    expected = run_detectors(old) + [extra]
    calls = []
    command = command_episodes.command_episodes

    def count(*args):
        calls.append(1)
        return command(*args)

    monkeypatch.setattr(command_episodes, "command_episodes", count)
    if budget == "links":
        monkeypatch.setattr(_EvidenceSources, "MAX_LINKS", 20)
    else:
        monkeypatch.setattr(_EvidenceSources, "MAX_ITEMS", 5 if budget == "plugin" else 3)
    gate, scored, warnings = service_scores(
        ctx, lambda: run_detectors(ctx, (*DEFAULT_DETECTORS, plugin)), [], START, 5
    )
    assert plugin.calls == 1 and len(calls) <= 1
    assert gate == expected
    assert scored == legacy(old, expected)
    assert "SERVICE_SCOPE_FALLBACK" in warnings and "SERVICE_POLICY_APPLIED" not in warnings
    assert _sources.get() is None and "_c2_policy_warnings" not in ctx.parameters


def test_late_fallback_keeps_ip_exclusion_and_real_unscoped_gate(monkeypatch):
    ctx = context(two_services(), minimum_distinct_clients=2)
    monkeypatch.setattr(_EvidenceSources, "MAX_ITEMS", 4)
    gate, scored, warnings = service_scores(
        ctx, lambda: run_detectors(ctx), [AllowlistEntry("IP", PEER, "")], START, 5
    )
    assert scored == []
    assert gate == run_detectors(replace(ctx, parameters={"minimum_distinct_clients": 2}))
    assert "SERVICE_SCOPE_FALLBACK" in warnings


def test_repeated_plugin_support_is_charged_before_using_the_scoped_gate(monkeypatch):
    ctx = context(two_services(), minimum_distinct_clients=2)
    expected = run_detectors(replace(ctx, parameters={"minimum_distinct_clients": 2}))
    monkeypatch.setattr(_EvidenceSources, "MAX_LINKS", 40)

    class Repeated:
        name = "repeated"
        version = "1"
        calls = 0

        def analyze(self, context):
            self.calls += 1
            assert context is ctx
            rows = [(row.source_ip, row) for row in context.flows[:5]]
            item = _base_evidence(PEER, "CUSTOM", self.name, 1, rows, {}, "fixture")
            return [item] * 4

    repeated = Repeated()
    gate, _, warnings = service_scores(
        ctx, lambda: run_detectors(ctx, (*DEFAULT_DETECTORS, repeated)), [], START, 5
    )
    assert repeated.calls == 1
    assert "SERVICE_SCOPE_FALLBACK" in warnings
    assert gate[:-4] == expected
    assert [item.type for item in gate[-4:]] == ["CUSTOM"] * 4


def test_peer_scan_cannot_become_two_service_sessions_after_splitting():
    rows = []
    for i in range(1, 9):
        host = f"10.0.0.{i}"
        remote = 80 if i <= 4 else 443
        rows.extend(
            [
                tcp_flow(
                    i,
                    host,
                    direction="INBOUND",
                    source_port=remote,
                    destination_port=41000,
                    syn=1,
                    ack=1,
                    syn_only=1,
                    ack_only=1,
                    bidirectional=True,
                ),
                tcp_flow(
                    i + 0.01,
                    host,
                    direction="OUTBOUND",
                    source_port=41000,
                    destination_port=remote,
                    syn=1,
                    ack=1,
                    syn_ack=1,
                    bidirectional=True,
                ),
            ]
        )
    ctx = tcp_context(rows, c2_policy_version="service-v1")
    gate, scored, warnings = service_scores(ctx, lambda: run_detectors(ctx), [], START, 5)
    assert gate == scored == []
    assert warnings == {"SERVICE_POLICY_APPLIED"}
    ctx.parameters["tcp_scan_suppression_enabled"] = False
    gate, scored, _ = service_scores(ctx, lambda: run_detectors(ctx), [], START, 5)
    assert len(scored) == 1
    assert sum(item.type == "TCP_SESSION_QUALITY" for item in gate) == 2
    assert sum(item.type == "TCP_SESSION_QUALITY" for item in scored[0].evidence) == 1


def test_stop_before_constructing_over_budget_scoped_evidence(monkeypatch):
    ctx = context(two_services(), minimum_distinct_clients=2)
    monkeypatch.setattr(_EvidenceSources, "MAX_ITEMS", 3)
    built = []

    def observe(*args):
        source = _sources.get()
        if source and not source.overflow:
            built.append(args[1])
        return Evidence(*args)

    monkeypatch.setattr(_detector_common, "Evidence", observe)
    gate, _, warnings = service_scores(ctx, lambda: run_detectors(ctx), [], START, 5)
    assert "SERVICE_SCOPE_FALLBACK" in warnings
    assert gate == run_detectors(replace(ctx, parameters={"minimum_distinct_clients": 2}))
    assert len(built) == 3


def test_mixed_only_support_retains_ip_penalty_without_quality_borrowing():
    rows = [
        replace(
            beacon(port)[0],
            source_ip=f"10.0.0.{host}",
            total_bytes=60_000_000 if host == 1 else 240,
            packet_count=3,
            tcp_flags_observed=True,
            tcp_syn_only_count=1,
            tcp_syn_count=1,
            tcp_ack_count=2,
            tcp_ack_only_count=2,
        )
        for host, port in enumerate((80, 443, 443), 1)
    ]
    ctx = context(rows)
    gate, scored, warnings = service_scores(ctx, lambda: run_detectors(ctx), [], START, 5)
    primary = [item for item in gate if item.type != "TCP_SESSION_QUALITY"]
    assert [e.type for e in primary] == ["COMMON_DESTINATION", "PROTOCOL_PAYLOAD_SIMILARITY"]
    assert scored == legacy(ctx, primary)
    assert "HIGH_VOLUME" in {a.kind for a in scored[0].adjustments}
    assert "SERVICE_SCOPE_AMBIGUOUS" in warnings
