"""A refused service pass must consume the same retry budget as legacy."""

from dataclasses import replace
from datetime import timedelta

import pytest
from test_c2_policy_scope import START, beacon, context, evaluate, legacy

from c2hunter_analysis import tcp_sessions as tcp
from c2hunter_analysis._detector_common import _EvidenceSources, _sources
from c2hunter_analysis.c2_policy import service_scores
from c2hunter_analysis.detectors import DEFAULT_DETECTORS, run_detectors
from c2hunter_analysis.domain import AllowlistEntry
from c2hunter_analysis.service_scoring import capture_service_evidence

RULES = [AllowlistEntry("IP", "192.0.2.2", "unrelated")] * 129
FALLBACK = {"COMMAND_LEGACY_FALLBACK", "SERVICE_SCOPE_FALLBACK"}


def syn(second, port=443, local=50000, offsets=(0,)):
    return replace(
        beacon(port)[0],
        source_port=local,
        timestamp=START + timedelta(seconds=second),
        payload_length=None,
        total_bytes=60 * len(offsets),
        packet_count=len(offsets),
        duration_seconds=max(offsets),
        tcp_flags_observed=True,
        tcp_syn_count=len(offsets),
        tcp_syn_only_count=len(offsets),
        tcp_syn_only_observations=tuple((dt * 1_000_000, local) for dt in offsets),
    )


def pressure():
    late = [syn(t) for t in range(2400, 2450, 10)]
    early = [
        syn(t, 80, 41000 + i, (0, 2, 6, 12)) for i, t in enumerate([*range(61), 720, 820, 980])
    ]
    return late + early


@pytest.mark.parametrize("cause", ["services", "rows", "rules", "late_rules", "items", "iterator"])
def test_fallback_keeps_first_seen_retry_over_earlier_connections(monkeypatch, cause):
    rows = pressure()
    if cause == "services":
        rows += [replace(beacon(i, "UDP")[0], destination_ip="192.0.2.5") for i in range(9)]
    if cause == "rows":
        rows += [replace(rows[0], timestamp=START - timedelta(seconds=1))] * (8193 - len(rows))
    ctx = context(rows)
    old = replace(ctx, parameters={})
    expected = run_detectors(old)
    assert expected[0].metrics["internal_port"] == 50000
    assert expected[-1].metrics["internal_port"] == 41063
    assert expected[-1].metrics["reason"] == "candidate_evidence_budget_exceeded"
    if cause == "items":
        monkeypatch.setattr(_EvidenceSources, "MAX_ITEMS", 12)
    detectors = iter(DEFAULT_DETECTORS) if cause == "iterator" else DEFAULT_DETECTORS
    if cause == "late_rules":
        gate, scored, warnings = evaluate(ctx, entries=RULES)
    else:
        gate, scored, warnings = service_scores(
            ctx, lambda: run_detectors(ctx, detectors), RULES if cause == "rules" else [], START, 5
        )
    assert _sources.get() is None
    assert warnings == FALLBACK
    assert gate == expected
    assert scored == legacy(old, expected)
    (candidate,) = scored
    assert (candidate.candidate_kind, candidate.score) == ("COMMUNICATION_STATUS", 0)


def test_refused_observation_ties_keep_encounter_order_and_numeric_connections():
    # A different SYN sequence enters first at the final instant. Legacy sees
    # this as an interruption. Stable shadow ordering joins the four originals.
    original = [syn(t) for t in (0, 2, 6, 12)]
    interrupt = replace(original[-1], tcp_syn_only_observations=((0, 60000),))
    plain = [*original[:-1], interrupt, original[-1]]
    rows = [
        replace(
            row,
            source_ip="FD00::01" if i % 2 else "fd00::1",
            destination_ip="2001:0DB8::01" if i % 2 else "2001:db8::1",
        )
        for i, row in enumerate(plain)
    ]
    ctx = context(rows)
    stable = {id(rows[1]), id(rows[2]), id(rows[4])}
    assert tcp.syn_retry_duplicate_flow_ids(ctx) == stable
    with capture_service_evidence(ctx, RULES, START):
        assert not tcp.syn_retry_duplicate_flow_ids(ctx)
        (connections,) = tcp.tcp_profiles(ctx)[1].values()
        (profile,) = connections.values()
        assert not profile.periodic_syn_retries(ctx)
        assert [id(row) for _, row in profile.rows] == [id(row) for row in rows]
        # Nested non-refused work must not inherit the outer refusal.
        assert tcp.syn_retry_duplicate_flow_ids(context(rows)) == stable
        with capture_service_evidence(ctx):
            assert tcp.syn_retry_duplicate_flow_ids(ctx) == stable
        assert not tcp.syn_retry_duplicate_flow_ids(ctx)
    assert tcp.syn_retry_duplicate_flow_ids(ctx) == stable


@pytest.mark.parametrize("cause", ["rows", "rules", "standalone", "exact"])
def test_extra_retry_index_only_built_within_budget(monkeypatch, cause):
    count = 8193 if cause in {"rows", "standalone"} else 8192
    ctx = context([syn(i % 100, local=10000 + i) for i in range(count)])
    original = tcp._observed_retry_keys
    widths = []

    def measure(current, rows):
        result = original(current, rows)
        widths.append(len(result))
        return result

    monkeypatch.setattr(tcp, "_observed_retry_keys", measure)
    if cause == "standalone":
        assert not tcp.bounded_syn_retry_selections(ctx)
    else:
        with capture_service_evidence(ctx, RULES if cause == "rules" else [], START):
            assert not tcp.bounded_syn_retry_selections(ctx)
    assert widths == ([8192] if cause == "exact" else [])
