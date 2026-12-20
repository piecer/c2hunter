"""Regression cases for the job-local boundary and retry gate."""

import gc
import tracemalloc
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta, timezone

import pytest
from test_c2_multistream_discovery import START, context, stream

from c2hunter_analysis import tcp_sessions
from c2hunter_analysis.behavior_discovery import MAX_INPUT_FLOWS, discover_behavior_candidates
from c2hunter_analysis.tcp_sessions import qualified_tcp_flow_ids, syn_retry_duplicate_flow_ids


def retries():
    row = stream("2001:db8::1")[0]
    return [
        replace(
            row,
            destination_ip="2001:0db8:0:0:0:0:0:1" if i % 2 else row.destination_ip,
            timestamp=START + timedelta(seconds=second),
            tcp_flags_observed=True,
            tcp_flags={"syn": 1},
            tcp_syn_count=1,
            tcp_syn_only_count=1,
            tcp_syn_only_observations=((0, 12345),),
        )
        for i, second in enumerate((0, 2, 6, 12))
    ]


def test_nonlocal_discovery_cannot_apply_numeric_retry_gate_to_literal_streams():
    ctx = context(retries())
    before = deepcopy(ctx)
    legacy = replace(ctx, parameters={})
    expected = discover_behavior_candidates(legacy)
    assert expected.excluded_peer_count == 2
    assert "SUPPRESSED_CONTROL_OR_RETRY_ROWS" not in expected.warnings
    assert discover_behavior_candidates(ctx, job_local_shadow=False) == expected
    local = discover_behavior_candidates(ctx)
    assert local.excluded_peer_count == 1
    assert "SUPPRESSED_CONTROL_OR_RETRY_ROWS" in local.warnings
    assert qualified_tcp_flow_ids(ctx) == {id(ctx.flows[0])}
    assert qualified_tcp_flow_ids(legacy) == {id(f) for f in ctx.flows}
    assert ctx == before


@pytest.mark.parametrize(
    "other",
    [
        {"domain": "trusted.test"},
        {"tls_fingerprint": "a" * 64},
        {"certificate_fingerprint": "b" * 64},
        {"total_bytes": 100},
        {"tcp_syn_only_observations": ((0, 10),)},
    ],
)
def test_service_retry_qualification_uses_numeric_ties_and_observed_labels(other):
    # 60 < 100 bytes and sequence 2 < 10. Address spelling is not a deciding field.
    rows = [replace(f, total_bytes=60, tcp_syn_only_observations=((0, 2),)) for f in retries()]
    last = replace(rows[-1], destination_ip=rows[0].destination_ip, **other)
    expected = {id(rows[0]), id(last)}
    for ordered in ([*rows, last], [last, *reversed(rows)]):
        ctx = context(ordered)
        before = deepcopy(ctx)
        assert syn_retry_duplicate_flow_ids(ctx) == {id(f) for f in rows[1:]}
        assert qualified_tcp_flow_ids(ctx) == expected
        profiles = tcp_sessions.tcp_profiles(ctx)[1][rows[0].destination_ip]
        (profile,) = profiles.values()
        (episode,) = profile.periodic_syn_retries(ctx)
        assert [id(f) for f in episode.rows] == [id(f) for f in rows]
        assert ctx == before


def test_equivalent_tcp_spelling_cannot_interrupt_numeric_sequence_order():
    rows = [replace(f, protocol="tcp", tcp_syn_only_observations=((0, 2),)) for f in retries()]
    separate = replace(rows[-1], protocol="TCP", tcp_syn_only_observations=((0, 10),))
    for ordered in ([*rows, separate], [separate, *reversed(rows)]):
        assert qualified_tcp_flow_ids(context(ordered)) == {id(rows[0]), id(separate)}


def test_tied_absolute_syn_times_compare_sequences_not_aggregate_start_times():
    rows = [replace(f, tcp_syn_only_observations=((0, 2),)) for f in retries()]
    separate = replace(
        rows[-1],
        timestamp=START + timedelta(seconds=11),
        duration_seconds=1.0,
        tcp_syn_only_observations=((1_000_000, 10),),
    )
    for ordered in ([*rows, separate], [separate, *reversed(rows)]):
        assert qualified_tcp_flow_ids(context(ordered)) == {id(rows[0]), id(separate)}


def test_maximum_eligible_alias_aggregates_fit_discovery_budget():
    assert MAX_INPUT_FLOWS == 8192
    start = START.astimezone(timezone(timedelta(hours=9)))
    seed = replace(
        stream()[0],
        source_ip="FD00:AAAA:FFFF:ABCD:FFFF:EEEE:AAAA:BBBB",
        packet_count=2048,
        total_bytes=122880,
        duration_seconds=600.0,
        tcp_flags={"ack": 1024, "syn": 1024, "rst": 512},
        tcp_flags_observed=True,
        tcp_syn_count=1024,
        tcp_ack_count=1024,
        tcp_rst_count=512,
        tcp_syn_only_count=512,
        tcp_syn_ack_count=512,
        tcp_ack_only_count=512,
    )
    rows = [
        replace(
            seed,
            timestamp=start + timedelta(microseconds=i),
            source_port=10000 + i,
            destination_ip=f"2001:0DB8:BBBB:ABCD:EEEE:AAAA:DDDD:{0x1000 + i % 184:X}",
        )
        for i in range(MAX_INPUT_FLOWS)
    ]
    ctx = replace(context(rows), internal_cidrs=("fd00::/8",))
    tracing = tracemalloc.is_tracing()
    if not tracing:
        gc.collect()
        tracemalloc.start()
    try:
        result = discover_behavior_candidates(ctx)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        if not tracing:
            tracemalloc.stop()
    assert (result.examined_peer_count, result.excluded_peer_count) == (184, 0)
    assert result.warnings == ("AGGREGATED_FLOW_TIMING_UNAVAILABLE", "INSUFFICIENT_FEATURE_COHORT")
    assert all(f.source_ip == seed.source_ip for f in rows)
    if not tracing:
        assert peak <= 12 * 1024 * 1024


def test_retry_profiles_only_for_observed_keys_but_include_all_their_rows(monkeypatch):
    attempts = retries()
    response = replace(
        attempts[0],
        source_ip=attempts[0].destination_ip,
        destination_ip=attempts[0].source_ip,
        source_port=443,
        destination_port=50000,
        direction="INBOUND",
        tcp_syn_only_observations=None,
        tcp_syn_count=0,
        tcp_syn_only_count=0,
        tcp_flags={"rst": 1},
        tcp_rst_count=1,
        timestamp=START + timedelta(seconds=13),
    )
    unobserved = replace(attempts[0], tcp_syn_only_observations=None)
    unrelated = [replace(unobserved, source_port=i) for i in range(32)]
    rows = [response, *unrelated, *attempts]
    observed = []
    add = tcp_sessions.TCPConnectionProfile.add

    def record(profile, ctx, row):
        observed.append(id(row[1]))
        return add(profile, ctx, row)

    monkeypatch.setattr(tcp_sessions.TCPConnectionProfile, "add", record)
    ctx = context(rows)
    (selection,) = tcp_sessions.bounded_syn_retry_selections(ctx)
    assert observed == [id(f) for f in [*attempts, response]]
    assert selection.episode is not None
    assert (
        selection.profile.syn_retry_outcome(ctx, selection.episode) == "REFUSED_OR_RESET_OBSERVED"
    )
    # An incomplete SYN on the same key must still invalidate this retry episode.
    assert not syn_retry_duplicate_flow_ids(context([*rows, unobserved]))
    observed.clear()
    ctx.parameters["tcp_syn_retry_detection_enabled"] = False
    assert not syn_retry_duplicate_flow_ids(ctx)
    assert not observed
