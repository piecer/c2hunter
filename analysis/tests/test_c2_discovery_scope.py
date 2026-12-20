"""Opt-in numeric endpoint identity does not rewrite historical observations."""

from dataclasses import replace
from datetime import timedelta

from test_c2_multistream_discovery import START, context, population, stream

from c2hunter_analysis.behavior_discovery import discover_behavior_candidates


def test_host_aliases_form_one_stream_without_changing_historical_inputs():
    rows = [
        replace(row, source_ip="fd00:0:0:0:0:0:0:1" if i % 2 else "fd00::1")
        for i, row in enumerate(stream())
    ]
    ctx = context(population() + rows)
    assert not discover_behavior_candidates(ctx, job_local_shadow=False).candidates
    (winner,) = discover_behavior_candidates(ctx).candidates
    assert winner.internal_hosts == ("fd00::1",)
    assert rows[1].source_ip == "fd00:0:0:0:0:0:0:1"


def test_retry_gate_uses_numeric_endpoints_before_grouping():
    seed = stream("2001:db8::1", host="fd00::1")[0]
    rows = [
        replace(
            seed,
            timestamp=START + timedelta(seconds=t),
            source_ip="fd00:0:0:0:0:0:0:1" if i % 2 else seed.source_ip,
            destination_ip="2001:db8:0:0:0:0:0:1" if i % 2 else seed.destination_ip,
            tcp_flags={"syn": 1},
            tcp_flags_observed=True,
            tcp_syn_count=1,
            tcp_syn_only_count=1,
            tcp_syn_only_observations=((0, 12345),),
        )
        for i, t in enumerate((0, 2, 6, 12))
    ]
    result = discover_behavior_candidates(context(rows))
    assert "SUPPRESSED_CONTROL_OR_RETRY_ROWS" in result.warnings
    assert result.excluded_peer_count == 1
    assert result == discover_behavior_candidates(context(rows[::-1]))
