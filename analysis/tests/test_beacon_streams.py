"""Offline service-v1 collection from synthetic numeric aggregate observations only."""

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from c2hunter_analysis.c2_input import ObservedFlow
from c2hunter_analysis.domain import AllowlistEntry, AnalysisContext, Flow
from c2hunter_analysis.protocol_observations import MAX_CHARGE, MAX_SAFE

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
DAY = timedelta(days=1)
TICK = timedelta(microseconds=1)
HOST = "10.0.0.2"
PEER = "203.0.113.2"
POLICY = {"c2_policy_version": "service-v1"}


def _row(
    at=0,
    *,
    bursts=((0, 0, 1, 8),),
    state="COMPLETE",
    inbound=False,
    client=50000,
    service=9000,
    host=HOST,
    peer=PEER,
    sensor="a",
    protocol="UDP",
):
    count = sum(b[2] for b in bursts) + int(state == "SAMPLED")
    known = state in ("COMPLETE", "SAMPLED")
    value = {
        "v": 1,
        "kind": "AGGREGATE",
        "state": state,
        "payload_packets": count if known else None,
        "bursts": bursts,
        "parser": "NONE" if known and not count else "UNSUPPORTED",
        "meta": [],
    }
    return ObservedFlow(
        sensor,
        EPOCH + at * TICK,
        peer if inbound else host,
        host if inbound else peer,
        service if inbound else client,
        client if inbound else service,
        protocol,
        "INBOUND" if inbound else "OUTBOUND",
        packet_count=max(1, count),
        total_bytes=sum(b[3] for b in bursts) + int(state == "SAMPLED"),
        duration_seconds=bursts[-1][1] / 1_000_000 if bursts else 0,
        c2_observation=json.dumps(value, separators=(",", ":")),
    )


def _legacy():
    return Flow("a", EPOCH, HOST, PEER, 50000, 9000, "UDP", "OUTBOUND", packet_sizes=(8, 16))


def _context(rows, **changes):
    base = AnalysisContext(
        "fixture", EPOCH, EPOCH + DAY, rows, clock_offsets_ms={"a": 0}, parameters=POLICY
    )
    return replace(base, **changes)


def _collect(rows, *, entries=(), instant=EPOCH, **changes):
    from c2hunter_analysis.beacon_streams import collect_streams

    return collect_streams(_context(rows, **changes), allowlist=entries, as_of=instant)


def _refused(result, reason):
    assert result.streams == ()
    assert any(w.startswith(reason) for w in result.warnings)


@pytest.mark.parametrize("peer", [PEER, "2001:db8::1"])
def test_repeated_ips_parse_per_job_but_each_measurement_is_checked(monkeypatch, peer):
    from c2hunter_analysis import beacon_streams, behavior_discovery, domain

    rows = [_row(at=i * 100000, inbound=bool(i % 2), peer=peer) for i in range(16)]
    original = domain.ip_address
    parsed = []

    def count(value):
        parsed.append(value)
        return original(value)

    monkeypatch.setattr(domain, "ip_address", count)
    monkeypatch.setattr(behavior_discovery, "ip_address", count)
    for _ in range(2):
        parsed.clear()
        assert beacon_streams._admit(_context(rows)).flows == rows
        assert parsed == [HOST, peer]
    for bad in (replace(rows[-1], total_bytes=-1), replace(rows[-1], source_ip="invalid")):
        _refused(_collect([*rows[:-1], bad]), "INVALID_FLOW")


def test_empty_windows_are_local_and_keep_missing_separate_from_observed_zero(monkeypatch):
    from c2hunter_analysis import beacon_features as features

    rows = [replace(_legacy(), destination_port=port) for port in range(8000, 8008)]
    context = _context([*rows, _row(bursts=(), peer="203.0.113.3")])
    measured = []
    original = features.measure_windows

    def track(*args, **kwargs):
        measured.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(features, "measure_windows", track)
    for partial in (False, True):
        measured.clear()
        report = features.analyze_beacons(
            context, allowlist=(), as_of=EPOCH, source_incomplete=partial
        )
        assert len(report.streams) == 9
        assert [s.key[-1] for s in report.streams] == [*range(8000, 8008), 9000]
        for series in report.streams:
            assert series.best is None and series.retained_count == series.observed_count == 0
            reason = "OBSERVATION_MISSING" if series.key[-1] != 9000 else "OBSERVED_ZERO_PAYLOAD"
            for window in series.windows:
                assert reason in window.warnings and window.available_us == window.seconds * 10**6
                assert ("SOURCE_PARTIAL" in window.warnings) == partial
        assert len(measured) <= 2


def test_absolute_bursts_merge_across_flushes_only_on_same_direction_and_client():
    rows = [
        _row(50_010),
        _row(10, inbound=True),
        _row(100_011),
        _row(12, client=50001),
        _row(bursts=((10, 10, 1, 8),)),
    ]
    original = tuple(rows)
    result = _collect(rows)
    assert tuple(rows) == original
    assert result == _collect(rows[::-1])
    assert (result.start_us, result.end_us) == (0, DAY // TICK)
    (stream,) = result.streams
    assert stream.key == (PEER, HOST, "a", "UDP", 9000)
    assert stream.warnings == result.warnings == ()
    assert (stream.observed_count, stream.retained_count) == (5, 5)
    assert stream.outbound == (
        (10, 50_010, 50000, 16),
        (12, 12, 50001, 8),
        (100_011, 100_011, 50000, 8),
    )
    assert stream.inbound == ((10, 10, 50000, 8),)
    combined = _row(bursts=((10, 50_010, 2, 16), (100_011, 100_011, 1, 8)))
    (other,) = _collect([combined, rows[1], rows[3]]).streams
    assert (other.outbound, other.inbound) == (stream.outbound, stream.inbound)
    assert other.retained_count == 4


def test_numeric_aliases_scope_and_no_cross_service_merging():
    rows = [
        _row(host="fd00::2", peer="2001:db8::1"),
        _row(100, host="FD00:0::2", peer="2001:0db8:0::1", inbound=True),
        _row(),
        _row(protocol="TCP"),
        _row(host="10.0.0.3"),
        _row(service=9001),
        _row(sensor="b"),
    ]
    result = _collect(rows, clock_offsets_ms={"a": -2000, "b": 2000})
    assert not result.warnings
    keys = [s.key for s in result.streams]
    assert len(keys) == len(set(keys)) == 6
    assert keys == sorted(keys)
    assert all(len(s.outbound) == 1 for s in result.streams)
    (alias,) = [s for s in result.streams if s.inbound]
    assert alias.key == ("2001:db8::1", "fd00::2", "a", "UDP", 9000)
    assert len(_collect(rows, selected_sensors=("a",)).streams) == 5


@pytest.mark.parametrize("gap", [49_999, 50_000, 50_001])
def test_flush_partitions_do_not_invent_independent_samples(gap):
    from c2hunter_analysis.beacon_features import analyze_beacons

    times = [i * 60_000_000 for i in range(6)]
    points = [t + offset for t in times for offset in (0, gap)]
    merged = (
        [(t, t + gap, 2, 16) for t in times] if gap <= 50_000 else [(t, t, 1, 8) for t in points]
    )
    replies = [_row(t + 100_000, inbound=True) for t in times]
    split = [_row(t) for t in points]
    single = [
        replace(r, c2_observation=r.c2_observation.replace("AGGREGATE", "PACKET")) for r in split
    ]

    def series(rows):
        context = _context(rows + replies, end=EPOCH + timedelta(minutes=6))
        report = analyze_beacons(context, allowlist=[], as_of=EPOCH, source_incomplete=False)
        (item,) = report.streams
        assert item.observed_count == item.retained_count
        return item

    whole = series([_row(bursts=merged)])
    assert whole.best and whole.best.event_count == len(merged)
    assert whole.best.corroborated is (gap <= 50_000)
    for variant in (split, single[::-1], split[::2] + split[1::2]):
        other = series(variant)
        assert other.windows == whole.windows and other.best == whole.best
    one = [_row(t) for t in range(0, 300_000, 50_000)]
    assert series(one).best is None
    assert series(one).windows[0].event_count == 1


@pytest.mark.parametrize("clock", [None, True, -2001, 2000.01, float("nan"), float("inf")])
def test_only_sensor_with_absent_or_untrusted_clock_is_warned(clock):
    clocks = {"a": 0} if clock is None else {"a": 0, "b": clock}
    result = _collect([_row(sensor="b"), _row()], clock_offsets_ms=clocks)
    clean, affected = result.streams
    assert not clean.warnings
    expected = "CLOCK_MISSING" if clock is None else "CLOCK_UNTRUSTED"
    assert affected.warnings == result.warnings == (expected,)


def test_missing_sampled_unsupported_and_limited_do_not_become_observed_zero():
    zero = _row(bursts=())
    (empty,) = _collect([zero]).streams
    assert empty.observed_count == empty.retained_count == 0
    assert empty.outbound == empty.inbound == ()
    assert empty.warnings == ("OBSERVED_ZERO_PAYLOAD",)
    assert _collect([zero, _row()]) == _collect([_row()])
    rows = [
        _row(),
        _legacy(),
        _row(200_000, state="SAMPLED"),
        _row(state="LIMIT", bursts=()),
        _row(state="UNSUPPORTED", bursts=()),
    ]
    result = _collect(rows)
    assert result == _collect(rows[::-1])
    (stream,) = result.streams
    assert (
        stream.warnings
        == result.warnings
        == (
            "OBSERVATION_LIMIT",
            "OBSERVATION_MISSING",
            "OBSERVATION_SAMPLED",
            "OBSERVATION_UNSUPPORTED",
        )
    )
    assert stream.observed_count == 2
    assert all(event[3] == 8 for event in stream.outbound)


@pytest.mark.parametrize("client, other", [(50000, 50001), (50001, 50000)])
@pytest.mark.parametrize("split_at", [124_999, 125_000])
def test_flush_continuation_is_not_a_second_client_start(client, other, split_at):
    from c2hunter_analysis.beacon_features import analyze_beacons

    times = range(0, 1_250_000, 250_000)
    first = [(t, t + 150_000, 5, 100) for t in times]
    rest = [(0, 150_000 - split_at, 2, 40)]
    rest.extend((a - split_at, b - split_at, n, size) for a, b, n, size in first[1:])

    def points(port, delay, inbound):
        size = 200 if inbound else 100
        bursts = [(t + delay, t + delay, 2, size) for t in times]
        return _row(client=port, inbound=inbound, bursts=bursts)

    def describe(rows):
        context = _context(rows, end=EPOCH + timedelta(minutes=1))
        result = analyze_beacons(context, allowlist=(), as_of=EPOCH, source_incomplete=False)
        return result.streams[0]

    # A's continuation can share a timestamp with B's start, but A began earlier.
    replies = [points(client, 185_000, True), points(other, 210_000, True)]
    common = [points(other, 125_000, False), *replies]
    merged = _row(client=client, bursts=first)
    whole = describe([merged, *common])
    split = [
        _row(client=client, bursts=[(0, 75_000, 3, 60)]),
        _row(split_at, client=client, bursts=rest),
        *common,
    ]
    divided = describe(split)
    assert divided == describe(split[::-1])
    assert whole.observed_count == whole.retained_count == 20
    assert divided.observed_count == divided.retained_count == 21
    assert all(w.event_count == w.reply_count == 10 for w in divided.windows)
    assert whole.best and whole.best.corroborated and whole.best.client_port_count == 2
    assert not divided.warnings and divided.windows == whole.windows and divided.best == whole.best

    # A genuine simultaneous effective start is still ambiguous.
    simultaneous = describe([merged, points(other, 0, False), *replies])
    assert simultaneous.best is None and "AMBIGUOUS_BURSTS" in simultaneous.warnings


@pytest.mark.parametrize("other", [_row(), _row(1), _row(2), _row(client=50001)])
def test_overlaps_touching_end_and_duplicate_outbound_starts_are_ambiguous(other):
    long = _row(bursts=((0, 2, 2, 16),))
    result = _collect([other, long])
    assert result == _collect([long, other])
    assert "AMBIGUOUS_BURSTS" in result.streams[0].warnings


def test_raw_limit_is_bidirectional_before_merging_and_never_selects_a_prefix():
    rows = [_row(i, inbound=bool(i % 2)) for i in range(128)]
    (full,) = _collect(rows).streams
    assert not full.warnings
    assert full.observed_count == full.retained_count == 128
    assert len(full.outbound) == len(full.inbound) == 1
    rows.extend([_row(128), _row(service=9001)])
    result = _collect(rows)
    assert result == _collect(rows[::-1])
    over, clean = result.streams
    assert over.observed_count == 129 and over.retained_count == 0
    assert over.warnings == result.warnings == ("BURST_BUDGET_EXCEEDED:128",)
    assert over.outbound == over.inbound == ()
    assert clean.observed_count == 1 and not clean.warnings


def test_observation_count_budget_and_no_expansion_by_payload_count():
    large = _row(bursts=((0, 0, MAX_SAFE, MAX_SAFE),))
    (stream,) = _collect([large]).streams
    assert stream.observed_count == 1
    assert stream.outbound == ((0, 0, 50000, MAX_SAFE),)
    _refused(_collect([large, _row(60000)]), "OBSERVATION_BUDGET_EXCEEDED")


def test_real_tcp_gate_and_excluded_services():
    tcp = _row(protocol="TCP")
    controls = [_row(bursts=(), service=p) for p in (53, 123)]
    params = {**POLICY, "tcp_allow_legacy_without_flags": False}
    assert not _collect([tcp, *controls], parameters=params).streams
    assert _collect([tcp]).streams
    syn = replace(tcp, tcp_flags_observed=True, tcp_syn_count=1, tcp_syn_only_count=1)
    assert _collect([syn], parameters=params).streams
    strict = {**params, "tcp_require_established_outbound": True}
    assert not _collect([syn], parameters=strict).streams


@pytest.mark.parametrize(
    ("kind", "value", "label"),
    [
        ("DOMAIN_SUFFIX", "example.test", {"domain": "A.Example.Test."}),
        ("TLS_FINGERPRINT", "17", {"tls_fingerprint": "17"}),
        ("CERT_FINGERPRINT", "18", {"certificate_fingerprint": "18"}),
    ],
)
def test_one_active_match_excludes_whole_stream_not_sibling_service(kind, value, label):
    rule = AllowlistEntry(kind, value, "", expires_at=EPOCH + TICK)
    rows = [_row(), replace(_row(100000), **label), _row(200000, inbound=True), _row(service=9001)]
    result = _collect(rows, entries=[rule])
    assert result == _collect(rows[::-1], entries=[rule])
    assert result.warnings == ("ALLOWLIST_STREAM_EXCLUDED",)
    (survivor,) = result.streams
    assert survivor.key[-1] == 9001 and not survivor.warnings
    assert _collect(rows, entries=[rule], instant=EPOCH + TICK) == _collect(rows)
    assert _collect(rows, entries=[replace(rule, enabled=False)]) == _collect(rows)


@pytest.mark.parametrize(("kind", "value"), [("IP", "2001:0db8::1"), ("CIDR", "2001:db8::/64")])
def test_active_numeric_peer_exclusion_covers_every_service(kind, value):
    rows = [_row(host="fd00::1", peer="2001:db8::1", service=p) for p in (9000, 9001)]
    result = _collect([_row(), *rows], entries=[AllowlistEntry(kind, value, "")])
    assert result.warnings == ("ALLOWLIST_PEER_EXCLUDED",)
    assert [s.key[0] for s in result.streams] == [PEER]


def test_fold_is_normalized_before_scope_and_inclusive_end_is_not_clipped():
    zone = ZoneInfo("America/New_York")
    start = datetime(2024, 11, 3, 1, 20, tzinfo=zone)
    end = start.replace(minute=40, fold=1)
    inside = start.replace(minute=10, fold=1)
    rows = [replace(_row(), timestamp=t) for t in (end, start, inside)]
    result = _collect(rows, start=start, end=end)
    assert not result.warnings
    assert [e[0] for e in result.streams[0].outbound] == [
        (t.astimezone(UTC) - EPOCH) // TICK for t in (start, inside, end)
    ]
    backward = _collect([], start=start.replace(fold=1), end=end.replace(fold=0))
    _refused(backward, "INVALID_ANALYSIS_WINDOW")
    assert backward.start_us == backward.end_us == 0


def test_exact_utc_extremes_and_conversion_overflow():
    low, high = datetime.min.replace(tzinfo=UTC), datetime.max.replace(tzinfo=UTC)
    late = replace(_row(bursts=((1, 1, 1, 8),)), timestamp=high - TICK)
    result = _collect([replace(_row(), timestamp=low), late], start=low, end=high)
    assert [e[0] for e in result.streams[0].outbound] == [
        (low - EPOCH) // TICK,
        (high - EPOCH) // TICK,
    ]
    outside = high.replace(tzinfo=timezone(-timedelta(hours=1)))
    invalid = _collect([], end=outside)
    assert invalid.start_us == invalid.end_us == 0
    _refused(invalid, "INVALID_ANALYSIS_WINDOW")
    _refused(_collect([replace(late, timestamp=high)], end=high), "INVALID_FLOW")


@pytest.mark.parametrize(
    "changes",
    [
        {"source_ip": "invalid"},
        {"destination_ip": HOST},
        {"destination_ip": "2001:db8::1%2"},
        {"direction": "UNKNOWN"},
        {"source_port": None},
        {"destination_port": True},
        {"bidirectional": True},
        {"protocol": "OTHER"},
        {"timestamp": EPOCH.replace(tzinfo=None)},
        {"timestamp": EPOCH - TICK},
        {"timestamp": EPOCH + DAY + TICK},
        {"timestamp": EPOCH + DAY, "duration_seconds": 0.000001},
        {"duration_seconds": float("nan")},
        {"packet_count": True},
        {"tcp_flags": {str(i): 0 for i in range(17)}},
    ],
)
def test_bad_parent_never_silently_leaves_a_valid_prefix(changes):
    bad = replace(_row(service=9001), **changes)
    result = _collect([_row(), bad])
    assert result == _collect([bad, _row()])
    _refused(result, "INVALID_FLOW")


def test_strict_observation_validation_even_for_nonselected_sensors():
    other = _row(bursts=((1, 1, 1, 8),), sensor="b")
    for bad in (replace(other, duration_seconds=0), replace(other, c2_observation="{}")):
        _refused(_collect([_row(), bad], selected_sensors=("a",)), "INVALID_OBSERVATION")
    at_end = replace(other, timestamp=EPOCH + DAY, duration_seconds=0.0000001)
    _refused(_collect([_row(), at_end]), "INVALID_FLOW")


@pytest.mark.parametrize("over_budget", [False, True])
def test_competing_global_refusals_do_not_depend_on_observation_order(over_budget):
    malformed = replace(_row(), c2_observation="{}")
    late = replace(
        _row(bursts=((1, 1, 1, 8),)),
        timestamp=EPOCH + DAY,
        duration_seconds=0.0000001,
    )
    rows = [_row(bursts=())] * 4096 + [malformed] if over_budget else [malformed, late]
    result = _collect(rows)
    assert result == _collect(rows[::-1])
    _refused(result, "OBSERVATION_BUDGET_EXCEEDED" if over_budget else "INVALID_FLOW")


def test_service_policy_instant_context_and_allowlist_caps():
    _refused(_collect([_row()], parameters={}), "SERVICE_V1_REQUIRED")
    _refused(_collect([_row()], instant=EPOCH.replace(tzinfo=None)), "INVALID_POLICY")
    rules = [AllowlistEntry("IP", "192.0.2.11", "")] * 128
    sensors = ("a",) * 128
    assert _collect([_row()], entries=rules, selected_sensors=sensors).streams
    _refused(_collect([_row()], entries=rules + rules[:1]), "ALLOWLIST_BUDGET_EXCEEDED")
    _refused(_collect([_row()], selected_sensors=(*sensors, "a")), "CONTEXT_BUDGET_EXCEEDED")
    nested = {**POLICY, "trusted_dns_servers": [PEER] * 129}
    _refused(_collect([_row()], parameters=nested), "CONTEXT_BUDGET_EXCEEDED")


def test_row_and_syn_budgets_use_occurrences_not_distinct_objects():
    legacy = _legacy()
    assert _collect([legacy] * 8192).streams
    _refused(_collect([legacy] * 8193), "INPUT_FLOW_BUDGET_EXCEEDED")
    syn = replace(
        legacy,
        protocol="TCP",
        tcp_syn_only_count=1,
        tcp_syn_only_observations=((0, 1),),
    )
    assert _collect([syn] * 256).streams
    _refused(_collect([syn] * 257), "SYN_OBSERVATION_BUDGET_EXCEEDED")
    zero = _row(bursts=())
    assert _collect([zero] * 4096).streams
    _refused(_collect([zero] * 4097), "OBSERVATION_BUDGET_EXCEEDED")


def test_exact_observation_charge_and_one_extra_byte():
    bursts = tuple((i * 1000000, i * 1000000, 1, 100 if i else 99) for i in range(4))
    base = _row(bursts=bursts)
    rows = [
        replace(
            base,
            timestamp=EPOCH + timedelta(seconds=4 * (i % 32)),
            destination_ip=f"203.0.113.{1 + i // 256}",
            destination_port=9000 + (i // 32) % 8,
        )
        for i in range(4096)
    ]
    assert (len(base.c2_observation) + 64) * len(rows) == MAX_CHARGE
    result = _collect(rows)
    assert len(result.streams) == 128 and not result.warnings
    larger = _row(bursts=((0, 0, 1, 100), *bursts[1:]))
    assert len(larger.c2_observation) == len(base.c2_observation) + 1
    rows[-1] = replace(rows[-1], c2_observation=larger.c2_observation, total_bytes=400)
    _refused(_collect(rows), "OBSERVATION_BUDGET_EXCEEDED")


def test_exact_peer_per_peer_and_job_stream_budgets_or_no_result():
    rows = [_row(peer=f"203.0.113.{i}", service=9000 + j) for i in range(256) for j in range(8)]
    result = _collect(rows)
    assert len(result.streams) == 2048 and not result.warnings
    _refused(_collect([*rows[:8], _row(peer="203.0.113.0", service=9100)]), "STREAM_BUDGET")
    extra = _row(peer="198.51.100.1")
    _refused(_collect([*rows[::8], extra]), "PEER_BUDGET")
    over = _collect([*rows, extra])
    assert over == _collect([extra, *rows[::-1]])
    _refused(over, "PEER_BUDGET")
