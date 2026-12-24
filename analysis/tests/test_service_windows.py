"""Retained, synthetic numeric service observations; no capture or controller."""

from __future__ import annotations

from dataclasses import FrozenInstanceError, fields, replace
from importlib.util import find_spec
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest

from c2hunter_analysis._service_types import Event, Key, Period, Series

if TYPE_CHECKING:
    from c2hunter_analysis.service_windows import Change

_US = 1_000_000
_DAY = 86_400 * _US
_KEY = Key("1", "10.0.0.1", "1", "TCP", 443, "1.example")
_PEER = "192.0.2.1"
_OTHER = "192.0.2.2"


def _compare(target: Period, history: tuple[Period, ...] = ()) -> tuple[Change, ...]:
    assert find_spec("c2hunter_analysis.service_windows") is not None
    from c2hunter_analysis.service_windows import compare_periods

    return compare_periods(target, history)


def _period(start: int, receipt: str | None = None, *, peer: str = _PEER) -> Period:
    events = tuple(Event(start + i * _US, peer, 41000, True, 100) for i in range(1, 6))
    return Period(start, start + 60 * _US, receipt, (Series(_KEY, events),))


def test_missing_history_keeps_observations_without_implying_novelty_or_a_grade() -> None:
    target = _period(0)
    (change,) = _compare(target)
    assert change.key == _KEY and change.status == "MISSING"
    assert change.first_seen_us == _US and change.new_peers is None
    assert change.receipts == () and change.reference == () and change.delta is None
    assert "PRODUCER_COMPLETENESS_UNKNOWN" in change.warnings
    assert [w.seconds for w in change.windows] == [900, 3600, 86400]
    for window in change.windows:
        assert window.event_count == 5 and window.reply_count == 0
        assert window.receipts == () and window.samples == (change.actual,)
        assert "PRODUCER_COMPLETENESS_UNKNOWN" in window.warnings
        assert window.cadence is None and window.corroborated is None
    actual = change.actual
    assert actual.receipt is None and actual.peers == (_PEER,)
    assert (actual.first_us, actual.last_us) == (_US, 5 * _US)
    assert actual.median_us == _US and actual.mad_us == 0
    assert actual.request_median_bytes == 100 and actual.reply_median_bytes is None
    assert not hasattr(change, "__dict__")
    for field in fields(change):
        with pytest.raises(FrozenInstanceError):
            setattr(change, field.name, None)
    assert (change,) == _compare(target)


@pytest.mark.parametrize("clipped", [False, True])
def test_saas_rotation_measures_each_distinct_period_cut_once(clipped: bool) -> None:
    from c2hunter_analysis import beacon_windows, service_windows

    key = replace(_KEY, domain="sync.office.test")

    def poll(start: int, receipt: str | None, peer: str) -> Period:
        period = _period(start, receipt, peer=peer)
        return replace(period, series=(replace(period.series[0], key=key),))

    target = poll(0, None, _OTHER)
    left = target.end_us - _DAY
    history = (
        poll(-2 * _DAY, "1", _PEER),
        poll(left - (2 * _US if clipped else 0), "2", _PEER),
        poll(-120 * _US, "3", _PEER),
    )
    with (
        patch.object(
            beacon_windows, "measure_windows", wraps=beacon_windows.measure_windows
        ) as cuts,
        patch.object(service_windows, "_byte_totals", wraps=service_windows._byte_totals) as totals,
    ):
        (change,) = _compare(target, history)
    assert change.status == "READY" and change.new_peers == (_OTHER,)
    assert change.delta is not None and change.delta.event_count == 0
    assert change.receipts == ("1", "2", "3") and change.reference[1].outbound_count == 5
    short, hour, day = change.windows
    assert short.samples == hour.samples == (change.reference[2], change.actual)
    assert day.receipts == ("2", "3") and day.samples[0].start_us == left
    assert day.samples[0].outbound_count == (4 if clipped else 5)
    assert all(w.cadence is w.corroborated is None for w in change.windows)
    assert "PRODUCER_COMPLETENESS_UNKNOWN" in change.warnings
    assert (cuts.call_count, totals.call_count) == (4 + clipped, 4 + clipped)
    (missing,) = _compare(target)
    assert missing.actual == change.actual and missing.status == "MISSING"
    assert missing.new_peers is missing.delta is None and "NO_MATCHING_PROFILE" in missing.warnings


def test_clipped_history_does_not_rebuild_the_full_sample_for_longer_windows() -> None:
    from c2hunter_analysis import service_windows

    prior = _period(-842 * _US, "1")
    with patch.object(
        service_windows, "_byte_totals", wraps=service_windows._byte_totals
    ) as totals:
        (change,) = _compare(_period(0), (prior,))
    short, hour, day = change.windows
    assert short.samples[0].outbound_count == 4
    assert hour.samples == day.samples == (*change.reference, change.actual)
    assert change.reference[0].outbound_count == 5
    assert totals.call_count == 3  # Target, full prior period and clipped prior period.


def test_directional_bursts_are_per_peer_client_and_measured_separately_from_rows() -> None:
    events = (
        Event(0, _PEER, 1, False, 80),  # not an observed service name or a reply
        Event(_US, _PEER, 1, True, 10, 1, 2 * _US),
        Event(_US + 1, _OTHER, 1, True, 40),
        Event(_US + 2, _PEER, 2, True, 60),
        Event(_US + 50_000, _PEER, 1, True, 20),
        Event(_US + 100_000, _PEER, 1, True, 30),
        Event(_US + 150_001, _PEER, 1, True, 100),
        Event(2 * _US, _OTHER, 1, False, 25),
        Event(2 * _US + 1, _PEER, 2, False, 75),
        Event(2 * _US + 50_000, _OTHER, 1, False, 25),
        Event(3 * _US + 150_002, _PEER, 1, False, 400),  # too late
    )
    (change,) = _compare(Period(0, 60 * _US, None, (Series(_KEY, events),)))
    assert change.first_seen_us == _US
    for window in change.windows:
        assert window.event_count == 4 and window.reply_count == 2
        (sample,) = window.samples
        assert sample.measured and sample.peers == (_PEER, _OTHER)
        assert sample.peer_switches == 2 and sample.dns_count == 1
        assert (sample.outbound_count, sample.inbound_count) == (6, 5)
        assert (sample.outbound_bytes, sample.inbound_bytes) == (260, 605)
        assert sample.outbound_share == 260 / 865
        assert sample.request_median_bytes == 60 and sample.request_mad_bytes == 10
        assert sample.reply_median_bytes == 62.5 and sample.reply_mad_bytes == 12.5
        assert sample.median_us == 1 and sample.mad_us == 0
        assert sample.last_us == _US + 150_001


def test_replies_cannot_move_to_another_peer_or_client_or_outside_two_seconds() -> None:
    series = Series(
        _KEY,
        (
            Event(0, _PEER, 1, True, 1),
            Event(_US, _OTHER, 1, False, 2),
            Event(_US, _PEER, 2, False, 3),
            Event(2 * _US, _PEER, 1, False, 4),
            Event(3 * _US, _PEER, 1, True, 5),
            Event(5 * _US + 1, _PEER, 1, False, 6),
        ),
    )
    actual = _compare(Period(0, 60 * _US, None, (series,)))[0].actual
    assert actual.reply_count == 1 and actual.reply_median_bytes == 4
    assert actual.inbound_count == 4 and actual.peers == (_PEER,)


@pytest.mark.parametrize(
    ("age", "span", "count", "status", "warning"),
    [
        (7 * _DAY, _DAY, 3, "READY", None),
        (7 * _DAY + 1, _DAY, 3, "STALE", "STALE_REFERENCE"),
        (7 * _DAY + 1, _DAY - 1, 2, "STALE", "STALE_REFERENCE"),
        (1, _DAY, 2, "INSUFFICIENT", "INSUFFICIENT_REFERENCE_WINDOWS"),
        (1, _DAY - 1, 3, "INSUFFICIENT", "INSUFFICIENT_REFERENCE_SPAN"),
        (1, _DAY, 3, "READY", None),
    ],
)
def test_freshness_at_target_start_and_history_support_boundaries(
    age: int, span: int, count: int, status: str, warning: str | None
) -> None:
    end = 250_000_000_000_000_001
    history = (
        _period(end - span, "3"),
        *(_period(end - _DAY // 2, "2") for _ in range(count - 2)),
        _period(end - 60 * _US, "1"),
    )
    (change,) = _compare(_period(end + age, peer=_OTHER), history)
    assert change.status == status and change.first_seen_us == end - span + _US
    assert change.receipts == tuple(p.receipt for p in history)
    assert tuple(s.receipt for s in change.reference) == change.receipts
    assert all(s.peers == (_PEER,) for s in change.reference)
    assert change.new_peers == (_OTHER,)  # relative to retained evidence, even if stale
    if warning:
        assert warning in change.warnings and change.delta is None


@pytest.mark.parametrize(
    "key",
    [
        replace(_KEY, sensor="2"),
        replace(_KEY, host="10.0.0.2"),
        replace(_KEY, epoch="2"),
        replace(_KEY, protocol="UDP"),
        replace(_KEY, port=444),
        replace(_KEY, domain="2.1.example"),
    ],
)
def test_only_exact_service_supplies_evidence_and_history_creates_no_targets(key: Key) -> None:
    target = _period(0)
    prior = _period(-120 * _US, "1")
    sibling = replace(prior, series=(replace(prior.series[0], key=key),))
    (missing,) = _compare(target, (sibling,))
    assert missing.status == "MISSING" and missing.new_peers is None
    assert missing.first_seen_us == _US and missing.receipts == ()
    assert all(w.event_count == 5 and not w.receipts for w in missing.windows)
    both = replace(target, series=(replace(target.series[0], key=key), *target.series))
    changes = _compare(both, (prior,))
    assert [c.key for c in changes] == sorted((_KEY, key))
    assert changes == _compare(replace(both, series=both.series[::-1]), (prior,))
    assert next(c for c in changes if c.key == _KEY).new_peers == ()
    assert _compare(replace(target, series=()), (prior,)) == ()


@pytest.mark.parametrize("seconds", [900, 3600, 86400])
@pytest.mark.parametrize("offset", [-1, 0, 1])
def test_inclusive_capture_intersections_and_gaps_are_exact_at_each_left_edge(
    seconds: int, offset: int
) -> None:
    end = -60_000_000_000_000_001
    left = end - seconds * _US
    last = left + offset
    source = _period(last - 60 * _US, "1", peer=_OTHER)
    extra = Event(last, _PEER, 41000, True, 17)
    prior = replace(source, series=(Series(_KEY, (*source.series[0].events, extra)),))
    target = _period(end - 60 * _US)
    (change,) = _compare(target, (prior,))
    assert change.receipts == ("1",) and change.reference[0].event_count == 6
    w = next(item for item in change.windows if item.seconds == seconds)
    assert w.event_count == (6 if offset >= 0 else 5)
    assert w.receipts == (("1",) if offset >= 0 else ())
    assert w.covered_us == 60 * _US + 1 + max(0, offset + 1)
    assert w.gaps == ((max(left, last + 1), target.start_us - 1),)
    assert w.covered_us + sum(b - a + 1 for a, b in w.gaps) == seconds * _US + 1
    assert "CAPTURE_GAP" in w.warnings and w.cadence is w.corroborated is None
    if offset >= 0:
        sample, actual = w.samples
        assert actual == change.actual and sample.receipt == "1"
        assert sample.start_us == left and sample.end_us == last
        assert sample.outbound_count == 1 and sample.outbound_bytes == 17
        assert sample.peers == (_PEER,) and sample.median_us is None
    else:
        assert w.samples == (change.actual,)


@pytest.mark.parametrize("missing_ticks", [0, 1, 49_998])
def test_adjacent_jobs_never_share_bursts_replies_or_intervals(missing_ticks: int) -> None:
    start = -900 * _US
    last = -450 * _US
    boundary = last + missing_ticks + 1
    prior = Period(start, last, "2", (Series(_KEY, (Event(last, _PEER, 1, True, 10),)),))
    events = (Event(boundary, _PEER, 1, False, 100), Event(boundary + 1, _PEER, 1, True, 20))
    target = Period(boundary, 0, None, (Series(_KEY, events),))
    (change,) = _compare(target, (prior,))
    w = change.windows[0]
    assert w.covered_us == 900 * _US + 1 - missing_ticks
    assert w.gaps == (((last + 1, boundary - 1),) if missing_ticks else ())
    assert ("CAPTURE_GAP" in w.warnings) == bool(missing_ticks)
    assert "PRODUCER_COMPLETENESS_UNKNOWN" in w.warnings
    assert w.event_count == 2 and w.reply_count == 0
    assert w.samples == (*change.reference, change.actual)
    assert all(s.median_us is None and s.reply_median_bytes is None for s in w.samples)
    assert w.cadence is w.corroborated is None


def test_coverage_is_distinct_from_receipt_support_and_period_local_timing() -> None:
    history = (_period(-930 * _US, "1"), _period(-140 * _US, "2"))
    (change,) = _compare(_period(-60 * _US), history)
    short, hour, day = change.windows
    assert short.receipts == ("2",) and short.event_count == 10
    assert short.samples[0].receipt == "1" and short.samples[0].outbound_count == 0
    assert short.samples[0].first_us is short.samples[0].last_us is None
    assert short.gaps == ((-870 * _US + 1, -140 * _US - 1), (-80 * _US + 1, -60 * _US - 1))
    for window in (hour, day):
        assert window.receipts == ("1", "2") and window.event_count == 15
        assert all(s.median_us == _US and s.mad_us == 0 for s in window.samples)
        assert window.cadence is window.corroborated is None


def _history() -> tuple[Period, ...]:
    return (_period(-2 * _DAY, "1"), _period(-_DAY, "2"), _period(-120 * _US, "3"))


@pytest.mark.parametrize(
    ("extra", "reason"),
    [
        ((Event(_US, _PEER, 41000, True, 50),), "AMBIGUOUS_BURSTS"),
        ((Event(_US, _OTHER, 41000, True, 50),), "AMBIGUOUS_REQUEST"),
        ((Event(_US, _PEER, 41001, True, 50),), "AMBIGUOUS_REQUEST"),
        ((Event(_US, _PEER, 41000, False, 50),), "AMBIGUOUS_REPLY"),
        (
            (Event(_US + 1, _PEER, 41000, False, 50), Event(_US + 50_002, _PEER, 41000, False, 50)),
            "AMBIGUOUS_REPLY",
        ),
    ],
)
def test_ambiguity_preserves_the_rows_but_never_a_selected_measurement(
    extra: tuple[Event, ...], reason: str
) -> None:
    target = _period(0)
    events = tuple(sorted((*target.series[0].events, *extra), key=lambda e: e.at_us))
    (change,) = _compare(replace(target, series=(Series(_KEY, events),)), _history())
    assert change.status == "INCOMPATIBLE" and change.delta is None
    assert reason in change.warnings and reason in change.actual.warnings
    assert change.receipts == ("1", "2", "3") and all(s.measured for s in change.reference)
    for w in change.windows:
        assert not w.measured and reason in w.warnings and w.event_count == w.reply_count == 0
        actual = w.samples[-1]
        assert not actual.measured and actual.outbound_count + actual.inbound_count == len(events)
        assert actual.median_us is actual.reply_median_bytes is actual.peer_switches is None


@pytest.mark.parametrize("warned", [0, 1, 2, 3])
def test_only_series_warnings_veto_comparison_and_no_warned_period_is_silently_removed(
    warned: int,
) -> None:
    periods = [*_history(), replace(_period(0), warnings=("ISOLATED",))]
    (control,) = _compare(periods[-1], tuple(periods[:-1]))
    assert control.status == "READY" and "ISOLATED" in control.warnings
    p = periods[warned]
    flagged = replace(p.series[0], warnings=("UNAVAILABLE",))
    periods[warned] = replace(p, series=(flagged,))
    (change,) = _compare(periods[-1], tuple(periods[:-1]))
    assert change.status == "INCOMPATIBLE" and change.delta is None
    assert "UNAVAILABLE" in change.warnings and change.receipts == control.receipts
    assert change.first_seen_us == control.first_seen_us
    sample = (*change.reference, change.actual)[warned]
    assert sample.outbound_count == 5 and sample.outbound_bytes == 500
    assert "UNAVAILABLE" in sample.warnings and not sample.measured


def test_unknown_ownership_at_inclusive_cut_never_credits_a_clean_prefix_or_suffix() -> None:
    left = -900 * _US
    events = (
        Event(left - _US, _PEER, 1, True, 20),
        Event(left - _US + 1, _PEER, 1, False, 40),
        Event(left, _OTHER, 2, True, None),
        Event(0, _PEER, 3, True, 30),
    )
    (change,) = _compare(Period(left - _US, 0, None, (Series(_KEY, events),)))
    assert [w.samples[0].outbound_count for w in change.windows] == [2, 3, 3]
    assert [w.samples[0].inbound_count for w in change.windows] == [0, 1, 1]
    for window in change.windows:
        assert not window.measured and window.event_count == window.reply_count == 0
        (sample,) = window.samples
        assert "AMBIGUOUS_HTTP_PAYLOAD" in sample.warnings and not sample.measured
        assert sample.outbound_bytes is sample.inbound_bytes is sample.outbound_share is None
        assert sample.observed_span_us is sample.median_us is sample.request_median_bytes is None


@pytest.mark.parametrize("outbound", [True, False])
def test_coalescing_precedes_window_cut_and_never_silently_clips_a_crossing_burst(
    outbound: bool,
) -> None:
    left = -900 * _US
    events = (
        Event(left - 1, _PEER, 1, outbound, 7),
        Event(left, _PEER, 1, outbound, 8),
        Event(0, _OTHER, 2, True, 9),
    )
    target = Period(left - _US, 0, None, (Series(_KEY, events),))
    short, hour, day = _compare(target)[0].windows
    assert "WINDOW_EDGE" in short.warnings and not short.measured
    sample = short.samples[0]
    assert sample.outbound_bytes is not None and sample.inbound_bytes is not None
    assert sample.outbound_bytes + sample.inbound_bytes == 17
    assert sample.outbound_count + sample.inbound_count == 2
    for window in (hour, day):
        assert window.measured and "WINDOW_EDGE" not in window.warnings
        assert window.event_count == (2 if outbound else 1)
        assert window.samples[0].request_median_bytes == (12 if outbound else 9)


def _paired(period: Period, count: int, step: int, size: int, reply_size: int) -> Period:
    rows = []
    for i in range(count):
        at = period.start_us + i * step * _US
        peer = _OTHER if period.receipt is None and i == 1 else _PEER
        rows.append(Event(at, peer, 1, True, size))
        rows.append(Event(at + 1, peer, 1, False, reply_size))
    return replace(period, series=(Series(_KEY, tuple(rows)),))


def _rotating(period: Period, size: int = 20) -> Period:
    paired = _paired(period, 5, 2, size, 30)
    if period.receipt is not None:
        return paired
    rows = tuple(replace(e, peer=_OTHER) for e in paired.series[0].events)
    return replace(period, series=(Series(_KEY, rows),))


def test_peer_rotation_keeps_deltas_and_requires_all_periods_not_just_a_median() -> None:
    target = _rotating(_period(0))
    periods = tuple(_rotating(p) for p in _history())
    (change,) = _compare(target, periods)
    assert change.status == "READY" and change.new_peers == (_OTHER,)
    assert change.new_peer_same_metrics is True
    assert change.delta is not None and change.delta.peer_count == 0
    assert "PRODUCER_COMPLETENESS_UNKNOWN" in change.warnings
    changed = (_rotating(_history()[0], 21), *periods[1:])
    (different,) = _compare(target, changed)
    assert different.delta == change.delta and different.new_peer_same_metrics is False
    assert _compare(_rotating(_period(0), 21), periods)[0].new_peer_same_metrics is False
    assert _compare(_paired(_period(0), 5, 2, 20, 30), periods)[0].new_peer_same_metrics is False


def test_excluded_common_service_in_another_stream_preserves_rotation_uncertainty() -> None:
    periods = tuple(_rotating(p) for p in _history())
    target = _rotating(_period(0))
    (clean,) = _compare(target, periods)
    warned = replace(periods[0], warnings=("COMMON_SERVICES_EXCLUDED",))
    (change,) = _compare(target, (warned, *periods[1:]))
    assert change.new_peers == clean.new_peers == (_OTHER,)
    assert change.status == "READY" and change.delta == clean.delta
    assert clean.new_peer_same_metrics is True
    assert "COMMON_SERVICES_EXCLUDED" in change.reference[0].warnings
    assert change.new_peer_same_metrics is None


def test_peer_rotation_never_fills_missing_measurements_or_history() -> None:
    target = _rotating(_period(0))
    periods = tuple(_rotating(p) for p in _history())
    assert _compare(target)[0].new_peer_same_metrics is None
    assert _compare(target, periods[:2])[0].new_peer_same_metrics is None
    assert _compare(target, _history())[0].new_peer_same_metrics is None
    assert _compare(_rotating(_period(8 * _DAY)), periods)[0].new_peer_same_metrics is None
    partial = replace(target, warnings=("UNQUALIFIED",))
    assert _compare(partial, periods)[0].new_peer_same_metrics is None
    fewer = replace(target, series=(Series(_KEY, target.series[0].events[:-1]),))
    assert _compare(fewer, periods)[0].new_peer_same_metrics is None


def test_ready_changes_compare_observed_local_values_with_one_vote_per_period() -> None:
    a, b, c = _history()
    history = (_paired(a, 3, 5, 20, 10), _paired(b, 5, 3, 10, 30), _paired(c, 20, 1, 100, 100))
    target = _paired(_period(0), 6, 4, 15, 45)
    (change,) = _compare(target, history)
    assert change.status == "READY" and change.new_peers == (_OTHER,)
    assert change.actual.observed_span_us == 20 * _US
    assert [s.observed_span_us for s in change.reference] == [10 * _US, 12 * _US, 19 * _US]
    delta = change.delta
    assert delta is not None
    assert delta.event_count == delta.reply_count == delta.peer_count == 1
    assert delta.peer_switches == 2 and delta.observed_span_us == 8 * _US
    assert delta.median_us == _US and delta.outbound_share == -0.25
    assert delta.request_median_bytes == -5 and delta.reply_median_bytes == 15
    assert all(w.cadence is w.corroborated is None for w in change.windows)


def test_missing_local_values_never_become_zeros_or_smaller_reference_subsets() -> None:
    history = tuple(_paired(p, 5, 2, 20, 20) for p in _history())
    one = _period(-3 * _DAY, "4")
    one = replace(one, series=(Series(_KEY, one.series[0].events[:1]),))
    (change,) = _compare(_paired(_period(0), 5, 2, 20, 20), (one, *history))
    assert change.receipts == ("4", "1", "2", "3")
    sample = change.reference[0]
    assert sample.observed_span_us is sample.outbound_share is sample.reply_median_bytes is None
    assert sample.reply_count == 0 and sample.outbound_count == 1
    delta = change.delta
    assert delta is not None and delta.request_median_bytes == delta.event_count == 0
    assert delta.observed_span_us is delta.median_us is delta.outbound_share is None
    assert delta.reply_count is delta.reply_median_bytes is None


@pytest.mark.parametrize("prior_count", [0, 64])
def test_raw_event_cap_is_cumulative_before_coalescing_and_scoped_to_the_key(
    prior_count: int,
) -> None:
    prior = _paired(_period(-180 * _US, "1"), prior_count // 2, 1, 15, 30)
    history = (prior,) if prior_count else ()
    count = (128 - prior_count) // 2
    target = _paired(Period(0, 120 * _US, None, ()), count, 1, 10, 20)
    sibling = replace(_period(0).series[0], key=replace(_KEY, port=444))
    series = target.series[0]
    at_limit = replace(target, series=(series, sibling))
    supported, independent = _compare(at_limit, history)
    assert supported.actual.measured and supported.actual.event_count == count
    assert all(w.event_count == w.reply_count == 64 for w in supported.windows)
    # The extra row could merge into the final reply; charge it first.
    extra = replace(series.events[-1], at_us=series.events[-1].at_us + 1)
    over = replace(series, events=(*series.events, extra))
    rejected, unaffected = _compare(replace(target, series=(over, sibling)), history)
    assert rejected.status == "INCOMPATIBLE" and rejected.delta is None
    assert "EVENT_LIMIT" in rejected.warnings and not rejected.actual.measured
    assert rejected.receipts == supported.receipts
    assert rejected.first_seen_us == supported.first_seen_us
    assert rejected.actual.inbound_count == count + 1 and rejected.actual.outbound_count == count
    for window in rejected.windows:
        assert not window.measured and window.event_count == window.reply_count == 0
        assert "EVENT_LIMIT" in window.warnings and window.cadence is None
        assert sum(s.outbound_count + s.inbound_count for s in window.samples) == 129
    assert unaffected == independent


def test_history_count_includes_empty_periods() -> None:
    target = _period(0)
    history = tuple(_period(-i * _DAY, str(i)) for i in range(16, 0, -1))
    assert len(_compare(target, history)[0].receipts) == 16
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        _compare(target, (Period(-18 * _DAY, -17 * _DAY, "17", ()), *history))


def test_event_budget_is_checked_before_filtering_unrelated_history() -> None:
    target = _period(0)
    rows = tuple(Event(i * 100_000, _PEER, 1, True, 10) for i in range(32))
    series = tuple(Series(replace(_KEY, port=1000 + i), rows) for i in range(128))
    full = replace(target, series=series)
    changes = _compare(full)
    assert len(changes) == 128 and sum(c.actual.outbound_count for c in changes) == 4096
    prior = _period(-_DAY, "1")
    extra_row = Series(_KEY, prior.series[0].events[:1])
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        _compare(full, (replace(prior, series=(extra_row,)),))  # unrelated, but still charged


def test_key_budget_applies_even_to_sparse_jobs() -> None:
    target = _period(0)
    series = tuple(replace(target.series[0], key=replace(_KEY, port=1000 + i)) for i in range(129))
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        _compare(replace(target, series=series))


@pytest.mark.parametrize(
    "history",
    [
        (_period(-2 * _DAY, "1"), _period(-_DAY, "1"), _period(-120 * _US, "2")),
        (_period(-2 * _DAY, "1"), _period(-_DAY, None)),
        (_period(-60 * _US, "1"),),  # touching the target
        (_period(_DAY, "1"),),
        (_period(-120 * _US, "1"), _period(-100 * _US, "2")),
        (_period(-_DAY, "1"), _period(-2 * _DAY, "2")),
    ],
)
def test_invalid_period_partitions_cannot_inflate_support(history: tuple[Period, ...]) -> None:
    with pytest.raises(ValueError, match="^SERVICE_INVALID$"):
        _compare(_period(0), history)


@pytest.mark.parametrize(
    "target",
    [
        _period(0, "1"),
        replace(_period(0), series=_period(0).series * 2),
        replace(_period(0), end_us=0),  # observations outside the declared range
        replace(_period(0), end_us=_DAY + 1),  # full-period summary would be clipped
        replace(_period(0), series=(Series(_KEY, ()),)),
        replace(_period(0), series=(Series(_KEY, (Event(1, _PEER, 1, False, 1),)),)),
        replace(_period(0), series=(Series(_KEY, _period(0).series[0].events[::-1]),)),
    ],
)
def test_invalid_target_cannot_borrow_a_direct_observation_from_history(target: Period) -> None:
    with pytest.raises(ValueError, match="^SERVICE_INVALID$"):
        _compare(target, _history())


def test_simultaneous_continuation_does_not_invent_an_order_of_peer_switches() -> None:
    first = Event(0, _PEER, 1, True, 10)
    continuation = replace(first, at_us=50_000)
    other = replace(continuation, peer=_OTHER)
    observations = []
    for tie in ((continuation, other), (other, continuation)):
        target = Period(0, 60 * _US, None, (Series(_KEY, (first, *tie)),))
        (change,) = _compare(target, _history())
        # The effective burst starts are distinct, but raw peer order isn't.
        assert change.actual.event_count == 2 and change.actual.peer_switches is None
        assert "AMBIGUOUS_PEER_ORDER" in change.warnings
        assert change.delta is not None and change.delta.peer_switches is None
        observations.append(change)
    assert observations[0] == observations[1]
