"""Job-local measurements from synthetic, coalesced numeric observations only."""

from __future__ import annotations

from itertools import accumulate
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from c2hunter_analysis.beacon_windows import Window

_US = 1_000_000
_CLIENT = 41000
_Events = tuple[tuple[int, int, int, int], ...]


def _measure(
    outbound: _Events,
    inbound: _Events = (),
    *,
    start_us: int = 0,
    end_us: int = 600 * _US,
    minimum: int = 5,
) -> tuple[Window, ...]:
    from c2hunter_analysis.beacon_windows import measure_windows

    return measure_windows(outbound, inbound, start_us=start_us, end_us=end_us, minimum=minimum)


def _requests(count: int = 5, *, offset: int = 0, step: int = 10 * _US, width: int = 0) -> _Events:
    starts = (offset + i * step for i in range(count))
    return tuple((start, start + width, _CLIENT, 100) for start in starts)


def _responses(requests: _Events, lag: int = _US, width: int = 0) -> _Events:
    return tuple((end + lag, end + lag + width, port, 200) for _, end, port, _ in requests)


def _sizes(events: _Events, sizes: tuple[int, ...]) -> _Events:
    return tuple((*event[:3], size) for event, size in zip(events, sizes, strict=True))


def test_identical_event_suffix_is_measured_once_with_distinct_coverage(monkeypatch) -> None:
    from c2hunter_analysis import beacon_windows as windows

    calls = []
    original = windows._paired_sizes

    def count(*args):
        calls.append(len(args[0]))
        return original(*args)

    monkeypatch.setattr(windows, "_paired_sizes", count)
    requests = _requests(offset=86_000 * _US)
    replies = _responses(requests)
    result = _measure(requests, replies, end_us=86_400 * _US)
    assert [w.available_us for w in result] == [s * _US for s in (900, 3600, 86400)]
    assert all(w.event_count == w.reply_count == 5 and w.corroborated for w in result)
    assert calls == [5]
    # A reply crossing the cut can change support even with identical requests.
    crossing = ((85_499 * _US, 85_500 * _US, _CLIENT + 1, 7), *replies)
    short, middle, long = _measure(requests, crossing, end_us=86_400 * _US)
    assert short.warnings == ("WINDOW_EDGE",) and short.cadence is None
    assert middle == result[1] and long == result[2]


def test_ordered_request_reply_pairs_need_no_interval_search(monkeypatch) -> None:
    from c2hunter_analysis import beacon_windows as windows

    requests = _requests(count=60)
    replies = _responses(requests, lag=2 * _US)
    expected = _measure(requests, replies)
    assert expected[0].reply_count == 60 and expected[0].corroborated
    calls = []
    original = windows.bisect_left

    def search(*args, **kwargs):
        calls.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(windows, "bisect_left", search)
    assert _measure(requests, replies) == expected
    assert not calls
    # One response touches the next request; do not zip away either ambiguity.
    crossing = ((2 * _US, 10 * _US, _CLIENT, 200), *replies[1:])
    window = _measure(requests, crossing)[0]
    assert "AMBIGUOUS_REPLY" in window.warnings and window.reply_count == 58
    assert not window.corroborated


def test_exact_cadence_skips_residual_search_but_not_sample_or_size_checks(monkeypatch):
    from c2hunter_analysis import beacon_windows as windows

    calls = []
    fit = windows._fit

    def track(*args):
        calls.append(1)
        return fit(*args)

    monkeypatch.setattr(windows, "_fit", track)
    requests = _requests()
    replies = _sizes(_responses(requests), (20, 20, 200, 200, 200))
    window = _measure(requests, replies)[0]
    assert window.period_candidates == 1 and window.period_us == 10 * _US
    assert window.direct_hits == window.fit_hits == 4 and window.mad_us == 0
    assert window.cadence and not window.corroborated
    assert _measure(requests, replies, minimum=6)[0].cadence is None
    assert not calls
    changed = (*requests[:-1], (41 * _US, 41 * _US, _CLIENT, 100))
    assert _measure(changed)[0].period_candidates > 1 and calls


def test_repeated_nominal_cuts_share_the_same_measurement_without_replacing(monkeypatch):
    from c2hunter_analysis import beacon_windows as windows

    original = windows.replace
    cloned = []

    def track(window, **kwargs):
        if "seconds" in kwargs:
            cloned.append(window.seconds)
        return original(window, **kwargs)

    monkeypatch.setattr(windows, "replace", track)
    result = _measure(_requests())
    assert [w.seconds for w in result] == [900, 3600, 86400]
    assert all(w.available_us == 600 * _US and w.event_count == 5 for w in result)
    assert all(w == original(result[0], seconds=w.seconds) for w in result)
    assert not cloned


def test_empty_windows_keep_coverage_without_pairing_or_size_work(monkeypatch) -> None:
    from c2hunter_analysis import beacon_windows as windows

    def unexpected(*args):
        pytest.fail("no events to compare")

    monkeypatch.setattr(windows, "_paired_sizes", unexpected)
    result = _measure((), end_us=10_000 * _US)
    assert [w.available_us for w in result] == [s * _US for s in (900, 3600, 10_000)]
    assert result == tuple(
        windows.Window(w.seconds, w.available_us, warnings=("INSUFFICIENT_SAMPLES",))
        for w in result
    )


def test_windows_use_inclusive_job_end_and_real_support() -> None:
    times = (-86401, -86400, -3601, -3600, -901, -900, -600, -300, -100, 0)
    requests = tuple((t * _US, t * _US, _CLIENT, 100) for t in times)
    windows = _measure(requests, start_us=-90000 * _US, end_us=0)
    assert isinstance(windows, tuple)
    assert [w.seconds for w in windows] == [900, 3600, 86400]
    assert [w.event_count for w in windows] == [5, 7, 9]
    for window in windows:
        assert window.available_us == window.seconds * _US
        assert window.first_us == -window.available_us
        assert window.last_us == 0
        assert window.warnings == ()
    assert not hasattr(windows[0], "__dict__")
    assert type(windows[0]).__dataclass_params__.frozen


def test_short_job_does_not_interpolate_or_invent_observations() -> None:
    for window in _measure((), ((31, 32, _CLIENT, 4),), start_us=30, end_us=100):
        assert window.available_us == 70
        assert window.event_count == window.reply_count == window.client_port_count == 0
        assert window.first_us is window.last_us is window.period_us is None
        assert window.median_us is window.mad_us is None
        assert window.request_median_bytes is window.reply_median_bytes is None
        assert window.request_mad_bytes is window.reply_mad_bytes is None
        assert window.cadence is window.corroborated is None
        assert window.warnings == ("INSUFFICIENT_SAMPLES",)


@pytest.mark.parametrize(("count", "minimum"), [(4, 1), (5, 6)])
def test_insufficient_events_preserve_only_observed_support(count: int, minimum: int) -> None:
    requests = _requests(count, width=100)
    window = _measure(requests, _responses(requests), minimum=minimum)[0]
    assert window.event_count == window.reply_count == count
    assert window.median_us == 10 * _US
    assert window.mad_us == 0
    assert window.last_us == requests[-1][1]
    assert window.cadence is window.corroborated is window.period_us is None
    assert window.period_candidates == 0
    assert "INSUFFICIENT_SAMPLES" in window.warnings


@pytest.mark.parametrize("outgoing", [True, False])
def test_left_edge_crossing_is_not_clipped_or_graded(outgoing: bool) -> None:
    requests = _requests(offset=200 * _US)
    responses = _responses(requests)
    crossing = ((100 * _US - 1, 100 * _US, _CLIENT + 1, 100),)
    if outgoing:
        requests = crossing + requests
    else:
        responses = crossing + responses
    short, long, _ = _measure(requests, responses, end_us=1000 * _US)
    assert short.event_count == 5
    assert short.first_us == 200 * _US
    assert short.cadence is short.corroborated is None
    assert "WINDOW_EDGE" in short.warnings
    assert long.event_count == (6 if outgoing else 5)
    assert long.cadence is not None and not long.warnings


@pytest.mark.parametrize("base", [-60_000_000_000_000_001, 250_000_000_000_000_001])
def test_absolute_integer_clocks_and_half_microsecond_median(base: int) -> None:
    gaps = (2_000_000, 2_000_000, 3_000_001, 3_000_001)
    requests = tuple((t, t, _CLIENT, 100) for t in accumulate(gaps, initial=base))
    window = _measure(requests, start_us=base, end_us=requests[-1][1])[0]
    assert window.first_us == base
    assert window.period_us == window.median_us == 2_500_000.5
    assert window.mad_us == 500_000.5
    assert window.period_candidates == 3
    assert window.direct_hits == window.fit_hits == 4
    assert window.cadence is True and window.corroborated is False


@pytest.mark.parametrize(
    ("gaps", "period", "fits", "direct", "cadence"),
    [
        ((10, 10, 10, 20, 30, 40), 10, 6, 3, True),  # exactly half direct
        ((2, 4, 4, 4), 2, 4, 1, False),  # perfect fit alone is not enough
        ((7, 10, 10, 13, 10), 10, 5, 5, True),  # inclusive jitter
        ((10, 10, 10, 10, 43), 10, 5, 4, True),
        ((10, 10, 10, 10, 44), 10, 4, 4, True),  # tolerance is per period
        ((10, 10, 10, 10, 50), 10, 4, 4, True),  # exactly 80%, no fifth multiple
        ((10, 10, 10, 10, 50, 50), 10, 4, 4, False),
        ((5, 7, 13, 14), 7, 4, 2, True),  # MAD/median exactly .35
        ((4, 7, 7, 10, 10), 10, 4, 4, False),  # excessive MAD
        ((2, 2, 3, 4), 2.5, 3, 3, False),  # direct support before residual
        ((5, 5, 5, 6), 5, 4, 4, True),  # smaller residual before larger period
        ((4, 4, 5, 7, 14), 5, 4, 3, True),  # equal normalized residual
    ],
)
def test_cadence_cutoffs_and_period_order(
    gaps: tuple[int, ...], period: float, fits: int, direct: int, cadence: bool
) -> None:
    requests = tuple((t * _US, t * _US, _CLIENT, 100) for t in accumulate(gaps, initial=0))
    window = _measure(requests, _responses(requests))[0]
    assert window.period_us == period * _US
    assert (window.fit_hits, window.direct_hits) == (fits, direct)
    assert window.cadence is window.corroborated is cadence


def test_nearest_rank_candidates_are_bounded_per_window() -> None:
    requests = tuple((t * _US, t * _US, _CLIENT, 100) for t in accumulate(range(8, 14), initial=0))
    windows = _measure(requests)
    assert [w.period_candidates for w in windows] == [5, 5, 5]
    assert all(w.period_us == 11 * _US and w.median_us == 10.5 * _US for w in windows)


def test_repeated_clock_across_clients_never_counts_as_two_events() -> None:
    requests = _requests() + ((40 * _US, 40 * _US, _CLIENT + 1, 30),)
    window = _measure(requests)[0]
    assert window.event_count == 5 and window.reply_count == 0
    assert window.period_candidates == 0
    assert window.period_us is window.cadence is window.corroborated is None
    assert "AMBIGUOUS_REQUEST" in window.warnings


@pytest.mark.parametrize(
    ("lag", "matches"), [(-1, 0), (0, 0), (1, 5), (2_000_000, 5), (2_000_001, 0)]
)
def test_reply_start_is_relative_to_request_end(lag: int, matches: int) -> None:
    requests = _requests(width=500_000)
    window = _measure(requests, _responses(requests, lag, width=100_000))[0]
    assert window.reply_count == matches
    assert window.cadence is True
    assert window.corroborated is bool(matches)


@pytest.mark.parametrize("end", [_US - 1, _US, _US + 1])
def test_reply_must_finish_before_next_same_client_request(end: int) -> None:
    requests = _requests(step=_US)
    window = _measure(requests, ((_US // 2, end, _CLIENT, 450),))[0]
    assert window.reply_count == int(end < _US)
    assert window.corroborated is False
    assert ("AMBIGUOUS_REPLY" in window.warnings) == (end >= _US)


def test_one_response_cannot_serve_an_earlier_or_different_client_request() -> None:
    requests = _requests(step=_US)
    replies = ((500_000, 500_000, _CLIENT + 1, 999), (1_500_000, 1_600_000, _CLIENT, 40))
    window = _measure(requests, replies)[0]
    assert window.reply_count == 1 and window.reply_median_bytes == 40
    assert window.client_port_count == 1
    assert window.warnings == ()


def test_next_other_client_does_not_end_response_window() -> None:
    requests = tuple((t * _US, t * _US, _CLIENT + t, 100) for t in range(5))
    replies = _responses(requests, lag=2 * _US, width=1)
    window = _measure(requests, replies)[0]
    assert window.client_port_count == window.event_count == window.reply_count == 5
    assert window.corroborated is True and window.warnings == ()


def test_multiple_replies_or_overlapping_alternatives_are_not_creditable() -> None:
    requests = _requests(width=200_000)
    replies = _responses(requests)
    for extra in ((100_000, 300_000, _CLIENT, 1), (500_000, 600_000, _CLIENT, 1)):
        window = _measure(requests, (extra, *replies))[0]
        assert window.reply_count == 4
        assert window.reply_median_bytes == 200 and window.reply_size_hits == 4
        assert window.corroborated is not True
        assert "AMBIGUOUS_REPLY" in window.warnings


@pytest.mark.parametrize(
    ("count", "matched", "passes"), [(5, 4, True), (6, 4, False), (6, 5, True)]
)
def test_all_requests_remain_in_match_denominator(count: int, matched: int, passes: bool) -> None:
    requests = _requests(count)
    window = _measure(requests, _responses(requests[:matched]), end_us=requests[-1][1])[0]
    assert window.event_count == count and window.reply_count == matched
    assert window.cadence is True and window.corroborated is passes
    assert window.period_candidates == 1


def test_directional_size_support_uses_separate_medians_and_matched_replies_only() -> None:
    requests = _sizes(_requests(), (80, 100, 100, 120, 121))
    replies = _sizes(_responses(requests), (160, 200, 200, 240, 241))
    window = _measure(requests, (*replies, (55 * _US, 55 * _US, _CLIENT, 500)))[0]
    assert (window.request_median_bytes, window.request_mad_bytes) == (100, 20)
    assert (window.reply_median_bytes, window.reply_mad_bytes) == (200, 40)
    assert window.request_size_hits == window.reply_size_hits == 4
    assert window.corroborated is True
    assert _measure(_sizes(requests, (79, 100, 100, 120, 121)), replies)[0].corroborated is False
    assert _measure(requests, _sizes(replies, (159, 200, 200, 240, 241)))[0].corroborated is False
    assert _measure(requests, _sizes(replies[:4], (150, 200, 200, 200)))[0].corroborated is False


def test_window_validation_reads_each_event_once_and_rejects_numeric_aliases() -> None:
    from c2hunter_analysis import beacon_windows as windows

    visits = []

    class Observed(tuple):
        def __iter__(self):
            visits.append(1)
            return super().__iter__()

    events = tuple(Observed(row) for row in _requests(64))
    assert windows._valid(events, 0, 1000 * _US)
    assert len(visits) == len(events)
    for i in range(4):
        for bad in (True, 1.0):
            raw = list(_requests()[0])
            raw[i] = bad
            assert not windows._valid((tuple(raw),), 0, 1000 * _US)


def test_combined_direct_input_cap_without_grading_prefix() -> None:
    requests = _requests(64, step=3 * _US)
    replies = _responses(requests)
    assert all(w.corroborated for w in _measure(requests, replies))
    for window in _measure(requests, (*replies, (200 * _US, 200 * _US, _CLIENT, 1))):
        assert window.warnings == ("EVENT_LIMIT",)
        assert window.cadence is window.corroborated is None
        assert window.period_candidates == window.event_count == window.reply_count == 0


@pytest.mark.parametrize(
    "invalid",
    [
        (39 * _US, 40 * _US, _CLIENT, 1),  # unordered
        (41 * _US, 40 * _US, _CLIENT, 1),  # reversed span
        (41 * _US, 42 * _US, _CLIENT, 0),  # not an effective observation
        (41 * _US, 42 * _US, 0, 1),
        (41 * _US, 601 * _US, _CLIENT, 1),  # beyond job
    ],
)
def test_invalid_event_never_leaves_a_graded_prefix(invalid: tuple[int, int, int, int]) -> None:
    for window in _measure((*_requests(), invalid)):
        assert window.warnings == ("INVALID_EVENT",)
        assert window.cadence is window.corroborated is None


def test_invalid_job_range_has_no_available_duration() -> None:
    for window in _measure((), start_us=1, end_us=0):
        assert window.available_us == 0 and window.warnings == ("INVALID_WINDOW",)
        assert window.cadence is window.corroborated is None


def test_uncoalesced_same_client_overlaps_do_not_supply_support() -> None:
    requests = _requests()
    responses = _responses(requests, width=200_000)
    overlapping = ((_US + 1, _US + 2, _CLIENT, 1),)
    window = _measure(requests, responses[:1] + overlapping + responses[1:])[0]
    assert "AMBIGUOUS_REPLY" in window.warnings and window.corroborated is not True
    assert window.reply_count < 5
    window = _measure(_requests(width=11 * _US))[0]
    assert "AMBIGUOUS_REQUEST" in window.warnings
    assert window.period_us is window.cadence is window.corroborated is None
