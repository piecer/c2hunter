"""Passive, job-local timing and size summaries for a single admitted stream.

The caller supplies sorted, coalesced directional bursts and owns source quality
and policy. Even a corroborated pattern may be ordinary periodic polling.
"""

from bisect import bisect_left, bisect_right
from dataclasses import dataclass, fields, replace
from fractions import Fraction
from itertools import chain, pairwise
from operator import attrgetter

_Event = tuple[int, int, int, int]  # start_us, end_us, client port, payload bytes
_Events = tuple[_Event, ...]
_SECONDS = (900, 3600, 86400)
_US = 1_000_000
_MAX_EVENTS = 128


@dataclass(frozen=True, slots=True)
class Window:
    """Counts describe complete observations, never extrapolated samples.

    Size hits count observations within 20% of their directional median. Only
    matched replies contribute reply sizes. Distinct client ports describe use,
    not connections. None denotes a missing statistic or an ungraded decision.
    """

    seconds: int
    available_us: int
    event_count: int = 0
    reply_count: int = 0
    client_port_count: int = 0
    first_us: int | None = None
    last_us: int | None = None
    period_us: float | None = None
    median_us: float | None = None
    mad_us: float | None = None
    direct_hits: int = 0
    fit_hits: int = 0
    period_candidates: int = 0
    request_median_bytes: float | None = None
    request_mad_bytes: float | None = None
    request_size_hits: int = 0
    reply_median_bytes: float | None = None
    reply_mad_bytes: float | None = None
    reply_size_hits: int = 0
    cadence: bool | None = None
    corroborated: bool | None = None
    warnings: tuple[str, ...] = ()


# The two leading fields label the cut. Project all immutable measurements
# together rather than rebuilding a keyword dictionary for each wider cut.
_measurements = attrgetter(*(f.name for f in fields(Window)[2:]))


def _integers(start: int, end: int, port: int, size: int) -> bool:
    return type(start) is type(end) is type(port) is type(size) is int


def _valid(events: _Events, start_us: int, end_us: int) -> bool:
    previous = start_us
    for event in events:
        if len(event) != 4:
            return False
        start, end, port, size = event
        if not _integers(start, end, port, size):
            return False
        if not previous <= start <= end <= end_us or not 1 <= port <= 65535 or size <= 0:
            return False
        previous = start
    return True


def _overlap(events: _Events) -> bool:
    last_end: dict[int, int] = {}
    for start, end, port, _ in events:
        if port in last_end and start <= last_end[port]:
            return True
        last_end[port] = end
    return False


def _alternating(requests: _Events, replies: _Events, end_us: int) -> list[int] | None:
    # Whole-stream proof only: each reply lies strictly between its request
    # and the next request (even on another port). No competing intersection
    # is possible. Preserve the reverse order used by the general matcher.
    if len(requests) != len(replies):
        return None
    boundary = end_us + 1
    sizes = []
    for request, reply in zip(reversed(requests), reversed(replies), strict=True):
        start, end, port, _ = request
        at, until, client, size = reply
        if port != client or not end < at <= end + 2 * _US or until >= boundary:
            return None
        sizes.append(size)
        boundary = start
    return sizes


def _paired_sizes(requests: _Events, inbound: _Events, end_us: int) -> tuple[list[int], bool]:
    """Find one unambiguous reply in each disjoint same-client request interval."""
    sizes = _alternating(requests, inbound, end_us)
    if sizes is not None:
        return sizes, False
    return _intersections(requests, inbound, end_us)


def _intersections(requests: _Events, inbound: _Events, end_us: int) -> tuple[list[int], bool]:
    if _overlap(inbound):
        return [], True
    by_client: dict[int, list[_Event]] = {}
    for reply in inbound:
        by_client.setdefault(reply[2], []).append(reply)
    following: dict[int, int] = {}
    sizes: list[int] = []
    ambiguous = False
    for start, end, port, _ in reversed(requests):
        replies = by_client.get(port)
        if not replies:
            continue
        boundary = following.get(port, end_us + 1)
        following[port] = start
        # Search for intersections, not just starts: a burst touching either
        # request must not let a second, convenient reply look unique. Coalesced
        # bursts on one client are ordered by end as well as by start.
        first = bisect_left(replies, start, key=lambda r: r[1])
        stop = bisect_right(replies, min(end + 2 * _US, boundary), key=lambda r: r[0])
        if first == stop:
            continue
        response_start, response_end, _, size = replies[first]
        if stop - first != 1 or response_start <= end or response_end >= boundary:
            ambiguous = True
        else:
            sizes.append(size)
    return sizes, ambiguous


def _twice_median(ordered: list[int]) -> int:
    """Keep half units exact through residual comparisons and size thresholds."""
    n = len(ordered)
    return ordered[(n - 1) // 2] + ordered[n // 2]


def _size_stats(sizes: list[int]) -> tuple[float | None, float | None, int]:
    if not sizes:
        return None, None, 0
    center2 = _twice_median(sorted(sizes))
    deviations2 = sorted(abs(2 * size - center2) for size in sizes)
    hits = sum(5 * deviation <= center2 for deviation in deviations2)
    return center2 / 2, _twice_median(deviations2) / 4, hits


def _fit(gaps: list[int], period2: int) -> tuple[int, int, Fraction, int]:
    """Rank by fits, direct hits, least total normalized residual, then period."""
    fits = direct = total = 0
    for gap in gaps:
        # Round half up to the nearest supported multiple, never beyond four.
        multiple = min(4, max(1, (2 * gap + period2 // 2) // period2))
        residual = abs(2 * gap - multiple * period2)
        total += residual
        if 10 * residual <= 3 * period2:
            fits += 1
            direct += multiple == 1
    return fits, direct, Fraction(-total, period2), period2


def _supported(window: Window) -> bool:
    return (
        not window.warnings
        and window.reply_count >= 4
        and 5 * window.reply_count >= 4 * window.event_count
        and 5 * window.request_size_hits >= 4 * window.event_count
        and 5 * window.reply_size_hits >= 4 * window.reply_count
    )


def _timing(window: Window, gaps: list[int], grade: bool) -> Window:
    if not gaps:
        return window
    # Sorted, positive gaps. When both endpoints agree, every candidate
    # period equals the median and all residuals are zero.
    if gaps[0] == gaps[-1]:
        period = (2 * gaps[0]) / 2
        if not grade:
            return replace(window, median_us=period, mad_us=0.0)
        return replace(
            window,
            median_us=period,
            mad_us=0.0,
            period_us=period,
            period_candidates=1,
            direct_hits=len(gaps),
            fit_hits=len(gaps),
            cadence=True,
            corroborated=_supported(window),
        )
    return _irregular_timing(window, gaps, grade)


def _irregular_timing(window: Window, gaps: list[int], grade: bool) -> Window:
    center2 = _twice_median(gaps)
    mad4 = _twice_median(sorted(abs(2 * gap - center2) for gap in gaps))
    if not grade:
        return replace(window, median_us=center2 / 2, mad_us=mad4 / 4)

    n = len(gaps)
    # Nearest ranks are one-based. Use the actual median for the middle candidate.
    periods2 = {2 * gaps[(n * rank - 1) // 100] for rank in (20, 35, 65, 80)}
    periods2.add(center2)
    fits, direct, _, best2 = max(_fit(gaps, period2) for period2 in periods2)
    cadence = 5 * fits >= 4 * n and 2 * direct >= n and 10 * mad4 <= 7 * center2
    return replace(
        window,
        median_us=center2 / 2,
        mad_us=mad4 / 4,
        period_us=best2 / 2,
        period_candidates=len(periods2),
        direct_hits=direct,
        fit_hits=fits,
        cadence=cadence,
        corroborated=cadence and _supported(window),
    )


def _support(
    requests: _Events, seconds: int, available_us: int, minimum: int, crossing: bool
) -> Window:
    count = len({event[0] for event in requests})
    warnings: list[str] = []
    if crossing:
        warnings.append("WINDOW_EDGE")
    if count < minimum:
        warnings.append("INSUFFICIENT_SAMPLES")
    if count != len(requests) or _overlap(requests):
        warnings.append("AMBIGUOUS_REQUEST")
    return Window(
        seconds,
        available_us,
        event_count=count,
        first_us=requests[0][0] if requests else None,
        last_us=max((event[1] for event in requests), default=None),
        client_port_count=len({event[2] for event in requests}),
        warnings=tuple(sorted(warnings)),
    )


def _window(
    outbound: _Events, inbound: _Events, seconds: int, left: int, end_us: int, minimum: int
) -> Window:
    requests = tuple(event for event in outbound if event[0] >= left)
    responses = tuple(event for event in inbound if event[0] >= left)
    crossing = any(start < left <= end for start, end, _, _ in chain(outbound, inbound))
    support = _support(requests, seconds, end_us - left, minimum, crossing)
    return _grade(support, requests, responses, end_us)


def _grade(support: Window, requests: _Events, responses: _Events, end_us: int) -> Window:
    if not (requests or responses) or "AMBIGUOUS_REQUEST" in support.warnings:
        return support
    sizes, ambiguous = _paired_sizes(requests, responses, end_us)
    warnings = (*support.warnings, "AMBIGUOUS_REPLY") if ambiguous else support.warnings
    request_median, request_mad, request_hits = _size_stats([event[3] for event in requests])
    reply_median, reply_mad, reply_hits = _size_stats(sizes)
    window = replace(
        support,
        reply_count=len(sizes),
        request_median_bytes=request_median,
        request_mad_bytes=request_mad,
        request_size_hits=request_hits,
        reply_median_bytes=reply_median,
        reply_mad_bytes=reply_mad,
        reply_size_hits=reply_hits,
        warnings=tuple(sorted(warnings)),
    )
    gaps = sorted(b[0] - a[0] for a, b in pairwise(requests))
    return _timing(window, gaps, not support.warnings)


def _invalid_events(outbound: _Events, inbound: _Events, start_us: int, end_us: int) -> str | None:
    if len(outbound) + len(inbound) > _MAX_EVENTS:
        return "EVENT_LIMIT"
    if not _valid(outbound, start_us, end_us) or not _valid(inbound, start_us, end_us):
        return "INVALID_EVENT"
    return None


def measure_windows(
    outbound: _Events, inbound: _Events, *, start_us: int, end_us: int, minimum: int
) -> tuple[Window, ...]:
    """Measure three inclusive trailing windows without grading a truncated stream."""
    if any(type(value) is not int for value in (start_us, end_us, minimum)) or start_us > end_us:
        return tuple(Window(seconds, 0, warnings=("INVALID_WINDOW",)) for seconds in _SECONDS)
    failure = _invalid_events(outbound, inbound, start_us, end_us)
    if failure or not (outbound or inbound):
        warnings = (failure or "INSUFFICIENT_SAMPLES",)
        return tuple(
            Window(seconds, min(end_us - start_us, seconds * _US), warnings=warnings)
            for seconds in _SECONDS
        )
    return _windows(outbound, inbound, start_us, end_us, max(5, minimum))


def _windows(
    outbound: _Events, inbound: _Events, start_us: int, end_us: int, minimum: int
) -> tuple[Window, ...]:
    # Once both entire directions are inside a cut, widening the window
    # changes coverage only. A crossing burst starts before the cut.
    earliest = min(events[0][0] for events in (outbound, inbound) if events)
    windows: list[Window] = []
    for seconds in _SECONDS:
        left = max(start_us, end_us - seconds * _US)
        if windows and end_us - windows[-1].available_us <= earliest:
            window = Window(seconds, end_us - left, *_measurements(windows[-1]))
        else:
            window = _window(outbound, inbound, seconds, left, end_us, minimum)
        windows.append(window)
    return tuple(windows)
