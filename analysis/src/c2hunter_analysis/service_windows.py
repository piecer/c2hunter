"""Pure, retrospective service observations; approval and identity are upstream."""

from collections.abc import Callable
from dataclasses import dataclass
from itertools import pairwise
from statistics import median

from . import beacon_streams, beacon_windows
from ._service_types import AMBIGUOUS_HTTP_PAYLOAD, Event, Key, Period, Series

_UNKNOWN = "PRODUCER_COMPLETENESS_UNKNOWN"
_MAX_EVENTS = 128
_US = 1_000_000
_DAY = 86_400 * _US


@dataclass(frozen=True, slots=True, repr=False)
class DNSMatch:
    """One direct send in a DNS interval, scoped by the enclosing sample and key."""

    peer: str
    send_us: int
    at_us: int
    until_us: int
    resolver: str | None
    ttl_seconds: int | None


@dataclass(frozen=True, slots=True, repr=False)
class Sample:
    """Rows remain direct facts. Byte totals require unambiguous payload ownership.

    first/last and peers refer to outbound name observations, not DNS or replies.
    When not measured, event/reply counts denote zero credited bursts, not silence.
    """

    receipt: str | None
    start_us: int
    end_us: int
    peers: tuple[str, ...]
    first_us: int | None
    last_us: int | None
    observed_span_us: int | None
    peer_switches: int | None
    dns: tuple[DNSMatch, ...]
    outbound_count: int
    inbound_count: int
    outbound_bytes: int | None
    inbound_bytes: int | None
    outbound_share: float | None
    measured: bool
    event_count: int
    reply_count: int
    median_us: float | None
    mad_us: float | None
    request_median_bytes: float | None
    request_mad_bytes: float | None
    reply_median_bytes: float | None
    reply_mad_bytes: float | None
    warnings: tuple[str, ...]

    @property
    def dns_count(self) -> int:
        return len(self.dns)


@dataclass(frozen=True, slots=True, repr=False)
class Window:
    """Disjoint period intersections, not evidence of continuous collection.

    Durations count integer microsecond ticks including both endpoints. Receipt
    support requires an actual row here; even empty intersections of the event
    set retain their period envelope in samples. No intervals span samples.
    """

    seconds: int
    event_count: int
    reply_count: int
    receipts: tuple[str, ...]
    covered_us: int
    gaps: tuple[tuple[int, int], ...]
    samples: tuple[Sample, ...]
    measured: bool
    warnings: tuple[str, ...]
    cadence: None = None
    corroborated: None = None


@dataclass(frozen=True, slots=True, repr=False)
class Delta:
    """Target minus the median of full prior periods, never across-period intervals."""

    event_count: float | None
    reply_count: float | None
    peer_count: float | None
    peer_switches: float | None
    observed_span_us: float | None
    median_us: float | None
    outbound_share: float | None
    request_median_bytes: float | None
    reply_median_bytes: float | None


@dataclass(frozen=True, slots=True, repr=False)
class Change:
    """READY describes history support, not normality or capture completeness.

    first_seen_us and new_peers are relative only to the retained observations.
    Full-period samples are chronological and separate from trailing windows.
    """

    key: Key
    status: str
    receipts: tuple[str, ...]
    first_seen_us: int
    new_peers: tuple[str, ...] | None
    windows: tuple[Window, ...]
    warnings: tuple[str, ...]
    actual: Sample
    reference: tuple[Sample, ...]
    delta: Delta | None

    @property
    def new_peer_same_metrics(self) -> bool | None:
        """Compare measured summaries, never infer benignity from an address change."""
        if self.status != "READY" or not self.new_peers or not self.reference:
            return None
        samples = (self.actual, *self.reference)
        if not all(_comparable(s) for s in samples):
            return None
        current = _profile(self.actual)
        return all(_profile(s) == current for s in self.reference)


def _comparable(s: Sample) -> bool:
    return (
        s.measured
        and s.warnings == (_UNKNOWN,)
        and s.event_count >= 5
        and s.event_count == s.reply_count
        and s.peer_switches is not None
        and s.outbound_share is not None
        and s.median_us is not None
        and s.request_median_bytes is not None
        and s.reply_median_bytes is not None
    )


def _profile(s: Sample) -> tuple[object, ...]:
    return (
        s.end_us - s.start_us,
        len(s.peers),
        s.peer_switches,
        s.observed_span_us,
        s.outbound_count,
        s.inbound_count,
        s.outbound_bytes,
        s.inbound_bytes,
        s.event_count,
        s.reply_count,
        s.median_us,
        s.mad_us,
        s.request_median_bytes,
        s.request_mad_bytes,
        s.reply_median_bytes,
        s.reply_mad_bytes,
    )


def _switches(sends: list[Event], reasons: set[str]) -> int | None:
    if not sends:
        return None
    if any(a.at_us == b.at_us and a.peer != b.peer for a, b in pairwise(sends)):
        reasons.add("AMBIGUOUS_PEER_ORDER")
        return None
    return sum(a.peer != b.peer for a, b in pairwise(sends))


def _dns(sends: list[Event]) -> tuple[DNSMatch, ...]:
    return tuple(
        DNSMatch(e.peer, e.at_us, e.dns_at_us, e.dns_until_us, e.dns_resolver, e.dns_ttl_seconds)
        for e in sends
        if e.dns_at_us is not None and e.dns_until_us is not None
    )


def _byte_totals(rows: tuple[Event, ...]) -> tuple[int | None, int | None]:
    sent = received = 0
    for event in rows:
        if event.size is None:
            return None, None
        if event.outbound:
            sent += event.size
        else:
            received += event.size
    return sent, received


def _outbound_share(sent: int | None, received: int | None) -> float | None:
    return sent / (sent + received) if sent and received else None


def _sample(
    period: Period,
    start: int,
    rows: tuple[Event, ...],
    w: beacon_windows.Window,
    vetoes: set[str],
) -> Sample:
    sends = [e for e in rows if e.outbound]
    sent, received = _byte_totals(rows)
    span = sends[-1].at_us - sends[0].at_us if sent is not None and len(sends) > 1 else None
    # The S05 minimum is intentionally unreachable. Do not publish its artificial
    # sample warning. All other S05 warnings prevent using a partial measurement.
    reasons = vetoes | (set(w.warnings) - {"INSUFFICIENT_SAMPLES"})
    measured = not reasons
    if not measured:
        w = beacon_windows.Window(w.seconds, w.available_us)
    elif w.event_count < 5:
        reasons.add("INSUFFICIENT_SAMPLES")
    switches = _switches(sends, reasons) if measured else None
    return Sample(
        receipt=period.receipt,
        start_us=start,
        end_us=period.end_us,
        peers=tuple(sorted({e.peer for e in sends})),
        first_us=sends[0].at_us if sends else None,
        last_us=sends[-1].at_us if sends else None,
        observed_span_us=span,
        peer_switches=switches,
        dns=_dns(sends),
        outbound_count=len(sends),
        inbound_count=len(rows) - len(sends),
        outbound_bytes=sent,
        inbound_bytes=received,
        outbound_share=_outbound_share(sent, received),
        measured=measured,
        event_count=w.event_count,
        reply_count=w.reply_count,
        median_us=w.median_us,
        mad_us=w.mad_us,
        request_median_bytes=w.request_median_bytes,
        request_mad_bytes=w.request_mad_bytes,
        reply_median_bytes=w.reply_median_bytes,
        reply_mad_bytes=w.reply_mad_bytes,
        warnings=tuple(sorted(reasons | set(period.warnings) | {_UNKNOWN})),
    )


def _measure(
    period: Period,
    series: Series,
    anchor: int,
    limited: bool,
    *,
    full_only: bool = False,
    full: Sample | None = None,
) -> dict[int, Sample]:
    # S05 groups by a single client slot. Allocate collision-free local slots
    # for (peer, client) pairs; they are neither ports nor reportable facts.
    slots: dict[tuple[str, int], int] = {}
    requests: list[tuple[int, int, int, int]] = []
    replies: list[tuple[int, int, int, int]] = []
    warnings = set(series.warnings)
    if limited:
        warnings.add("EVENT_LIMIT")
    # On veto use S05 for window boundaries only. Never measure a prefix.
    for event in () if warnings else series.events:
        if event.size is None:
            warnings.add(AMBIGUOUS_HTTP_PAYLOAD)
            requests.clear()
            replies.clear()
            break
        slot = slots.setdefault((event.peer, event.client), len(slots) + 1)
        direction = requests if event.outbound else replies
        direction.append((event.at_us, event.at_us, slot, event.size))
    # A minimum above the S05 ceiling disables grading even for regular observations.
    measured = beacon_windows.measure_windows(
        beacon_streams._merge(requests, warnings),
        beacon_streams._merge(replies, warnings),
        start_us=period.start_us,
        end_us=anchor,
        minimum=_MAX_EVENTS + 1,
    )
    return _cuts(period, series, anchor, measured[-1:] if full_only else measured, warnings, full)


def _cuts(
    period: Period,
    series: Series,
    anchor: int,
    measured: tuple[beacon_windows.Window, ...],
    warnings: set[str],
    full: Sample | None,
) -> dict[int, Sample]:
    samples = {}
    by_start = {} if full is None else {full.start_us: full}
    for w in measured:
        start = anchor - w.available_us
        if start > period.end_us:
            continue
        # A sample carries its actual interval, not the nominal window label.
        if start not in by_start:
            rows = series.events
            if start != period.start_us:
                rows = tuple(e for e in rows if e.at_us >= start)
            by_start[start] = _sample(period, start, rows, w, warnings)
        samples[w.seconds] = by_start[start]
    return samples


def _window(seconds: int, end: int, samples: tuple[Sample, ...]) -> Window:
    cursor = end - seconds * _US
    gaps = []
    receipts = []
    for sample in samples:  # The final sample is the target and ends exactly at end.
        if cursor < sample.start_us:
            gaps.append((cursor, sample.start_us - 1))
        cursor = sample.end_us + 1
        if sample.receipt is not None and (sample.outbound_count or sample.inbound_count):
            receipts.append(sample.receipt)
    measured = all(s.measured for s in samples)
    warnings = {code for sample in samples for code in sample.warnings}
    if gaps:
        warnings.add("CAPTURE_GAP")
    return Window(
        seconds=seconds,
        event_count=sum(s.event_count for s in samples) if measured else 0,
        reply_count=sum(s.reply_count for s in samples) if measured else 0,
        receipts=tuple(receipts),
        covered_us=sum(s.end_us - s.start_us + 1 for s in samples),
        gaps=tuple(gaps),
        samples=samples,
        measured=measured,
        warnings=tuple(sorted(warnings)),
    )


def _status(cutoff: int, reference: tuple[Sample, ...], warnings: set[str]) -> str:
    if not reference:
        warnings.add("NO_MATCHING_PROFILE")
        return "MISSING"
    newest = reference[-1].end_us
    if cutoff - newest > 7 * _DAY:
        warnings.add("STALE_REFERENCE")
        return "STALE"
    short = newest - reference[0].start_us < _DAY
    if short:
        warnings.add("INSUFFICIENT_REFERENCE_SPAN")
    if len(reference) < 3:
        warnings.add("INSUFFICIENT_REFERENCE_WINDOWS")
    return "INSUFFICIENT" if short or len(reference) < 3 else "READY"


def _delta(actual: Sample, reference: tuple[Sample, ...]) -> Delta:
    def difference(metric: Callable[[Sample], float | None]) -> float | None:
        current = metric(actual)
        values = [v for sample in reference if (v := metric(sample)) is not None]
        if current is None or len(values) != len(reference):
            return None  # Never silently shrink support or substitute zero for missing data.
        return float(current - median(values))

    return Delta(
        event_count=difference(lambda s: s.event_count),
        reply_count=difference(lambda s: s.reply_count or None),
        peer_count=difference(lambda s: len(s.peers)),
        peer_switches=difference(lambda s: s.peer_switches),
        observed_span_us=difference(lambda s: s.observed_span_us),
        median_us=difference(lambda s: s.median_us),
        outbound_share=difference(lambda s: s.outbound_share),
        request_median_bytes=difference(lambda s: s.request_median_bytes),
        reply_median_bytes=difference(lambda s: s.reply_median_bytes),
    )


def _intersections(
    period: Period, series: Series, end: int, limited: bool, full: Sample, seconds: tuple[int, ...]
) -> dict[int, Sample]:
    # Reuse whole periods only; clipped periods still merge bursts before cutting.
    if not all(type(t) is int for t in (end, period.start_us, period.end_us)):
        return _measure(period, series, end, limited)
    if any(period.start_us < end - s * _US <= period.end_us for s in seconds):
        return _measure(period, series, end, limited, full=full)
    return {s: full for s in seconds if end - s * _US <= period.end_us}


def _trailing(
    current: dict[int, Sample],
    end: int,
    prior: list[tuple[Period, Series]],
    reference: tuple[Sample, ...],
    limited: bool,
) -> tuple[Window, ...]:
    trailing = [
        _intersections(p, s, end, limited, full, tuple(current))
        for (p, s), full in zip(prior, reference, strict=True)
        if p.end_us >= end - _DAY
    ]
    trailing.append(current)
    return tuple(
        _window(seconds, end, tuple(t[seconds] for t in trailing if seconds in t))
        for seconds in current
    )


def _warnings(windows: tuple[Window, ...], reference: tuple[Sample, ...]) -> set[str]:
    warnings = {code for w in windows for code in w.warnings}
    warnings.update(code for sample in reference for code in sample.warnings)
    return warnings


def _change(target: Period, series: Series, prior: list[tuple[Period, Series]]) -> Change:
    # Periods are at most six hours. The local 24h sample therefore covers
    # the entire job, independent of what survives the target-anchored cuts.
    total = len(series.events) + sum(len(s.events) for _, s in prior)
    limited = total > _MAX_EVENTS
    current = _measure(target, series, target.end_us, limited)
    actual = current[86400]
    reference = tuple(_measure(p, s, p.end_us, limited, full_only=True)[86400] for p, s in prior)
    windows = _trailing(current, target.end_us, prior, reference, limited)
    warnings = _warnings(windows, reference)
    valid = actual.measured and all(s.measured for s in reference)
    status = _status(target.start_us, reference, warnings) if valid else "INCOMPATIBLE"
    seen = {peer for sample in reference for peer in sample.peers}
    return Change(
        key=series.key,
        status=status,
        receipts=tuple(s.receipt for s in reference if s.receipt is not None),
        first_seen_us=min(s.first_us for s in (*reference, actual) if s.first_us is not None),
        new_peers=tuple(sorted(set(actual.peers) - seen)) if valid and reference else None,
        windows=windows,
        warnings=tuple(sorted(warnings)),
        actual=actual,
        reference=reference,
        delta=_delta(actual, reference) if status == "READY" else None,
    )


def _check_period(period: Period) -> None:
    keys = {s.key for s in period.series}
    if not 0 <= period.end_us - period.start_us <= _DAY or len(keys) != len(period.series):
        raise ValueError("SERVICE_INVALID")
    for series in period.series:
        if not any(e.outbound for e in series.events):
            raise ValueError("SERVICE_INVALID")
        previous = period.start_us
        for event in series.events:
            if not previous <= event.at_us <= period.end_us:
                raise ValueError("SERVICE_INVALID")
            previous = event.at_us


def _check_partition(target: Period, history: tuple[Period, ...]) -> None:
    """Protect the math's disjointness assumptions, not source authorization."""
    if len(history) > 16:
        raise ValueError("SERVICE_LIMIT")
    periods = (*history, target)
    if any(len(p.series) > 128 for p in periods):
        raise ValueError("SERVICE_LIMIT")
    if sum(len(s.events) for p in periods for s in p.series) > 4096:
        raise ValueError("SERVICE_LIMIT")
    if target.receipt is not None or len({p.receipt for p in history if p.receipt}) != len(history):
        raise ValueError("SERVICE_INVALID")
    if any(a.end_us >= b.start_us for a, b in pairwise(periods)):
        raise ValueError("SERVICE_INVALID")
    for period in periods:
        _check_period(period)


def compare_periods(target: Period, history: tuple[Period, ...]) -> tuple[Change, ...]:
    """Compare normalized target series to oldest-first approved history of the exact key."""
    _check_partition(target, history)
    by_key: dict[Key, list[tuple[Period, Series]]] = {}
    for period in history:
        for series in period.series:
            by_key.setdefault(series.key, []).append((period, series))
    return tuple(
        _change(target, series, by_key.get(series.key, []))
        for series in sorted(target.series, key=lambda s: s.key)
    )
