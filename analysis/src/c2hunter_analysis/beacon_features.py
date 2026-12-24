"""Bounded, descriptive S03 burst features for offline, job-local comparisons."""

from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import datetime

from .beacon_streams import Collection, Stream, collect_streams
from .beacon_windows import Window, measure_windows
from .domain import AllowlistEntry, AnalysisContext


@dataclass(frozen=True, slots=True)
class Series:
    key: tuple[str, str, str, str, int]
    observed_count: int
    retained_count: int
    windows: tuple[Window, ...]
    best: Window | None
    warnings: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class BeaconFeatures:
    streams: tuple[Series, ...]
    warnings: tuple[str, ...]
    version: str = "job-beacon-v1"


def _measure(
    stream: Stream, data: Collection, minimum: int, reasons: tuple[str, ...]
) -> tuple[Window, ...]:
    windows = measure_windows(
        stream.outbound,
        stream.inbound,
        start_us=data.start_us,
        end_us=data.end_us,
        minimum=minimum,
    )
    if reasons:
        # Preserve the observed support, not an apparently valid fit of a prefix.
        windows = tuple(
            replace(
                w,
                cadence=None,
                corroborated=None,
                period_us=None,
                direct_hits=0,
                fit_hits=0,
                warnings=tuple(sorted((*reasons, *w.warnings))),
            )
            for w in windows
        )
    return windows


def _best(windows: tuple[Window, ...]) -> Window | None:
    # Pick one window without optimizing for the desired answer. A short suffix
    # must not overturn an equally eligible longer series with greater support.
    return max(
        (w for w in windows if w.cadence is not None and not w.warnings),
        key=lambda w: (w.event_count, w.reply_count, -w.seconds),
        default=None,
    )


def _describe(
    stream: Stream,
    data: Collection,
    minimum: int,
    source: tuple[str, ...],
    empty_windows: dict[tuple[str, ...], tuple[Window, ...]],
) -> Series:
    reasons = tuple(sorted((*source, *stream.warnings)))
    if stream.outbound or stream.inbound:
        windows = _measure(stream, data, minimum, reasons)
        best = _best(windows)
    else:
        # Time bounds and minimum are fixed within this collection. Share only
        # immutable empty cuts, not stream counts, keys or nonempty support.
        if reasons not in empty_windows:
            empty_windows[reasons] = _measure(stream, data, minimum, reasons)
        windows, best = empty_windows[reasons], None
    return Series(stream.key, stream.observed_count, stream.retained_count, windows, best, reasons)


def analyze_beacons(
    context: AnalysisContext,
    *,
    allowlist: Sequence[AllowlistEntry],
    as_of: datetime,
    source_incomplete: bool | None = None,
    clock_uncertain: bool = False,
) -> BeaconFeatures:
    """Require explicit capture completeness and clock provenance to grade a series."""
    source: tuple[str, ...] = ()
    if source_incomplete is not False:
        source = ("SOURCE_PARTIAL" if source_incomplete is True else "SOURCE_UNVERIFIED",)
    if clock_uncertain is not False:
        source = (*source, "CLOCK_UNCERTAIN")
    minimum = context.parameters.get("periodicity_min_samples", 5)
    if type(minimum) is not int or not 3 <= minimum <= 100_000:
        return BeaconFeatures((), ("INVALID_SAMPLE_MINIMUM",))
    data = collect_streams(context, allowlist=allowlist, as_of=as_of)
    empty_windows: dict[tuple[str, ...], tuple[Window, ...]] = {}
    streams = tuple(_describe(s, data, minimum, source, empty_windows) for s in data.streams)
    warnings = set(data.warnings).union(source)
    if any(series.best and series.best.cadence for series in streams):
        warnings.add("BENIGN_POLLING_POSSIBLE")
    if not streams and not data.warnings:
        warnings.add("NO_QUALIFIED_STREAMS")
    return BeaconFeatures(streams, tuple(sorted(warnings)))
