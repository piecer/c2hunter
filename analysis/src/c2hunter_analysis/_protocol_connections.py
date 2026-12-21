"""Transient first-message observations from one bounded, ordered TCP tuple."""

from bisect import bisect_left
from collections.abc import Callable
from dataclasses import dataclass
from itertools import accumulate

from .protocol_types import Header, Part

type Parser = Callable[[bytes], Header | None]
_MAX_BYTES = 16_384
_MASK = 0xFFFFFFFF
_MAX_DELAY_US = 10_000_000


@dataclass(frozen=True, slots=True, repr=False)
class Sample:
    header: Header
    ordinal: int
    at_us: int
    reverse_bytes: int | None = None
    lag_us: int | None = None


def _start_issue(parts: list[Part]) -> str | None:
    syn = parts[0]
    if not syn.outbound or not syn.syn or any((syn.ack, syn.fin, syn.rst, syn.data)):
        return "TCP_START_UNAVAILABLE"
    # Check the entire tuple, including reuse after a seemingly valid exchange.
    for index, part in enumerate(parts[1:], 1):
        if not part.syn:
            continue
        if index != 1 or part.outbound or not part.ack or any((part.fin, part.rst, part.data)):
            return "TCP_AMBIGUOUS_SYN"
    return None


def _client_segments(parts: list[Part]) -> tuple[list[Part], str | None]:
    expected = (parts[0].seq + 1) & _MASK
    acknowledged = False
    size = 0
    segments: list[Part] = []
    for part in parts[1:]:
        if not part.outbound:
            continue
        if part.seq != expected:
            behind = ((part.seq - expected) & _MASK) >= 1 << 31
            return [], "TCP_SEQUENCE_OVERLAP" if behind else "TCP_SEQUENCE_GAP"
        acknowledged |= part.ack
        if not part.data:
            continue
        if not acknowledged:
            return [], "TCP_ACK_UNAVAILABLE"
        size += len(part.data)
        if size > _MAX_BYTES:
            return [], "TCP_ASSEMBLY_LIMIT"
        segments.append(part)
        expected = (expected + len(part.data)) & _MASK
    return segments, None


def _boundary(parts: list[Part]) -> tuple[int, str | None]:
    """Exclusive client prefix end. Only a clean first reverse has no stop reason."""
    previous = parts[0].at_us
    for index, part in enumerate(parts):
        if part.at_us - previous > _MAX_DELAY_US:
            return index, "TCP_IDLE_LIMIT"
        if not part.qualified:
            return index, "TCP_UNQUALIFIED"
        if part.fin or part.rst:
            return index, "TCP_TERMINATED"
        if not part.outbound and part.data:
            return index, None
        previous = part.at_us
    return len(parts), "RESPONSE_UNAVAILABLE"


def _reverse_conflict(parts: list[Part], end: int, *, timely: bool) -> bool:
    """Check the first reverse range until close or idle, without assembling a stream."""
    first = parts[end]
    if parts[1].syn and first.seq != (parts[1].seq + 1) & _MASK:
        return True
    previous = first.at_us
    for part in parts[end + 1 :]:
        if part.fin or part.rst or part.at_us - previous > _MAX_DELAY_US:
            break
        previous = part.at_us
        # Outbound data can still be the body of the first request.
        if part.outbound or not part.data:
            continue
        # An exact repeat of an untimely observation neither pairs nor contradicts it.
        if not timely and part.seq == first.seq and part.data == first.data:
            continue
        distance = (part.seq - first.seq) & _MASK
        if not len(first.data) <= distance < 1 << 31:
            return True
    return False


def _paired_sample(
    header: Header, segments: list[Part], parts: list[Part], end: int
) -> tuple[Sample | None, str | None]:
    # The final collected segment can be later than the end of the first header.
    start = segments[0]
    ends = list(accumulate(len(segment.data) for segment in segments))
    completed = segments[bisect_left(ends, header.consumed)]
    reverse = parts[end]
    lag = reverse.at_us - completed.at_us
    timely = 0 < lag <= _MAX_DELAY_US
    if _reverse_conflict(parts, end, timely=timely):
        return None, "TCP_RESPONSE_CONFLICT"
    if not timely:
        return Sample(header, start.ordinal, start.at_us), "TCP_RESPONSE_TIMING"
    return Sample(header, start.ordinal, start.at_us, len(reverse.data), lag), None


def first_message(parts: list[Part], parse: Parser) -> tuple[Sample | None, str | None]:
    """Return one initial sample and/or a coverage reason, never a second lifetime."""
    if not any(part.data for part in parts):
        return None, None
    issue = _start_issue(parts)
    if issue:
        return None, issue
    end, reason = _boundary(parts)
    if reason == "TCP_UNQUALIFIED":
        return None, reason
    segments, issue = _client_segments(parts[:end])
    if not segments:
        return None, issue or reason or "TCP_HEADER_UNAVAILABLE"
    data = b"".join(segment.data for segment in segments)
    header = parse(data)
    if header is None or not 0 < header.consumed <= len(data):
        if reason in ("TCP_IDLE_LIMIT", "TCP_TERMINATED"):
            return None, reason
        return None, "TCP_HEADER_UNAVAILABLE"
    if reason is not None:
        return Sample(header, segments[0].ordinal, segments[0].at_us), reason
    return _paired_sample(header, segments, parts, end)
