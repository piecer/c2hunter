"""Value types for passive, offline protocol review, separate from scoring evidence."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass


@dataclass(frozen=True, slots=True, repr=False)
class Part:
    """Private packet view. Retain capture order and qualification through assembly."""

    ordinal: int
    at_us: int
    outbound: bool
    client: int
    data: bytes
    seq: int = 0
    syn: bool = False
    ack: bool = False
    fin: bool = False
    rst: bool = False
    qualified: bool = True


@dataclass(frozen=True, slots=True, repr=False)
class Header:
    """Transient comparison facts; never include the identity or shape in the report."""

    protocol: str
    name: str | None
    shape: tuple[object, ...]
    consumed: int
    ua: bool = False
    alpn: bool = False
    h2: bool = False
    ech: bool = False


@dataclass(frozen=True, slots=True)
class Scope:
    sensor: str
    host: str
    peer: str
    transport: str
    service: int


@dataclass(frozen=True, slots=True, repr=False)
class Policy:
    excluded_name: Callable[[object], bool]
    has_suffixes: bool = False
    tls_incomparable: bool = False
    trusted_dns: bool = False


@dataclass(frozen=True, slots=True)
class Signal:
    """Support refers to an observed pattern, not a malware or infrastructure verdict."""

    protocol: str
    ordinals: tuple[int, ...]
    samples: int
    span_us: int
    supported: bool | None
    metrics: tuple[tuple[str, int | None], ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Group:
    signals: tuple[Signal, ...] = ()
    warnings: tuple[str, ...] = ()
    excluded: int = 0
    unavailable: int = 0


def select_window(times: Sequence[int]) -> slice:
    """Densest inclusive minute, earliest on ties. Never optimize for a positive."""
    if not times:
        raise ValueError("empty protocol window")
    left = start = length = 0
    for index, stamp in enumerate(times):
        if index and stamp < times[index - 1]:
            raise ValueError("unordered protocol window")
        while stamp - times[left] > 60_000_000:
            left += 1
        count = index - left + 1
        if count > length:
            start, length = left, count
    return slice(start, start + length)
