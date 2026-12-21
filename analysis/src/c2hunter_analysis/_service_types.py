"""Private transient facts. The controller, not these values, establishes authority."""

from dataclasses import dataclass

VERSION = "service-history-v1"
AMBIGUOUS_HTTP_PAYLOAD = "AMBIGUOUS_HTTP_PAYLOAD"


@dataclass(frozen=True, slots=True, order=True, repr=False)
class Key:
    sensor: str
    host: str
    epoch: str
    protocol: str
    port: int
    domain: str


@dataclass(frozen=True, slots=True, repr=False)
class Lease:
    host: str
    peer: str
    domain: str
    at_us: int
    until_us: int
    resolver: str | None = None
    ttl_seconds: int | None = None


@dataclass(frozen=True, slots=True, repr=False)
class CaptureFacts:
    leases: tuple[Lease, ...] = ()
    ambiguous_http_ordinals: frozenset[int] = frozenset()


@dataclass(frozen=True, slots=True, repr=False)
class Event:
    at_us: int
    peer: str
    client: int
    outbound: bool
    size: int | None  # None retains a confirmed name, not an attributed payload.
    dns_at_us: int | None = None
    dns_until_us: int | None = None
    dns_resolver: str | None = None
    dns_ttl_seconds: int | None = None


@dataclass(frozen=True, slots=True, repr=False)
class Series:
    key: Key
    events: tuple[Event, ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, repr=False)
class Period:
    start_us: int
    end_us: int
    receipt: str | None
    series: tuple[Series, ...]
    warnings: tuple[str, ...] = ()
