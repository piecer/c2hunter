"""Job-local, retrospective service facts from already admitted baseline inputs.

Qualification sees the full job, including control rows. A service requires a
direct outbound name on a singleton payload. DNS only annotates
these facts; it cannot establish identity or disambiguate reverse traffic.
"""

from bisect import bisect_left
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network

from ._service_types import AMBIGUOUS_HTTP_PAYLOAD, Event, Key, Lease, Period, Series
from .behavior_baseline import (
    BaselineBuildInput,
    BehaviorWindow,
    ProfileKey,
    StreamKey,
    _key_stream,
)
from .behavior_discovery import MAX_STREAMS_PER_PEER
from .domain import AllowlistEntry, AnalysisContext, Flow
from .domain_suffix import _domain_key
from .service_scoring import _OBSERVATION_RULES, _ObservationRules
from .tcp_sessions import qualified_candidate_groups

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_TICK = timedelta(microseconds=1)
_Leases = dict[tuple[str, str, str], set[Lease]]
_Names = dict[str, str | None]
_MAX_LITERALS = 256  # Overflow only costs another parse.
_MAX_ROWS_PER_STREAM = 128
_MAX_SERVICE_KEYS = 128
_MAX_EVENTS_PER_KEY = 128


def _event_order(e: Event) -> tuple[int, str, int, bool, int]:
    return e.at_us, e.peer, e.client, e.outbound, e.size or 0


def _us(value: datetime) -> int:
    return (value - _EPOCH) // _TICK


def _name(raw: str | None) -> str | None:
    domain = _domain_key(raw, policy=False)
    return domain if domain and "." in domain else None


def _normalized(raw: str | None, names: _Names) -> str | None:
    if raw is None:
        return None
    if type(raw) is not str or len(raw) > 255:
        return _name(raw)
    if raw not in names:
        if len(names) >= _MAX_LITERALS:
            return _name(raw)
        names[raw] = _name(raw)
    return names[raw]


def _lease_index(leases: tuple[Lease, ...]) -> _Leases:
    index: _Leases = defaultdict(set)
    names: _Names = {}
    for lease in leases:
        if domain := _normalized(lease.domain, names):
            index[lease.host, lease.peer, domain].add(lease)
    return index


def _corroborate(index: _Leases, key: Key, event: Event) -> Event:
    if not event.outbound:
        return event
    intervals = index.get((key.host, event.peer, key.domain), ())
    matches = [lease for lease in intervals if lease.at_us < event.at_us < lease.until_us]
    if len(matches) != 1:
        return event
    lease = matches[0]
    return replace(
        event,
        dns_at_us=lease.at_us,
        dns_until_us=lease.until_us,
        dns_resolver=lease.resolver,
        dns_ttl_seconds=lease.ttl_seconds,
    )


def _payload(row: Flow) -> int | None:
    if (
        row.bidirectional
        or row.direction.upper() not in ("OUTBOUND", "INBOUND")
        or row.packet_count != 1
        or row.duration_seconds != 0
        or row.payload_length is None
        or not 0 < row.payload_length <= row.total_bytes
    ):
        return None
    return row.payload_length


@dataclass(slots=True)
class _Evidence:
    events: list[Event] = field(default_factory=list)
    warnings: set[str] = field(default_factory=set)

    def add(self, events: list[Event], warnings: set[str]) -> None:
        if len(self.events) + len(events) > _MAX_EVENTS_PER_KEY:
            raise ValueError("SERVICE_LIMIT")
        self.events.extend(events)
        self.warnings.update(warnings)

    def series(self, key: Key, index: _Leases) -> Series:
        ordered = sorted(self.events, key=_event_order)
        events = tuple(_corroborate(index, key, e) for e in ordered)
        return Series(key, events, tuple(sorted(self.warnings)))


def _inside(
    peer: str, networks: tuple[IPv4Network | IPv6Network, ...], cache: dict[str, bool]
) -> bool:
    cacheable = type(peer) is str and len(peer) <= 45
    if cacheable and peer in cache:
        return cache[peer]
    address = ip_address(peer)
    inside = any(address in net for net in networks)
    if cacheable and len(cache) < _MAX_LITERALS:
        cache[peer] = inside
    return inside


def _groups(request: BaselineBuildInput) -> dict[StreamKey, list[Flow]]:
    """Charge each raw baseline stream, both ways and before qualification or policy."""
    epochs = {host.ip: host.epoch for host in request.scope.hosts}
    networks = tuple(ip_network(n) for n in request.scope.internal_networks)
    groups: dict[StreamKey, list[Flow]] = {}
    internal: dict[str, bool] = {}
    counts: Counter[str] = Counter()
    for row in request.flows:
        outbound = row.source_ip in epochs
        host = row.source_ip if outbound else row.destination_ip
        peer = row.destination_ip if outbound else row.source_ip
        if _inside(peer, networks, internal) or host not in epochs:
            continue
        port = row.destination_port if outbound else row.source_port
        stream = StreamKey(host, epochs[host], peer, row.protocol.upper(), port)
        rows = groups.get(stream)
        if rows is None:
            counts[peer] += 1
            if counts[peer] > MAX_STREAMS_PER_PEER:
                raise ValueError("SERVICE_LIMIT")
            groups[stream] = rows = []
        if len(rows) >= _MAX_ROWS_PER_STREAM:
            raise ValueError("SERVICE_LIMIT")
        rows.append(row)
    return groups


def _qualified(
    request: BaselineBuildInput, tcp_parameters: tuple[tuple[str, object], ...]
) -> set[int]:
    context = AnalysisContext(
        "",
        request.event_start,
        request.event_end,
        request.flows,
        (request.actual_sensor_id,),
        request.scope.internal_networks,
        parameters={**dict(tcp_parameters), "c2_policy_version": "service-v1"},
    )
    candidates = qualified_candidate_groups(context)
    return {id(row) for rows in candidates.values() for _, row in rows}


def _tcp_boundary(row: Flow) -> tuple[int, int] | None:
    if row.protocol.upper() != "TCP" or not (
        row.tcp_rst_count
        or row.tcp_syn_count
        or row.tcp_syn_only_count
        or row.tcp_syn_ack_count
        or row.tcp_syn_only_observations
        or any(
            count and flag.strip().lower() in {"fin", "rst", "syn"}
            for flag, count in (row.tcp_flags or {}).items()
        )
    ):
        return None
    # Empty controls still separate connections. For an aggregate, veto
    # the entire possible interval rather than guessing the flag time.
    at = _us(row.timestamp)
    duration = timedelta(seconds=row.duration_seconds) // _TICK
    last_syn = max((t for t, _ in row.tcp_syn_only_observations or ()), default=0)
    return at, at + max(duration, last_syn)


@dataclass(slots=True)
class _Connection:
    """Stage a whole inverse tuple before assigning any of its inbound observations."""

    sends: dict[str, list[Event]] = field(default_factory=dict)
    replies: list[Event] = field(default_factory=list)
    boundaries: list[tuple[int, int]] = field(default_factory=list)
    names: set[str] = field(default_factory=set)
    warnings: set[str] = field(default_factory=set)

    def observe(
        self,
        row: Flow,
        outbound: bool,
        client: int | None,
        peer: str,
        ambiguous_http: bool,
        names: _Names,
    ) -> None:
        if boundary := _tcp_boundary(row):
            self.boundaries.append(boundary)
        domain = _normalized(row.domain, names)
        if domain is not None:
            self.names.add(domain)
        elif row.domain is not None or (outbound and row.payload_length != 0):
            self.warnings.add("NAME_UNAVAILABLE")
        if row.payload_length == 0:
            return
        if outbound and domain is not None:
            self.sends.setdefault(domain, [])
        size = _payload(row)
        if size is None or not client:
            self.warnings.add("PAYLOAD_UNAVAILABLE")
            return
        if ambiguous_http:
            # Keep the qualified first Host, but veto reverse ownership before attach().
            self.warnings.add(AMBIGUOUS_HTTP_PAYLOAD)
            size = None
        event = Event(_us(row.timestamp), peer, client, outbound, size)
        if not outbound:
            self.replies.append(event)
        elif domain is not None:
            self.sends[domain].append(event)

    def _crosses_boundary(self, start: int, end: int) -> bool:
        return any(left <= end and right >= start for left, right in self.boundaries)

    def attach(self, period_warnings: set[str]) -> None:
        if len(self.names) > 1:
            self.warnings.add("AMBIGUOUS_SERVICE")
        if self.warnings or not self.sends:
            if self.replies:
                self.warnings.add("ORPHAN_REPLY")
            return
        (events,) = self.sends.values()
        sends = sorted(e.at_us for e in events)
        if self._crosses_boundary(sends[0], sends[-1]):
            # Burst measurement has only one slot per (peer, client). Keep
            # direct facts, but do not coalesce or time across connections.
            self.warnings.add("AMBIGUOUS_TUPLE")
        for reply in self.replies:
            prior = bisect_left(sends, reply.at_us)
            if not prior:
                self.warnings.add("ORPHAN_REPLY")
            elif self._crosses_boundary(sends[prior - 1], reply.at_us):
                # This orphan belongs to no observed send in its own connection.
                period_warnings.add("ORPHAN_REPLY")
            else:
                events.append(reply)


@dataclass(slots=True)
class _Uncertainty:
    payload: bool = False
    boundaries: list[tuple[int, int]] = field(default_factory=list)


_Incomplete = dict[tuple[StreamKey, int | None], _Uncertainty]


def _incomplete(groups: dict[StreamKey, list[Flow]]) -> _Incomplete:
    """Index possible vetoes before qualification and policy can hide a control."""
    incomplete: _Incomplete = defaultdict(_Uncertainty)
    for stream, rows in groups.items():
        for row in rows:
            outbound = row.source_ip == stream.internal_host_ip
            client = row.source_port if outbound else row.destination_port
            if client and stream.service_port:
                continue
            scope = stream if stream.service_port else replace(stream, service_port=None)
            unknown = incomplete[scope, client or None]
            if row.payload_length != 0:
                unknown.payload = True
            if boundary := _tcp_boundary(row):
                unknown.boundaries.append(boundary)
    return incomplete


def _connections(
    stream: StreamKey,
    rows: list[Flow],
    qualified: set[int],
    ambiguous_http: set[int],
    rules: _ObservationRules,
    incomplete: _Incomplete,
    names: _Names,
) -> list[_Connection]:
    clients: dict[int | None, _Connection] = defaultdict(_Connection)
    for row in rows:
        outbound = row.source_ip == stream.internal_host_ip
        client = row.source_port if outbound else row.destination_port
        connection = clients[client]
        # An internal resolver's outbound answer can carry the question name.
        # Exclude only this local port; the remote port may serve other clients.
        if client == 53:
            connection.warnings.add("COMMON_SERVICES_EXCLUDED")
        elif rules.matches(vars(row)):
            connection.warnings.add("ALLOWLIST_OBSERVATION_EXCLUDED")
        elif id(row) not in qualified:
            connection.warnings.add("UNQUALIFIED")
        else:
            connection.observe(
                row, outbound, client, stream.peer_ip, id(row) in ambiguous_http, names
            )
    portless = replace(stream, service_port=None)
    for client, connection in clients.items():
        if not client:
            continue
        # Missing ports are wildcards only for vetoes, never for ownership.
        for key in ((stream, None), (portless, client), (portless, None)):
            if unknown := incomplete.get(key):
                connection.boundaries.extend(unknown.boundaries)
                if connection.replies and unknown.payload:
                    connection.warnings.add("AMBIGUOUS_TUPLE")
    return list(clients.values())


def _exclusion(
    request: BaselineBuildInput,
    stream: StreamKey,
    addresses: tuple[AllowlistEntry, ...],
) -> str | None:
    if stream.peer_ip in request.trusted_peers:
        return "TRUSTED_PEERS_EXCLUDED"
    if stream.service_port in (53, 123):
        return "COMMON_SERVICES_EXCLUDED"
    if any(rule.matches_metrics(stream.peer_ip, (), request.event_end) for rule in addresses):
        return "ALLOWLIST_PEER_EXCLUDED"
    return None


def _eligible_connections(
    request: BaselineBuildInput,
    windows: tuple[BehaviorWindow, ...],
    entries: tuple[AllowlistEntry, ...],
    tcp_parameters: tuple[tuple[str, object], ...],
    ambiguous_http: set[int],
    warnings: set[str],
) -> Iterator[tuple[ProfileKey, _Connection]]:
    admitted = {_key_stream(w.key): w.key for w in windows}
    groups = _groups(request)
    incomplete = _incomplete(groups)
    # Both policies see the entire job. A more permissive saved policy cannot
    # restore a row excluded by the fixed service-v1 qualification.
    qualified = _qualified(request, ())
    if qualified and tcp_parameters:
        qualified.intersection_update(_qualified(request, tcp_parameters))
    addresses = tuple(e for e in entries if e.type in ("IP", "CIDR"))
    rules = _ObservationRules(tuple(e for e in entries if e.type in _OBSERVATION_RULES))
    names: _Names = {}
    for stream, rows in groups.items():
        if reason := _exclusion(request, stream, addresses):
            warnings.add(reason)
            continue
        profile = admitted.get(stream)
        if not profile or not profile.service_port or profile.protocol not in ("TCP", "UDP"):
            warnings.add("PROFILE_EXCLUDED")
            continue
        for connection in _connections(
            stream, rows, qualified, ambiguous_http, rules, incomplete, names
        ):
            connection.attach(warnings)
            warnings.update(connection.warnings)
            yield profile, connection


def service_period(
    request: BaselineBuildInput,
    *,
    windows: tuple[BehaviorWindow, ...],
    entries: tuple[AllowlistEntry, ...],
    leases: tuple[Lease, ...] = (),
    ambiguous_http_ordinals: frozenset[int] = frozenset(),
    tcp_parameters: tuple[tuple[str, object], ...] = (),
) -> Period:
    """The caller pins the job, its eligible windows, active policy and any DNS evidence."""
    evidence: dict[Key, _Evidence] = defaultdict(_Evidence)
    warnings = {"PRODUCER_COMPLETENESS_UNKNOWN"}
    ambiguous_http = {id(request.flows[i]) for i in ambiguous_http_ordinals}
    for profile, connection in _eligible_connections(
        request, windows, entries, tcp_parameters, ambiguous_http, warnings
    ):
        for domain, events in connection.sends.items():
            key = Key(
                profile.sensor_key,
                profile.internal_host_ip,
                profile.host_epoch,
                profile.protocol,
                profile.service_port,
                domain,
            )
            if key not in evidence and len(evidence) >= _MAX_SERVICE_KEYS:
                raise ValueError("SERVICE_LIMIT")
            evidence[key].add(events, connection.warnings)
    index = _lease_index(leases)
    series = tuple(evidence[k].series(k, index) for k in sorted(evidence) if evidence[k].events)
    # Keep this warning on the affected series, not every service in the job.
    warnings.discard(AMBIGUOUS_HTTP_PAYLOAD)
    return Period(
        _us(request.event_start),
        _us(request.event_end),
        request.source_receipt_id,
        series,
        tuple(sorted(warnings)),
    )
