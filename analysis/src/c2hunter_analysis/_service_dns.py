"""Transient same-capture DNS corroboration for reviewed service history only."""

from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import replace
from hashlib import sha256
from ipaddress import ip_address
from struct import unpack_from

from ._dns_message import _MAX_ANSWERS, AAAA, NXDOMAIN, A, Message, parse_message
from ._protocol_connections import _MAX_DELAY_US, first_message
from ._protocol_http import parse_http
from ._service_types import CaptureFacts, Lease
from .behavior_baseline import BaselineBuildInput
from .domain import Flow
from .domain_suffix import _domain_key
from .pcap import _application_domain
from .protocol_capture import _Batch, read_capture
from .protocol_observations import MAX_ROWS
from .protocol_types import Part, Scope

_MISMATCH = "SERVICE_DNS_MISMATCH"
type _Transaction = tuple[Scope, int, int, str, int]
type _Event = tuple[Part, Message]
type _History = dict[tuple[str, str, int], dict[int, tuple[str, Part, Message] | None]]


def _identity(row: Flow) -> tuple[object, ...]:
    return (
        row.sensor_id,
        row.timestamp,
        row.source_ip,
        row.destination_ip,
        row.source_port,
        row.destination_port,
        row.protocol,
        row.direction,
        row.packet_count,
        row.total_bytes,
        row.duration_seconds,
        row.bidirectional,
        row.payload_length,
        row.tcp_flags,
        row.tcp_flags_observed,
        row.tcp_syn_count,
        row.tcp_ack_count,
        row.tcp_rst_count,
        row.tcp_syn_only_count,
        row.tcp_syn_ack_count,
        row.tcp_ack_only_count,
        row.tcp_syn_only_observations,
        row.tcp_syn_only_observations_truncated,
    )


def _matches_payload(row: Flow, part: Part) -> bool:
    # Verify optional producer fields, never populate a missing name from this capture.
    if row.domain is not None and row.domain != _application_domain(
        row.protocol, row.source_port, row.destination_port, part.data
    ):
        return False
    digest = sha256(part.data).hexdigest() if part.data else None
    return row.payload_hash in (None, digest) and row.last_payload_hash in (None, digest)


def _capture(data: bytes, request: BaselineBuildInput) -> _Batch:
    scope = request.scope
    sensor = request.actual_sensor_id
    if len(request.flows) > MAX_ROWS:
        raise ValueError("SERVICE_LIMIT")
    if (
        type(data) is not bytes
        or scope.kind != "EVALUATION"
        or (sensor != scope.sensor_key and not request.sensor_alias_asserted)
    ):
        raise ValueError(_MISMATCH)
    try:
        batch = read_capture(data, sensor=sensor, networks=scope.internal_networks)
    except ValueError as error:
        code = "SERVICE_LIMIT" if str(error).endswith("_LIMIT") else _MISMATCH
        raise ValueError(code) from None
    if (
        batch.ignored
        or batch.packet_count != len(request.flows)
        or not request.event_start <= batch.first <= batch.last <= request.event_end
    ):
        raise ValueError(_MISMATCH)
    return batch


def _aligned(data: bytes, request: BaselineBuildInput) -> _Batch:
    batch = _capture(data, request)
    hosts = {host.ip for host in request.scope.hosts}
    for saved, actual, key, part in zip(
        request.flows, batch.flows, batch.scopes, batch.parts, strict=True
    ):
        if (
            key.host not in hosts
            or _identity(saved) != _identity(actual)
            or saved.packet_sizes not in ((), (actual.total_bytes,))
            or not _matches_payload(saved, part)
        ):
            raise ValueError(_MISMATCH)
    return batch


def _charge_answers(batch: _Batch) -> None:
    """Charge each complete ANCOUNT once, before considering resolver roles or validity."""
    remaining = MAX_ROWS
    for scope, part in zip(batch.scopes, batch.parts, strict=True):
        if scope.transport != "UDP" or 53 not in (scope.service, part.client) or len(part.data) < 8:
            continue
        answers = int.from_bytes(part.data[6:8], "big")
        if answers > min(_MAX_ANSWERS, remaining):
            raise ValueError("SERVICE_LIMIT")
        remaining -= answers


def _index(batch: _Batch, excluded: set[str]) -> tuple[_History, dict[str, list[int]]]:
    _charge_answers(batch)
    # Count all occurrences, including duplicate questions outside the lag window.
    groups: dict[_Transaction, list[_Event]] = defaultdict(list)
    blocked: set[tuple[Scope, int, int]] = set()
    opaque: dict[str, list[int]] = defaultdict(list)
    for scope, part in zip(batch.scopes, batch.parts, strict=True):
        if scope.transport != "UDP" or scope.service != 53 or part.client == 53:
            continue
        message = parse_message(part.data, part.outbound)
        if message is None:
            # Never parse around the S06 gate. An opaque datagram may duplicate
            # a transaction; an opaque reply may replace any set on this host.
            if len(part.data) >= 2:
                blocked.add((scope, part.client, int.from_bytes(part.data[:2], "big")))
            if not part.outbound:
                opaque[scope.host].append(part.at_us)
            continue
        key = scope, part.client, message.transaction, message.name, message.kind
        if scope.peer in excluded:
            blocked.add((scope, part.client, message.transaction))
        groups[key].append((part, message))
    return _history(groups, blocked), opaque


def _paired(events: list[_Event]) -> bool:
    if len(events) != 2:
        return False
    (query, _), (reply, _) = events
    return query.outbound and not reply.outbound and 0 < reply.at_us - query.at_us <= 10_000_000


def _history(
    groups: dict[_Transaction, list[_Event]], blocked: set[tuple[Scope, int, int]]
) -> _History:
    # A response can retire earlier observations even when it cannot support a
    # new lease. Key by host/name/type across resolvers, not by transaction.
    history: _History = defaultdict(dict)
    for (scope, client, transaction, name, kind), events in groups.items():
        paired = (scope, client, transaction) not in blocked and _paired(events)
        for part, message in events:
            if part.outbound:
                continue
            for family in (A, AAAA) if message.rcode == NXDOMAIN else (kind,):
                updates = history[scope.host, name, family]
                unique = paired and part.at_us not in updates
                updates[part.at_us] = (scope.peer, part, message) if unique else None
    return history


def _addresses(part: Part, message: Message) -> dict[str, int]:
    """Read RDATA only after parse_message validated every direct IN answer."""
    name = message.name
    if message.kind not in (A, AAAA) or "." not in name or _domain_key(name, policy=False) != name:
        return {}
    # S06 admits only an uncompressed ASCII question. A full owner repeats
    # those same labels (same wire length), or points exactly to the question.
    width = len(name) + 2
    offset = 12 + width + 4
    addresses: dict[str, int] = {}
    for ttl in message.ttls:
        offset += 2 if part.data.startswith(b"\xc0\x0c", offset) else width
        kind, family, seconds, size = unpack_from("!HHIH", part.data, offset)
        if (kind, family, seconds) != (message.kind, 1, ttl):
            raise ValueError(_MISMATCH)
        offset += 10
        peer = str(ip_address(part.data[offset : offset + size]))
        offset += size
        if peer in addresses or not 0 < ttl < 1 << 31:
            return {}
        addresses[peer] = ttl
    return addresses


def _leases(batch: _Batch, excluded: set[str]) -> tuple[Lease, ...]:
    history, opaque = _index(batch, excluded)
    counts: Counter[tuple[str, str]] = Counter()
    leases = []
    for (host, name, _), updates in history.items():
        stops = opaque.get(host, [])
        cutoff = None
        for at in sorted(updates, reverse=True):
            event = updates[at]
            i = bisect_left(stops, at)
            if i < len(stops) and (cutoff is None or stops[i] < cutoff):
                cutoff = stops[i]
            if event is not None and cutoff != at:
                resolver, part, message = event
                addresses = _addresses(part, message)
                counts[host, name] += len(addresses)
                if counts[host, name] > 128:
                    raise ValueError("SERVICE_LIMIT")
                for peer, ttl in addresses.items():
                    if peer in excluded:
                        continue
                    end = at + ttl * 1_000_000
                    until = min(end, cutoff) if cutoff is not None else end
                    leases.append(Lease(host, peer, name, at, until, resolver, ttl))
            cutoff = at
    return tuple(sorted(leases, key=lambda r: (r.at_us, r.host, r.domain, r.peer)))


def resolutions(data: bytes, request: BaselineBuildInput) -> tuple[Lease, ...]:
    """Return open intervals for use only with this job's independently named sends."""
    return _leases(_aligned(data, request), set(request.trusted_peers))


def _first_lifetime(parts: list[Part]) -> list[Part]:
    # A later reopen must neither invalidate an earlier send nor lend it a header.
    previous = parts[0].at_us
    for i, part in enumerate(parts):
        if part.fin or part.rst or part.at_us - previous > _MAX_DELAY_US:
            return parts[:i]
        previous = part.at_us
    return parts


def _owns_http_payload(data: bytes, consumed: int) -> bool:
    """S06 validated the first header. Account for its suffix without inspecting it."""
    length = None
    for field in data[: consumed - 4].split(b"\r\n")[1:]:
        key, _, value = field.partition(b":")
        name = key.lower()
        if name == b"transfer-encoding":
            return False
        if name == b"content-length":
            digits = value.strip(b" \t")
            # Five decimal digits suffice for the entire bounded S06 prefix.
            if length is not None or len(digits) > 5 or not digits.isdigit():
                return False
            length = int(digits)
    return len(data) - consumed == (length if length is not None else 0)


def _confirmed_names(batch: _Batch, rows: tuple[Flow, ...]) -> tuple[set[int], frozenset[int]]:
    connections: dict[tuple[Scope, int], list[Part]] = defaultdict(list)
    for scope, part in zip(batch.scopes, batch.parts, strict=True):
        if (
            scope.transport == "TCP"
            and scope.service in (80, 8000, 8080, 8888)
            and part.client != 53
        ):
            connections[scope, part.client].append(part)
    confirmed = set()
    ambiguous = set()
    for parts in connections.values():
        sample, _ = first_message(_first_lifetime(parts), parse_http)
        if sample is None or sample.header.name is None:
            continue
        # S06 can assemble a header; here even its final CRLF must be on the
        # initial packet. Alignment rules out ignored or missing ordinals.
        i = sample.ordinal
        data = batch.parts[i].data
        if sample.header.consumed > len(data):
            continue
        if sample.header.name == _domain_key(rows[i].domain, policy=False):
            confirmed.add(i)
            if not _owns_http_payload(data, sample.header.consumed):
                ambiguous.add(i)
    return confirmed, frozenset(ambiguous)


def _observed_row(row: Flow, part: Part, confirmed: set[int]) -> Flow:
    if not part.data:
        return replace(row, payload_length=0)
    # Inbound labels remain negative evidence for conflict and policy checks.
    if part.outbound and row.domain is not None and part.ordinal not in confirmed:
        return replace(row, domain=None)
    return row


def capture_observations(
    data: bytes, request: BaselineBuildInput
) -> tuple[BaselineBuildInput, CaptureFacts]:
    """Qualify saved names and empty segments only after proving exact capture alignment."""
    batch = _aligned(data, request)
    leases = _leases(batch, set(request.trusted_peers))
    confirmed, ambiguous = _confirmed_names(batch, request.flows)
    rows = tuple(
        _observed_row(row, part, confirmed)
        for row, part in zip(request.flows, batch.parts, strict=True)
    )
    return replace(request, flows=rows), CaptureFacts(leases, ambiguous)
