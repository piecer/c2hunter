"""Private packet views for single-interface, microsecond classic PCAP review.

This is intentionally stricter than general upload parsing. Never accept a partial
transport as evidence, or use a frame's link padding to complete a message.
"""

from __future__ import annotations

import struct
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from . import behavior_discovery as bounds
from . import pcap
from .domain import Flow
from .protocol_observations import MAX_BURSTS, MAX_ROWS
from .protocol_types import Part, Scope

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MAX_BYTES = 1 << 20
_MAX_RECORDS = MAX_ROWS
type _ScopeKey = tuple[str, str, str, str, int]


@dataclass(slots=True, repr=False)
class _Batch:
    first: datetime
    last: datetime
    packet_count: int
    ignored: int = 0
    flows: list[Flow] = field(default_factory=list)
    scopes: list[Scope] = field(default_factory=list)
    parts: list[Part] = field(default_factory=list)


def _endian(content: bytes) -> str:
    if type(content) is not bytes or len(content) > _MAX_BYTES:
        raise ValueError("PROTOCOL_CAPTURE_LIMIT")
    magic = pcap._CLASSIC_MAGIC.get(content[:4])
    if len(content) < 24 or magic is None or magic[1] != 1_000_000:
        raise ValueError("PROTOCOL_CAPTURE_FORMAT")
    endian = magic[0]
    if struct.unpack_from(endian + "I", content, 20)[0] != 1:
        raise ValueError("PROTOCOL_LINK_TYPE")
    return endian


def _times(content: bytes) -> list[int]:
    endian = _endian(content)
    stamps: list[int] = []
    offset = 24
    while offset < len(content):
        if len(stamps) >= _MAX_RECORDS:
            raise ValueError("PROTOCOL_PACKET_LIMIT")
        if len(content) - offset < 16:
            raise ValueError("PROTOCOL_SHORT_HEADER")
        seconds, fraction, size, original = struct.unpack_from(endian + "IIII", content, offset)
        stamp = seconds * 1_000_000 + fraction
        if fraction >= 1_000_000 or (stamps and stamp < stamps[-1]):
            raise ValueError("PROTOCOL_CAPTURE_TIME")
        offset += 16 + size
        if size != original or offset > len(content) or size < 14:
            raise ValueError("PROTOCOL_INCOMPLETE_FRAME")
        stamps.append(stamp)
    if not stamps:
        raise ValueError("PROTOCOL_EMPTY_CAPTURE")
    return stamps


def _packets(content: bytes, times: list[int]) -> Iterator[tuple[pcap._CapturedPacket, int]]:
    # The shared reader checks snaplen and version; use original integer times
    # for ordering, windows and lag, independent of its datetime conversion.
    try:
        yield from zip(pcap._iter_classic_pcap(content, _MAX_RECORDS), times, strict=True)
    except pcap.PcapParseError:
        raise ValueError("PROTOCOL_CAPTURE_FORMAT") from None


def _decode(packet: pcap._CapturedPacket) -> dict[str, Any] | None:
    if packet.data[12:14] in (b"\x81\x00", b"\x88\xa8", b"\x91\x00"):
        raise ValueError("PROTOCOL_LINK_TYPE")
    network = pcap._network_packet(packet.data, packet.link_type)
    if network is None:
        return None
    version, ip = network
    if version == 4:
        row = pcap._decode_ipv4(ip)
    else:
        if len(ip) < 40 or ip[6] in (0, 43, 44, 50, 51, 60):
            raise ValueError("PROTOCOL_UNSUPPORTED_IPV6")
        row = pcap._decode_ipv6(ip)
    if row is None or not pcap._complete_transport(packet, row, row["payload"]):
        raise ValueError("PROTOCOL_INCOMPLETE_TRANSPORT")
    if row["protocol"] not in ("TCP", "UDP"):
        return None
    if not row["source_port"] or not row["destination_port"]:
        raise ValueError("PROTOCOL_INVALID_ENDPOINT")
    return row


def _flow(
    sensor: str, at: datetime, size: int, row: dict[str, Any], endpoints: tuple[str, str, str]
) -> Flow:
    # Same packet-level qualification fields as parse_pcap. No new retained
    # payload hashes or inferred application domains are needed by the gate.
    source, destination, direction = endpoints
    tcp = row["protocol"] == "TCP"
    flags = row.get("tcp_flags") or {}
    syn, ack, rst = (flags.get(k, 0) for k in ("syn", "ack", "rst"))
    initial = bool(syn and not ack and not rst)
    attempts = ((0, row["tcp_sequence"]),) if initial else ()
    return Flow(
        sensor,
        at,
        source,
        destination,
        row["source_port"],
        row["destination_port"],
        row["protocol"],
        direction,
        total_bytes=size,
        payload_length=len(row["payload"]) or None,
        tcp_flags=flags if tcp else None,
        tcp_flags_observed=tcp,
        tcp_syn_count=syn,
        tcp_ack_count=ack,
        tcp_rst_count=rst,
        tcp_syn_only_count=int(initial),
        tcp_syn_ack_count=int(bool(syn and ack and not rst)),
        tcp_ack_only_count=int(bool(ack and not syn and not rst)),
        tcp_syn_only_observations=attempts if tcp else None,
    )


@dataclass(slots=True)
class _Budget:
    services: Counter[str] = field(default_factory=Counter)
    records: dict[_ScopeKey, tuple[Scope, int]] = field(default_factory=dict)
    connections: set[tuple[Scope, int]] = field(default_factory=set)
    syns: int = 0

    def charge(self, identity: _ScopeKey, part: Part) -> Scope:
        existing = self.records.get(identity)
        if existing is None:
            scope, count = Scope(*identity), 0
            if scope.peer not in self.services and len(self.services) >= bounds.MAX_PEERS:
                raise ValueError("PROTOCOL_PEER_LIMIT")
            if (
                self.services[scope.peer] >= bounds.MAX_STREAMS_PER_PEER
                or len(self.records) >= bounds.MAX_JOB_STREAMS
            ):
                raise ValueError("PROTOCOL_SERVICE_LIMIT")
            self.services[scope.peer] += 1
        else:
            scope, count = existing
        if count >= MAX_BURSTS:
            raise ValueError("PROTOCOL_STREAM_LIMIT")
        self.records[identity] = scope, count + 1
        if scope.transport == "TCP":
            key = scope, part.client
            if key not in self.connections and len(self.connections) >= 1024:
                raise ValueError("PROTOCOL_CONNECTION_LIMIT")
            self.connections.add(key)
            self.syns += int(part.syn and not part.ack and not part.rst)
            if self.syns > bounds.MAX_SYN_OBSERVATIONS:
                raise ValueError("PROTOCOL_SYN_LIMIT")
        return scope


def _part(flow: Flow, row: dict[str, Any], ordinal: int, stamp: int) -> tuple[_ScopeKey, Part]:
    outbound = flow.direction == "OUTBOUND"
    host, peer = flow.source_ip, flow.destination_ip
    client, service = row["source_port"], row["destination_port"]
    if not outbound:
        host, peer = peer, host
        client, service = service, client
    flags = flow.tcp_flags or {}
    part = Part(
        ordinal,
        stamp,
        outbound,
        client,
        row["payload"],
        row["tcp_sequence"] or 0,
        syn=bool(flow.tcp_syn_count),
        ack=bool(flow.tcp_ack_count),
        fin=bool(flags.get("fin")),
        rst=bool(flow.tcp_rst_count),
    )
    return (flow.sensor_id, host, peer, flow.protocol, service), part


def _endpoints(
    pair: tuple[object, object],
    internal: tuple[pcap.Network, ...],
    directions: dict[tuple[object, object], tuple[str, str, str]],
) -> tuple[str, str, str]:
    endpoints = directions.get(pair)
    if endpoints is None:
        src, dst = str(pair[0]), str(pair[1])
        endpoints = src, dst, pcap._direction(src, dst, internal)
        directions[pair] = endpoints
    return endpoints


def read_capture(content: bytes, *, sensor: str, networks: tuple[str, ...]) -> _Batch:
    """Decode into occurrence-aligned rows. Caller owns the policy and source attestation."""
    times = _times(content)
    internal = pcap._networks(networks)
    # Direction depends only on the ordered pair and this capture's fixed networks.
    # At most one entry per record; each in-scope packet still gets its own Flow.
    directions: dict[tuple[object, object], tuple[str, str, str]] = {}
    budget = _Budget()
    batch = _Batch(
        _EPOCH + timedelta(microseconds=times[0]),
        _EPOCH + timedelta(microseconds=times[-1]),
        len(times),
    )
    for packet, stamp in _packets(content, times):
        row = _decode(packet)
        if row is None:
            batch.ignored += 1
            continue
        endpoints = _endpoints((row["source_ip"], row["destination_ip"]), internal, directions)
        if endpoints[2] == "UNKNOWN":
            batch.ignored += 1
            continue
        at = _EPOCH + timedelta(microseconds=stamp)
        flow = _flow(sensor, at, len(packet.data), row, endpoints)
        identity, part = _part(flow, row, packet.packet_index, stamp)
        scope = budget.charge(identity, part)
        batch.flows.append(flow)
        batch.scopes.append(scope)
        batch.parts.append(part)
    return batch
