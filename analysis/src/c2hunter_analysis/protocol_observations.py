"""Bounded packet/burst facts shared by the controller and the standalone C2 worker.

The inner string is a versioned representation, not free-form metadata. Its bounded
ASCII alphabet, order and exact spelling make encoded overhead predictable. A
COMPLETE sample is local to a flow; it is not a receipt or a unique request count.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from .domain import Flow

VERSION = "c2-observation-v1"
MAX_LENGTH = 4000
MAX_BURSTS = 128
MAX_ROWS = 4096
MAX_CHARGE = 1 << 20
MAX_SAFE = (1 << 53) - 1
_GAP_US = 50_000
_KEYS = ("v", "kind", "state", "payload_packets", "bursts", "parser", "meta")
_ALPHABET = re.compile(r'[A-Za-z0-9_",:{}\[\]]+')
_METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH")
# Role -> transport, service ports, primary code range, max secondary code.
_HEADERS = {
    "DNS_QUERY": ("UDP", (53,), 1, 65535, 0),
    "DNS_RESPONSE": ("UDP", (53,), 1, 65535, 15),
    "HTTP_REQUEST": ("TCP", (80, 8000, 8080), 1, len(_METHODS), 0),
    "HTTP_RESPONSE": ("TCP", (80, 8000, 8080), 100, 599, 0),
    "TLS_CLIENT_HELLO": ("TCP", (443, 8443), 0, 4, 0),
    "TLS_SERVER_HELLO": ("TCP", (443, 8443), 0, 4, 0),
}
_SERVICES = frozenset((rule[0], port) for rule in _HEADERS.values() for port in rule[1])


@dataclass(frozen=True, slots=True)
class Observation:
    kind: str
    state: str
    payload_packets: int | None
    bursts: tuple[tuple[int, int, int, int], ...]
    parser: str
    meta: tuple[str, int, int] | tuple[()]


def _require(valid: bool) -> None:
    if not valid:
        raise ValueError("invalid C2 observation")


def _number(value: object, maximum: int = MAX_SAFE) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError("invalid C2 observation integer")
    return value


def _object(value: object) -> dict[str, Any]:
    if type(value) is not str or len(value) > MAX_LENGTH or not _ALPHABET.fullmatch(value):
        raise ValueError("invalid C2 observation encoding")
    # Only the root, the two arrays and at most 128 burst tuples can be opened.
    # Reject deeply nested input before the JSON decoder, even for malformed strings.
    _require(value.count("{") == 1 and value.count("[") <= MAX_BURSTS + 2)
    try:
        raw = json.loads(value)
    except (ValueError, RecursionError):
        raise ValueError("invalid C2 observation encoding") from None
    if type(raw) is not dict or tuple(raw) != _KEYS:
        raise ValueError("invalid C2 observation fields")
    # Repeated keys (including identical ones) and noncanonical numbers cannot round-trip.
    _require(json.dumps(raw, separators=(",", ":")) == value)
    _require(_number(raw["v"]) == 1)
    return raw


def _bursts(
    value: object, duration_us: int, total_bytes: int
) -> tuple[tuple[int, int, int, int], ...]:
    if type(value) is not list or len(value) > MAX_BURSTS:
        raise ValueError("invalid C2 burst list")
    retained = []
    remaining = total_bytes
    previous = -_GAP_US - 1
    for item in value:
        if type(item) is not list or len(item) != 4:
            raise ValueError("invalid C2 burst")
        start, end, count, size = map(_number, item)
        _require(previous + _GAP_US < start <= end <= duration_us)
        _require(count > 0 and end - start <= (count - 1) * _GAP_US)
        _require(count <= size <= min(remaining, 65535 * count))
        retained.append((start, end, count, size))
        previous = end
        remaining -= size
    return tuple(retained)


def _header(value: object, protocol: str, src: int | None, dst: int | None) -> tuple[str, int, int]:
    if type(value) is not list or len(value) != 3:
        raise ValueError("invalid C2 header")
    role, code, detail = value
    if type(role) is not str or role not in _HEADERS:
        raise ValueError("unknown C2 header role")
    transport, ports, lower, upper, limit = _HEADERS[role]
    _require(protocol == transport and (src in ports or dst in ports))
    primary = _number(code, upper)
    _require(lower <= primary)
    return role, primary, _number(detail, limit)


def _check_header_size(
    meta: tuple[str, int, int], bursts: tuple[tuple[int, int, int, int], ...]
) -> None:
    if not bursts:  # SAMPLED can retain no prefix, so the first length is unknown.
        return
    role, code, _ = meta
    if role == "HTTP_REQUEST":
        minimum = len(_METHODS[code - 1]) + 13  # Space, one target byte, space, version, CRLF.
    elif role == "HTTP_RESPONSE":
        minimum = 14
    elif role in ("DNS_QUERY", "DNS_RESPONSE"):
        minimum = 17
    else:  # Either validated TLS hello.
        minimum = 43
    # Only the first packet was parsed. Each other packet contributes 1..65535 bytes.
    _, _, count, size = bursts[0]
    others = count - 1
    _require(minimum + others <= size <= 16_384 + 65535 * others)


def _check_parser(
    parser: object, count: int, protocol: str, src: int | None, dst: int | None
) -> None:
    if count == 0:
        _require(parser == "NONE")
    elif parser != "HEADER":
        eligible = (protocol, src) in _SERVICES or (protocol, dst) in _SERVICES
        _require(parser == ("INCOMPLETE" if eligible else "UNSUPPORTED"))


def _known(
    data: dict[str, Any], packets: int, retained: int, transport_packets: int | None, protocol: str
) -> int:
    _require(protocol in ("TCP", "UDP"))
    count = _number(data["payload_packets"], packets)
    if transport_packets is not None:
        _require(count == _number(transport_packets))
    if data["state"] == "COMPLETE":
        _require(count == retained)
    else:
        _require(data["state"] == "SAMPLED" and data["kind"] == "AGGREGATE" and retained < count)
    return count


def decode_observation(
    value: object,
    *,
    packet_count: int,
    total_bytes: int,
    duration_seconds: float,
    protocol: str,
    source_port: int | None,
    destination_port: int | None,
    transport_payload_packet_count: int | None = None,
) -> Observation:
    """Validate the detached string against its own parent, not a sibling stream."""
    data = _object(value)
    kind, state, parser = data["kind"], data["state"], data["parser"]
    _require(kind in ("PACKET", "AGGREGATE"))
    _require(_number(packet_count) > 0 and type(protocol) is str)
    _require(type(duration_seconds) in (int, float) and 0 <= duration_seconds <= 31_536_000)
    if kind == "PACKET":
        _require(packet_count == 1 and duration_seconds == 0)
    for port in (source_port, destination_port):
        if port is not None:
            _number(port, 65535)
    bursts = _bursts(data["bursts"], math.ceil(duration_seconds * 1_000_000), _number(total_bytes))
    if state in ("UNSUPPORTED", "LIMIT"):
        _require(data["payload_packets"] is None and not bursts and parser == "UNSUPPORTED")
        count = None
    else:
        retained = sum(item[2] for item in bursts)
        count = _known(data, packet_count, retained, transport_payload_packet_count, protocol)
        _check_parser(parser, count, protocol, source_port, destination_port)
    if parser == "HEADER":
        meta = _header(data["meta"], protocol, source_port, destination_port)
        _check_header_size(meta, bursts)
        return Observation(kind, state, count, bursts, parser, meta)
    _require(data["meta"] == [])
    return Observation(kind, state, count, bursts, parser, ())


_Replay = dict[tuple[object, ...], Observation]
_replay: ContextVar[_Replay | None] = ContextVar("observation_replay", default=None)


@contextmanager
def observation_replay() -> Iterator[None]:
    """Share immutable decodes only during a synchronous, built-in offline replay."""
    memo: _Replay = {}
    token = _replay.set(memo)
    try:
        yield
    finally:
        memo.clear()
        _replay.reset(token)


def record_observation(row: Mapping[str, Any]) -> Observation:
    return _decode_record(row, _replay.get())


def _decode_record(row: Mapping[str, Any], memo: _Replay | None) -> Observation:
    raw = row["c2_observation"]
    packets, size = row.get("packet_count", 1), row.get("total_bytes", 0)
    duration, protocol = row.get("duration_seconds", 0.0), row.get("protocol", "")
    src, dst = row.get("source_port"), row.get("destination_port")
    payload = row.get("transport_payload_packet_count")
    key = None
    if memo is not None:
        key = _replay_key(raw, packets, size, duration, protocol, src, dst, payload)
        if key is not None and (cached := memo.get(key)) is not None:
            return cached
    item = decode_observation(
        raw,
        packet_count=packets,
        total_bytes=size,
        duration_seconds=duration,
        protocol=protocol,
        source_port=src,
        destination_port=dst,
        transport_payload_packet_count=payload,
    )
    if memo is not None and key is not None and len(memo) < 128:
        memo[key] = item
    return item


def _replay_key(
    raw: Any,
    packets: Any,
    size: Any,
    duration: Any,
    protocol: Any,
    src: Any,
    dst: Any,
    payload: Any,
) -> tuple[object, ...] | None:
    # Do not hash oversized or arbitrary objects, or equate 1, 1.0 and True.
    # The occurrence budgets and absolute timestamp checks remain outside the memo.
    if type(raw) is not str or len(raw) > MAX_LENGTH or type(protocol) is not str:
        return None
    if len(protocol) > 16 or type(duration) not in (int, float) or not 0 <= duration <= 31_536_000:
        return None
    for value in (packets, size, src, dst, payload):
        if value is not None and (type(value) is not int or not 0 <= value <= MAX_SAFE):
            return None
    return raw, packets, size, type(duration), duration, protocol, src, dst, payload


@dataclass(slots=True)
class ObservationBudget:
    """Charge observed rows only, before building derived data or retaining anything."""

    rows: int = 0
    charge: int = 0
    payload_packets: int = 0

    def admit(self, row: Mapping[str, Any]) -> Observation:
        raw = row["c2_observation"]
        if type(raw) is not str:
            raise ValueError("invalid C2 observation encoding")
        # 64 covers the member name, separators and escaped quotes of the closed grammar.
        charge = len(raw) + 64
        if self.rows >= MAX_ROWS or self.charge + charge > MAX_CHARGE:
            raise ValueError("C2 observation budget exceeded")
        observation = record_observation(row)
        count = observation.payload_packets or 0
        if self.payload_packets + count > MAX_SAFE:
            raise ValueError("C2 observation count budget exceeded")
        self.rows += 1
        self.charge += charge
        self.payload_packets += count
        return observation


_ROLES = {
    "DNS_QUERY": "dns_queries",
    "DNS_RESPONSE": "dns_responses",
    "HTTP_REQUEST": "http_requests",
    "HTTP_RESPONSE": "http_responses",
    "TLS_CLIENT_HELLO": "tls_clients",
    "TLS_SERVER_HELLO": "tls_servers",
}
_PARSERS = {"HEADER": "headers", "INCOMPLETE": "incomplete", "UNSUPPORTED": "opaque"}
_STATES = {
    "COMPLETE": "complete",
    "SAMPLED": "sampled",
    "UNSUPPORTED": "unsupported",
    "LIMIT": "limited",
}


def _count(summary: dict[str, int], item: Observation) -> None:
    summary[item.kind.lower()] += 1
    summary[_STATES[item.state]] += 1
    summary["bursts"] += len(item.bursts)
    summary["retained_packets"] += sum(burst[2] for burst in item.bursts)
    if item.payload_packets:
        summary[_PARSERS[item.parser]] += 1
        if item.meta:
            summary[_ROLES[item.meta[0]]] += 1


def summarize_records(records: Iterable[Mapping[str, Any]]) -> dict[str, Any] | None:
    """Fold an immutable dataset in order without retaining a decoded event list."""
    counts = dict.fromkeys(
        (
            "packet",
            "aggregate",
            "retained_packets",
            "bursts",
            *_STATES.values(),
            *_PARSERS.values(),
            *_ROLES.values(),
        ),
        0,
    )
    budget = ObservationBudget()
    rows = 0
    for row in records:
        rows += 1
        if not isinstance(row, Mapping):
            raise ValueError("invalid C2 observation record")
        if "c2_observation" in row:
            _count(counts, budget.admit(row))
    if not budget.rows:
        return None
    return {
        "version": VERSION,
        "rows": _number(rows),
        "legacy": rows - budget.rows,
        "payload_packets": budget.payload_packets,
        **counts,
    }


def summarize_observations(flows: Sequence[Flow]) -> dict[str, Any] | None:
    """Report the worker's actual normalized inputs, before any target filtering."""
    # Only touch __dict__ for tagged flows. Materializing it for every legacy
    # packet can cost more memory than the entire observation budget.
    absent: Mapping[str, Any] = {}
    return summarize_records(
        vars(flow) if hasattr(flow, "c2_observation") else absent for flow in flows
    )
