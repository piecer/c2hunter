"""Optional C2 facts from one captured packet, never a reassembled message."""

from __future__ import annotations

import json
import re
import struct
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

_Header = tuple[str, int, int]
_MAX_HEADER_PAYLOAD = 16_384
_METHODS = {b"GET": 1, b"HEAD": 2, b"POST": 3, b"PUT": 4, b"DELETE": 5, b"OPTIONS": 6, b"PATCH": 7}
_REQUEST = re.compile(rb"([A-Z]{3,7}) [!-~]+ HTTP/1\.[01]")
_RESPONSE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [ -~]*)?")


def _dns(payload: bytes) -> _Header | None:
    if len(payload) < 17:
        return None
    flags, questions = struct.unpack_from("!HH", payload, 2)
    response = bool(flags & 0x8000)
    rcode = flags & 15
    if flags & (0x7800 | 0x0200) or questions != 1 or (not response and rcode):
        return None
    # Walk one uncompressed QNAME in place, including its terminating root label.
    offset = 12
    while offset < min(len(payload), 12 + 255):
        size = payload[offset]
        offset += 1
        if size == 0:
            break
        if size > 63:
            return None
        offset += size
    else:
        return None
    if offset + 4 > len(payload):
        return None
    qtype, qclass = struct.unpack_from("!HH", payload, offset)
    if not qtype or qclass != 1:
        return None
    return ("DNS_RESPONSE" if response else "DNS_QUERY", qtype, rcode)


def _http(payload: bytes) -> _Header | None:
    end = payload.find(b"\r\n")
    if end < 0:
        return None
    request = _REQUEST.fullmatch(payload, 0, end)
    if request is not None:
        method = _METHODS.get(request[1])
        return ("HTTP_REQUEST", method, 0) if method is not None else None
    response = _RESPONSE.fullmatch(payload, 0, end)
    if response is not None:
        return ("HTTP_RESPONSE", int(response[1]), 0)
    return None


def _tls(payload: bytes) -> _Header | None:
    # Only first-record and first-handshake framing, not full hello validation.
    if len(payload) < 9:
        return None
    record, major, minor, size, kind = struct.unpack_from("!BBBHB", payload)
    if record != 22 or major != 3 or minor > 4 or kind not in {1, 2}:
        return None
    body = int.from_bytes(payload[6:9], "big")
    if body < 34 or body + 4 > size or size + 5 > len(payload):
        return None
    return ("TLS_CLIENT_HELLO" if kind == 1 else "TLS_SERVER_HELLO", minor, 0)


def _header_parser(
    protocol: str, source: int | None, destination: int | None
) -> Callable[[bytes], _Header | None] | None:
    ports = {source, destination}
    if protocol == "UDP" and 53 in ports:
        return _dns
    if protocol != "TCP":
        return None
    if ports & {80, 8000, 8080}:
        if ports & {443, 8443}:
            # Both ports qualify: the two supported first bytes never overlap.
            return lambda data: _tls(data) if data.startswith(b"\x16") else _http(data)
        return _http
    if ports & {443, 8443}:
        return _tls
    return None


def _encode(state: str, length: int | None, parser: str, meta: _Header | tuple[()] = ()) -> str:
    return json.dumps(
        {
            "v": 1,
            "kind": "PACKET",
            "state": state,
            "payload_packets": int(length > 0) if length is not None else None,
            "bursts": [[0, 0, 1, length]] if length else [],
            "parser": parser,
            "meta": meta,
        },
        separators=(",", ":"),
    )


def _packet_observation(record: dict[str, Any], payload: bytes, *, complete: bool) -> str:
    protocol = record["protocol"]
    if not complete or protocol not in {"TCP", "UDP"}:
        return _encode("UNSUPPORTED", None, "UNSUPPORTED")
    if not payload:
        return _encode("COMPLETE", 0, "NONE")
    parse = _header_parser(protocol, record["source_port"], record["destination_port"])
    if parse is None:
        return _encode("COMPLETE", len(payload), "UNSUPPORTED")
    meta = parse(payload) if len(payload) <= _MAX_HEADER_PAYLOAD else None
    if meta is None:
        return _encode("COMPLETE", len(payload), "INCOMPLETE")
    return _encode("COMPLETE", len(payload), "HEADER", meta)


_FRAMING = 64
_LIMIT = _encode("LIMIT", None, "UNSUPPORTED")
_LIMIT_COST = len(_LIMIT) + _FRAMING


@dataclass(slots=True)
class PacketObservationBudget:
    """One capture, reserving the last credit for an explicit limit marker."""

    remaining_rows: int = 4096
    remaining_bytes: int = 1_048_576

    def attach(self, record: dict[str, Any], payload: bytes, *, complete: bool) -> None:
        if self.remaining_rows <= 0 or self.remaining_bytes < _LIMIT_COST:
            return
        if self.remaining_rows > 1:
            value = _packet_observation(record, payload, complete=complete)
            charge = len(value) + _FRAMING
            if charge + _LIMIT_COST <= self.remaining_bytes:
                self.remaining_rows -= 1
                self.remaining_bytes -= charge
                record["c2_observation"] = value
                return
        self.remaining_rows = 0
        self.remaining_bytes -= _LIMIT_COST
        record["c2_observation"] = _LIMIT
