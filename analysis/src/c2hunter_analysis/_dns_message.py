"""Strict, whole-datagram DNS subset for offline review; no resolution or RDATA export."""

import struct
from dataclasses import dataclass

from .domain_suffix import valid_domain_suffix

A = 1
TXT = 16
AAAA = 28
NXDOMAIN = 3
_ADDRESS_BYTES = {A: 4, AAAA: 16}
_MAX_ANSWERS = 64


@dataclass(frozen=True, slots=True, repr=False)
class Message:
    transaction: int
    name: str
    kind: int
    rcode: int
    ttls: tuple[int, ...]
    txt_bytes: int | None


def service_parent(name: str) -> str:
    """Only a leading sequence of service labels may precede the ordinary domain."""
    while name.startswith("_"):
        name = name.partition(".")[2]
    return name


def _validate(labels: list[str]) -> str:
    name = ".".join(labels)
    parent = service_parent(name)
    # The policy validator permits a leading dot, so reject a bare '_' before stripping it.
    if "_" in labels or not valid_domain_suffix(parent):
        raise ValueError
    if name != parent:
        # Validate the service syntax but never use the stripped spelling as an identity.
        if not valid_domain_suffix(".".join(label.removeprefix("_") for label in labels)):
            raise ValueError
    elif len(labels) >= 3 and not valid_domain_suffix(name.partition(".")[2]):
        raise ValueError
    return name


def _name(data: bytes, start: int) -> tuple[str, int]:
    offset = start
    labels: list[str] = []
    while offset - start < 255:
        size = data[offset]
        offset += 1
        if not size:
            return _validate(labels), offset
        if size > 63 or b"." in data[offset : offset + size]:
            raise ValueError
        labels.append(data[offset : offset + size].decode("ascii").lower())
        offset += size
    raise ValueError


def _txt_length(data: bytes, offset: int, end: int) -> int:
    if offset >= end or end > len(data):
        raise ValueError
    total = 0
    while offset < end:
        size = data[offset]
        offset += size + 1
        total += size
    if offset != end:
        raise ValueError
    return total


def _answers(
    data: bytes, offset: int, count: int, name: str, kind: int
) -> tuple[tuple[int, ...], int | None]:
    ttls: list[int] = []
    total = 0
    for _ in range(count):
        # Only the exact question pointer; never chase arbitrary pointers.
        if data.startswith(b"\xc0\x0c", offset):
            offset += 2
        else:
            owner, offset = _name(data, offset)
            if owner != name:
                raise ValueError
        rrtype, family, ttl, size = struct.unpack_from("!HHIH", data, offset)
        offset += 10
        if (rrtype, family) != (kind, 1):
            raise ValueError
        if kind == TXT:
            total += _txt_length(data, offset, offset + size)
        elif size != _ADDRESS_BYTES[kind]:
            raise ValueError
        offset += size
        ttls.append(ttl)
    if offset != len(data):
        raise ValueError
    return tuple(ttls), total if kind == TXT and count else None


def _standard(flags: int, outbound: bool, answers: int) -> bool:
    if outbound:
        return not answers and flags & ~0x0130 == 0  # RD, AD and CD only
    if flags & 0xFA40 != 0x8000 or answers > _MAX_ANSWERS:  # QR, no opcode, TC or reserved Z
        return False
    rcode = flags & 0xF
    return rcode == 0 or (rcode == NXDOMAIN and not answers)


def parse_message(data: bytes, outbound: bool) -> Message | None:
    """Require an exact IN question and the expected direction, never a partial decode."""
    try:
        txid, flags, count, answers, authority, extra = struct.unpack_from("!6H", data)
        if count != 1 or authority or extra or not _standard(flags, outbound, answers):
            return None
        name, offset = _name(data, 12)
        kind, family = struct.unpack_from("!HH", data, offset)
        offset += 4
        if kind not in (A, AAAA, TXT) or family != 1:
            return None
        ttls, txt_bytes = _answers(data, offset, answers, name, kind)
        return Message(txid, name, kind, flags & 0xF, ttls, txt_bytes)
    except (ValueError, IndexError, struct.error):
        return None
