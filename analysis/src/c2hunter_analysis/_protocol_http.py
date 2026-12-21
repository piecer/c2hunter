"""Recognize one bounded HTTP/1.1 request header, without reading its body."""

import re

from .c2_packet_observation import _METHODS
from .domain_suffix import _domain_key
from .protocol_types import Header

_FIELD = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):([\t -~]*)")
# Origin form only: pchar, slash, query delimiters and complete percent escapes.
_TARGET = re.compile(rb"/[!$%&'()*+,./:;=?@_~0-9A-Za-z-]*")
_BAD_ESCAPE = re.compile(rb"%(?![0-9A-Fa-f]{2})")


def _host(value: bytes) -> str | None:
    host, sep, port = value.partition(b":")
    if sep and not (1 <= len(port) <= 5 and port.isdigit() and 1 <= int(port) <= 65535):
        return None
    if not host.isascii() or len(host) > 254:
        return None
    return _domain_key(host.decode("ascii"), policy=False)


def _agent(value: bytes) -> str:
    # These are declared product families, not verified client identities.
    product = value.partition(b"/")[0].lower()
    if product == b"mozilla":
        return "browser"
    if product in (b"curl", b"wget"):
        return "tool"
    return "product"


def _fields(lines: list[bytes]) -> tuple[str, str] | None:
    host = None
    category = "absent"
    for line in lines:
        match = _FIELD.fullmatch(line)
        if match is None:
            return None
        key = match[1].lower()
        if key == b"host":
            if host is not None:
                return None
            host = _host(match[2].strip(b" \t"))
            if host is None:
                return None
        elif key == b"user-agent":
            value = match[2].strip(b" \t")
            if category != "absent" or not value:
                return None
            category = _agent(value)
    return (host, category) if host is not None else None


def _segment(value: bytes) -> str:
    if not value:
        return "empty"
    if value.isdigit():
        return "decimal"
    if value.isalpha():
        return "word"
    if value.isalnum():
        return "mixed"
    if b"." in value:
        return "dotted"
    return "other"


def parse_http(data: bytes) -> Header | None:
    """Return transient comparison facts only for the initial complete header."""
    if type(data) is not bytes or len(data) > 16_384:
        return None
    end = data.find(b"\r\n\r\n")
    if end < 0:
        return None
    request, *fields = data[:end].split(b"\r\n")
    parts = request.split(b" ", 2)
    if len(parts) != 3 or parts[0] not in _METHODS or parts[2] != b"HTTP/1.1":
        return None
    method, target, _ = parts
    if not _TARGET.fullmatch(target) or _BAD_ESCAPE.search(target):
        return None
    facts = _fields(fields)
    if facts is None:
        return None
    host, category = facts
    path = target.partition(b"?")[0]
    # Depth nine means nine or more. Keep just the first eight classes.
    segments = path[1:].split(b"/", 8) if path != b"/" else []
    classes = tuple(_segment(value) for value in segments[:8])
    shape = ("http-v1", method.decode("ascii"), len(segments), classes, category)
    return Header("HTTP", host, shape, end + 4, ua=category != "absent")
