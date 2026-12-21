"""Bounded, passive recognition of the initial outer TLS ClientHello only."""

from .domain_suffix import _domain_key
from .protocol_types import Header

_MAX_STREAM = 16_384
_MAX_OPAQUE = 8_192
_MAX_PROTOCOLS = 32
_SNI = 0
_ALPN = 16
_PADDING = 21
_VERSIONS = 43
_ECH = 0xFE0D
_PROTOCOL_CLASSES = {b"h2": "web2", b"http/1.1": "web1"}
# Vector prefixes count against extension limits. Padding can fill the stream.
_LIMITS = {_SNI: 5 + 253, _ALPN: 2 + _MAX_PROTOCOLS * 256, _PADDING: _MAX_STREAM, _VERSIONS: 256}


class _Cursor:
    """Read a single bounded unit; child vectors cannot borrow a sibling's bytes."""

    __slots__ = ("data", "pos")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def __bool__(self) -> bool:
        return self.pos < len(self.data)

    def take(self, size: int) -> bytes:
        start = self.pos
        if start + size > len(self.data):
            raise ValueError
        self.pos += size
        return self.data[start : self.pos]

    def number(self, width: int) -> int:
        return int.from_bytes(self.take(width), "big")

    def vector(self, width: int, maximum: int = _MAX_STREAM) -> bytes:
        size = self.number(width)
        if size > maximum:
            raise ValueError
        return self.take(size)

    def finish(self) -> None:
        if self:
            raise ValueError


def _client_hello(stream: _Cursor) -> bytes:
    # Even the four-byte handshake header can be split between records.
    message = bytearray()
    for _ in range(16):
        if stream.number(1) != 22 or stream.number(2) not in (0x0301, 0x0302, 0x0303):
            raise ValueError
        fragment = stream.vector(2)
        if not fragment:
            raise ValueError
        message.extend(fragment)
        if message[0] != 1:
            raise ValueError
        if len(message) < 4:
            continue
        size = 4 + int.from_bytes(message[1:4], "big")
        if len(message) > size or size > _MAX_STREAM:
            raise ValueError
        if len(message) == size:
            return bytes(message[4:])
    raise ValueError


def _server_name(value: bytes) -> str:
    extension = _Cursor(value)
    names = _Cursor(extension.vector(2))
    extension.finish()
    if names.number(1) != 0:
        raise ValueError
    raw = names.vector(2, 253)
    names.finish()
    if not raw.isascii() or raw.endswith(b"."):
        raise ValueError
    name = _domain_key(raw.decode("ascii"), policy=False)
    if name is None:
        raise ValueError
    return name


def _protocols(value: bytes) -> tuple[str, ...]:
    extension = _Cursor(value)
    offered = _Cursor(extension.vector(2))
    extension.finish()
    classes: list[str] = []
    while offered:
        token = offered.vector(1)
        if not token or len(classes) >= _MAX_PROTOCOLS:
            raise ValueError
        classes.append(_PROTOCOL_CLASSES.get(token, "other"))
    if not classes:
        raise ValueError
    return tuple(classes)


def _extensions(hello: _Cursor) -> dict[int, bytes]:
    items: dict[int, bytes] = {}
    if hello:
        block = _Cursor(hello.vector(2))
        hello.finish()
        while block:
            kind = block.number(2)
            if kind in items or len(items) >= 128:
                raise ValueError
            items[kind] = block.vector(2, _LIMITS.get(kind, _MAX_OPAQUE))
    return items


def _versions(extensions: dict[int, bytes]) -> tuple[bool, ...]:
    if _VERSIONS not in extensions:
        return ()
    extension = _Cursor(extensions[_VERSIONS])
    versions = _Cursor(extension.vector(1))
    extension.finish()
    offered: set[int] = set()
    while versions:
        offered.add(versions.number(2))
    if not offered.intersection((0x0303, 0x0304)):
        raise ValueError
    return (0x0303 in offered, 0x0304 in offered)


def _shape(
    ciphers: bytes, extensions: dict[int, bytes], offers: tuple[str, ...]
) -> tuple[object, ...]:
    # Counts and a fixed set of presence bits, never ordered identifier lists.
    families = set(ciphers[::2])
    family_flags = tuple(prefix in families for prefix in (0x00, 0x13, 0xC0))
    # Name, groups, signature algorithms, padding, pre-shared key, key share, ECH.
    features = tuple(kind in extensions for kind in (_SNI, 10, 13, _PADDING, 41, 51, _ECH))
    return (
        "tls-v1",
        len(ciphers) // 2,
        family_flags,
        len(extensions),
        features,
        _versions(extensions),
        offers,
    )


def _facts(hello: _Cursor, consumed: int) -> Header:
    if hello.number(2) != 0x0303:
        raise ValueError
    hello.take(32)  # Random
    hello.vector(1, 32)  # Legacy session identifier
    ciphers = hello.vector(2, 512)
    if not ciphers or len(ciphers) % 2 or hello.vector(1) != b"\x00":
        raise ValueError
    extensions = _extensions(hello)
    name = _server_name(extensions[_SNI]) if _SNI in extensions else None
    offers = _protocols(extensions[_ALPN]) if _ALPN in extensions else ()
    # Presence alone, including GREASE, makes the intended name unavailable.
    ech = _ECH in extensions
    if ech:
        name = None
    shape = _shape(ciphers, extensions, offers)
    return Header("TLS", name, shape, consumed, alpn=bool(offers), h2="web2" in offers, ech=ech)


def parse_tls(data: bytes) -> Header | None:
    """Recognize a complete first greeting; never infer a negotiated protocol."""
    if type(data) is not bytes or len(data) > _MAX_STREAM:
        return None
    stream = _Cursor(data)
    try:
        hello = _Cursor(_client_hello(stream))
        return _facts(hello, stream.pos)
    except ValueError:
        return None
