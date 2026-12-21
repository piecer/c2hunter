"""Benign deterministic record envelopes for in-memory protocol review tests only."""

import ssl
import struct
from datetime import UTC, datetime
from ipaddress import ip_address

EPOCH = 1_800_000_000
AS_OF = datetime.fromtimestamp(EPOCH, UTC)
SENSOR = "s1"
HOST = "10.0.0.1"
PEER = "203.0.113.1"
NETWORKS = ("10.0.0.0/8",)


def capture(entries, *, endian="<", precision=0xA1B2C3D4, link=1):
    buf = bytearray(struct.pack(endian + "IHHIIII", precision, 2, 4, 0, 0, 65535, link))
    for at_us, data in entries:
        seconds, fraction = divmod(at_us, 1_000_000)
        buf.extend(struct.pack(endian + "IIII", EPOCH + seconds, fraction, len(data), len(data)))
        buf.extend(data)
    return bytes(buf)


def _checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(word for (word,) in struct.iter_unpack("!H", data))
    while total > 65535:
        total = total % 65536 + total // 65536
    return 65535 - total


def frame(
    data=b"",
    *,
    port=53,
    client=41000,
    host=HOST,
    peer=PEER,
    inbound=False,
    tcp=False,
    seq=101,
    ack=1,
    flags=0x10,
):
    source, destination = (peer, host) if inbound else (host, peer)
    ips = ip_address(source).packed + ip_address(destination).packed
    ports = (port, client) if inbound else (client, port)
    protocol = 6 if tcp else 17
    if tcp:
        header = struct.pack("!HHIIBBHHH", *ports, seq, ack, 80, flags, 4096, 0, 0)
    else:
        header = struct.pack("!HHHH", *ports, len(data) + 8, 0)
    length = len(header) + len(data)
    if len(ips) == 8:
        pseudo = ips + struct.pack("!BBH", 0, protocol, length)
        ip = struct.pack("!BBHHHBBH", 69, 0, length + 20, 7, 0, 64, protocol, 0) + ips
        ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
        kind = 0x0800
    else:
        assert len(ips) == 32
        pseudo = ips + struct.pack("!I3xB", length, protocol)
        ip = struct.pack("!IHBB", 6 << 28, length, protocol, 64) + ips
        kind = 0x86DD
    offset = 16 if tcp else 6
    checksum = _checksum(pseudo + header + data)
    header = header[:offset] + struct.pack("!H", checksum or 65535) + header[offset + 2 :]
    return bytes.fromhex("020000000002020000000001") + struct.pack("!H", kind) + ip + header + data


def client_hello(name="cdn.example.test"):
    # No socket or connection; only the first handshake flight enters this memory BIO.
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.set_alpn_protocols(["h2", "http/1.1"])
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    session = client.wrap_bio(incoming, outgoing, server_hostname=name)
    try:
        session.do_handshake()
    except ssl.SSLWantReadError:
        return outgoing.read()
    raise AssertionError("expected an initial greeting only")


def http_request(path="/release/123/manifest", name="updates.example.test", ua="Updater/1"):
    return f"GET {path} HTTP/1.1\r\nHost: {name}\r\nUser-Agent: {ua}\r\n\r\n".encode("ascii")


def exchange(chunks, *, start=0, client=41001, port=8080, response=b"HTTP/1.1 204 OK\r\n\r\n"):
    def packet(data, seq, ack, flags, inbound=False):
        return frame(
            data, tcp=True, client=client, port=port, seq=seq, ack=ack, flags=flags, inbound=inbound
        )

    yield start, packet(b"", 100, 0, 2)
    yield start + 10, packet(b"", 200, 101, 18, True)
    yield start + 20, packet(b"", 101, 201, 16)
    seq = 101
    for i, chunk in enumerate(chunks):
        yield start + 30 + i, packet(chunk, seq, 201, 24)
        seq += len(chunk)
    if response:
        yield start + 30 + len(chunks) + 500, packet(response, 201, seq, 24, True)


def dns_pair(name, *, start=0, number=1, client=41000, ttl=120, nx=False, txt=b"ok"):
    labels = name.encode("ascii").split(b".")
    question = b"".join(bytes((len(s),)) + s for s in labels) + b"\0\0\x10\0\x01"
    query = struct.pack("!6H", number, 0x0100, 1, 0, 0, 0) + question
    answer = struct.pack("!6H", number, 0x8183 if nx else 0x8180, 1, int(not nx), 0, 0) + question
    if not nx:
        answer += b"\xc0\x0c" + struct.pack("!HHIHB", 16, 1, ttl, len(txt) + 1, len(txt)) + txt
    yield start, frame(query, client=client)
    yield start + 200, frame(answer, client=client, inbound=True)
