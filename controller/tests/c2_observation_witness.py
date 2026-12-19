"""Benign, offline shared packet corpus. No recorded traffic or network I/O."""

import hashlib
import os
import struct
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
START_SECOND = 1_797_577_201  # 2026-12-18 07:00:01 UTC
HTTP = b"GET /private-sentinel HTTP/1.1\r\nHost: example.test\r\n\r\n"


def _checksum(raw):
    raw += b"\0" * (len(raw) % 2)
    total = sum(n for (n,) in struct.iter_unpack("!H", raw))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return struct.pack("!H", total ^ 65535)


def _frame(port, payload, *, client=41000, reverse=False, udp=False, flags=0x10, seq=1):
    src, dst = b"\x0a\0\0\x01", b"\xcb\x00\x71\x01"
    if reverse:
        src, dst = dst, src
        client, port = port, client
    protocol = 17 if udp else 6
    if udp:
        segment = struct.pack("!HHHH", client, port, len(payload) + 8, 0) + payload
    else:
        segment = struct.pack("!HHIIBBHHH", client, port, seq, 1, 80, flags, 4096, 0, 0) + payload
        pseudo = src + dst + struct.pack("!BBH", 0, protocol, len(segment))
        segment = segment[:16] + _checksum(pseudo + segment) + segment[18:]
    ip = struct.pack("!BBHHHBBH", 69, 0, 20 + len(segment), 7, 0, 64, protocol, 0) + src + dst
    ip = ip[:10] + _checksum(ip) + ip[12:]
    return bytes.fromhex("0200000000020200000000010800") + ip + segment


def _hello(server):
    body = b"\x03\x03" + bytes(range(32)) + b"\0"
    body += b"\x00\x2f\0" if server else b"\x00\x02\x00\x2f\x01\0"
    message = bytes([2 if server else 1]) + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(message)) + message


def samples():
    """One directional record per packet, then one longer connection."""
    for index, reply in enumerate((False, True)):
        dns = struct.pack("!6H", 9, 0x8183 if reply else 0x0100, 1, 0, 0, 0)
        dns += b"\x07example\x04test\0\0\x1c\0\x01"
        yield index, _frame(53, dns, udp=True, reverse=reply), 0
    yield 2, _frame(80, HTTP), 0
    yield 3, _frame(80, b"HTTP/1.1 204 No Content\r\n\r\n", reverse=True), 0
    yield 4, _frame(443, _hello(False)), 0
    yield 5, _frame(443, _hello(True), reverse=True), 0
    yield 6, _frame(8443, b""), 0
    yield 7, _frame(443, _hello(False)[:-1], client=41001), 0
    yield 8, _frame(9000, b"opaque", udp=True), 0
    yield 9, _frame(9001, b"short", udp=True), 4
    yield 10, _frame(8080, b"", flags=2), 0
    yield 1010, _frame(8080, HTTP), 0
    yield 51010, _frame(8080, HTTP), 0  # identical retransmit at the inclusive gap
    yield 90010, _frame(8080, b""), 0  # control traffic does not bridge payload gaps
    yield 101011, _frame(8080, b"xyz", seq=100), 0
    yield 101010, _frame(8080, b"older", seq=103), 0
    yield 201011, _frame(8080, b"later", seq=108), 0


def corpus():
    return capture_bytes(samples())


def _padded_ipv6(port, payload, first_header):
    src = bytes.fromhex("20010db800000000000000000a000001")
    dst = bytes.fromhex("20010db80000000000000000cb007105")
    tcp = struct.pack("!HHIIBBHHH", 40111, port, 1, 1, 80, 16, 1024, 0, 0) + payload
    pseudo = src + dst + struct.pack("!I3xB", len(tcp), 6)
    tcp = tcp[:16] + _checksum(pseudo + tcp) + tcp[18:]
    extension = bytes([6, 0]) + bytes(6)
    ip = struct.pack("!IHBB", 6 << 28, len(extension) + len(tcp), first_header, 64) + src + dst
    # Link-layer trailer is not part of the advertised IPv6 payload or TCP checksum.
    return bytes.fromhex("02000000000202000000000186dd") + ip + extension + tcp + bytes(8)


def padded_ipv6(first_header):
    return capture_bytes(
        [
            (0, _padded_ipv6(80, b"GET / HTTP/1.1\r\n", first_header), 0),
            (1, _padded_ipv6(443, _hello(False), first_header), 0),
            (2, _padded_ipv6(8443, b"", first_header), 0),
        ]
    )


def overlapping_ports():
    return capture_bytes(
        [
            (0, _frame(443, _hello(False), client=80), 0),
            (1, _frame(443, _hello(True), client=80, reverse=True), 0),
            (2, _frame(8443, HTTP, client=8000), 0),
            (3, _frame(8443, b"HTTP/1.1 200 OK\r\n", client=8000, reverse=True), 0),
        ]
    )


def capture_bytes(packets):
    content = bytearray(struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
    for us, frame, missing in packets:
        ns = 123456789 + us * 1000
        content.extend(struct.pack("<IIII", START_SECOND, ns, len(frame), len(frame) + missing))
        content.extend(frame)
    return bytes(content)


def go_body(pcap, origin, mode):
    result = subprocess.run(
        [
            "go",
            "run",
            "-mod=readonly",
            "-buildvcs=false",
            "./testdata/c2-observation",
            origin["capture_id"],
            origin["boot_id"],
            origin["stream_epoch"],
            mode,
        ],
        input=pcap,
        cwd=ROOT / "sensor",
        env={**os.environ, "GOPROXY": "off", "GOTOOLCHAIN": "local", "GOWORK": "off", "TZ": "UTC"},
        check=True,
        stdout=subprocess.PIPE,
        timeout=120,
    )
    digest, body = result.stdout.split(b"\n", 1)
    assert digest.decode("ascii") == hashlib.sha256(body).hexdigest()
    return body
