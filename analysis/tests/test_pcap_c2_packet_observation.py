"""Synthetic wire-level tests for the opt-in, packet-local C2 producer."""

from __future__ import annotations

import json
import struct
from typing import Any

import pytest

from c2hunter_analysis.pcap import parse_pcap


def _ip(transport: bytes, protocol: int = 6, *, fragment: int = 0) -> bytes:
    return (
        struct.pack(
            "!BBHHHBBHII",
            0x45,
            0,
            20 + len(transport),
            1,
            fragment,
            64,
            protocol,
            0,
            0x0A000001,
            0xC0000201,
        )
        + transport
    )


def _tcp(payload: bytes, dst: int = 9000, src: int = 50000, *, offset: int = 5) -> bytes:
    return struct.pack("!HHIIBBHHH", src, dst, 1, 0, offset << 4, 0x10, 4096, 0, 0) + payload


def _ipv6(transport: bytes, protocol: int = 6, *, zero_length: bool = False) -> bytes:
    length = 0 if zero_length else len(transport)
    return struct.pack("!IHBB", 6 << 28, length, protocol, 64) + bytes(32) + transport


def _udp(payload: bytes, dst: int = 53, src: int = 50000, *, delta: int = 0) -> bytes:
    return struct.pack("!HHHH", src, dst, len(payload) + 8 + delta, 0) + payload


def _capture(*packets: bytes, omitted: int = 0) -> bytes:
    # DLT_RAW, decreasing timestamps to exercise capture order without aggregation.
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)
    return header + b"".join(
        struct.pack("<IIII", 1_700_000_000 - i, 0, len(packet), len(packet) + omitted) + packet
        for i, packet in enumerate(packets)
    )


def _parse(content: bytes, **options: Any) -> tuple[dict[str, Any], ...]:
    return parse_pcap(
        content,
        sensor_id="offline",
        internal_networks=["10.0.0.0/8"],
        retain_packet_bytes=False,
        **options,
    ).records


def test_opt_in_preserves_legacy_rows_and_counts_independent_packets() -> None:
    data = _ip(_tcp(b"abc"))
    content = _capture(data, _ip(_tcp(b"")), b"", data, _ip(_udp(b""), 17), _ip(b"abc", 1))
    legacy = _parse(content)
    assert len(legacy) == 5 and all("c2_observation" not in row for row in legacy)
    assert _parse(content, retain_c2_observations=False) == legacy
    records = _parse(content, retain_c2_observations=True)
    values = [row.pop("c2_observation") for row in records]
    assert records == legacy
    assert (
        values[0]
        == values[2]
        == (
            '{"v":1,"kind":"PACKET","state":"COMPLETE","payload_packets":1,'
            '"bursts":[[0,0,1,3]],"parser":"UNSUPPORTED","meta":[]}'
        )
    )
    assert (
        values[1]
        == values[3]
        == (
            '{"v":1,"kind":"PACKET","state":"COMPLETE","payload_packets":0,'
            '"bursts":[],"parser":"NONE","meta":[]}'
        )
    )
    assert values[4] == (
        '{"v":1,"kind":"PACKET","state":"UNSUPPORTED","payload_packets":null,'
        '"bursts":[],"parser":"UNSUPPORTED","meta":[]}'
    )
    for value in values:
        delta = json.dumps({"c2_observation": value}, separators=(",", ":"))
        assert value.isascii() and len(delta) - 1 <= len(value) + 64 <= 4096


@pytest.mark.parametrize(
    "packet",
    [
        _ip(_tcp(b"abc"), fragment=0x2000),
        _ip(_tcp(b"abc"), fragment=1),
        _ip(_udp(b"abc"), 17, fragment=0x2000),
        _ipv6(b"\x06" + bytes(7) + _tcp(b"abc"), 44),
        _ipv6(b"\x06\x00\x00\x01" + bytes(4) + _tcp(b"abc"), 44),
        _ipv6(b"\x11\x00\x00\x08" + bytes(4) + _udp(b"abc"), 44),
        _ipv6(_tcp(b"abc"), zero_length=True),
        _ip(_tcp(b"abc"))[:-1],
        _ipv6(_udp(b"abc"), 17)[:-1],
        _ip(_tcp(b"abc", offset=4)),
        _ip(_tcp(b"abc", offset=6)),
        _ip(bytes(19)),
        _ip(bytes(7), 17),
        _ip(_udp(b"abc", delta=-4), 17),
        _ip(_udp(b"abc", delta=1), 17),
        _ip(_udp(b"abc", delta=-1), 17),
        _ipv6(b"\x11" + bytes(7) + _udp(b"abc", delta=-3), 60),
    ],
    ids=[
        "v4-first",
        "v4-nonfirst",
        "udp-first",
        "v6-atomic",
        "v6-first",
        "v6-nonfirst",
        "v6-no-length",
        "ip-short",
        "v6-short",
        "offset-small",
        "offset-large",
        "tcp-short",
        "udp-short",
        "udp-invalid",
        "udp-too-long",
        "udp-too-short",
        "udp-padding-in-ipv6",
    ],
)
def test_incomplete_transport_is_unknown_not_zero_and_legacy_facts_survive(packet: bytes) -> None:
    content = _capture(packet)
    for network_evidence in (False, True):
        legacy = _parse(content, retain_network_evidence=network_evidence)
        rows = _parse(
            content, retain_network_evidence=network_evidence, retain_c2_observations=True
        )
        assert json.loads(rows[0].pop("c2_observation")) == {
            "v": 1,
            "kind": "PACKET",
            "state": "UNSUPPORTED",
            "payload_packets": None,
            "bursts": [],
            "parser": "UNSUPPORTED",
            "meta": [],
        }
        assert rows == legacy


def test_ipv6_option_bounds_do_not_change_network_evidence_or_drops() -> None:
    # Routing and AH are opaque, even when their bytes would not fit as TLVs.
    chain = bytes([51, 0, 1, 255]) + bytes(4) + bytes([60, 1, 1, 255]) + bytes(8)
    chain += (bytes([60, 0, 0, 30, 0, 1, 0, 0]) * 5) + bytes([17, 255]) + bytes(2044)
    packets = [_ipv6(chain + tail + _udp(b""), 43) for tail in (b"\x1e\0", b"\x1e\1", b"\0\1")]
    # Truncating the extension itself still drops the frame before C2 observation.
    data = _capture(*packets, _ipv6(chain, 43))
    legacy = _parse(data, retain_network_evidence=True)
    rows = _parse(data, retain_network_evidence=True, retain_c2_observations=True)
    assert len(rows) == 3 and all(row["packet_evidence_complete"] for row in rows)
    values = [json.loads(row.pop("c2_observation")) for row in rows]
    assert rows == legacy
    assert [(v["state"], v["payload_packets"]) for v in values] == [
        ("COMPLETE", 0),
        ("UNSUPPORTED", None),
        ("UNSUPPORTED", None),
    ]


def test_snaplen_loss_is_unsupported_even_if_ip_and_transport_are_complete() -> None:
    packets = (_ip(_tcp(b"GET / HTTP/1.1\r\n", 80)), _ipv6(_udp(b"abc"), 17))
    complete = _parse(_capture(*packets), retain_c2_observations=True)
    truncated = _parse(_capture(*packets, omitted=1), retain_c2_observations=True)
    assert all(json.loads(row["c2_observation"])["state"] == "COMPLETE" for row in complete)
    assert all(json.loads(row["c2_observation"])["state"] == "UNSUPPORTED" for row in truncated)


def test_valid_transport_ignores_link_padding_and_ip_headers() -> None:
    content = _capture(
        _ip(_udp(b"abc"), 17, fragment=0x4000) + bytes(12),
        _ipv6(b"\x11" + bytes(7) + _udp(b"abc"), 60),
        _ip(_tcp(bytes(4) + b"abc", offset=6)),
    )
    for row in _parse(content, retain_c2_observations=True):
        assert json.loads(row["c2_observation"])["bursts"] == [[0, 0, 1, 3]]


_LIMIT = (
    '{"v":1,"kind":"PACKET","state":"LIMIT","payload_packets":null,'
    '"bursts":[],"parser":"UNSUPPORTED","meta":[]}'
)


def test_budget_is_per_capture_with_a_single_limit_and_unmodified_tail() -> None:
    packet = _ip(_udp(b"opaque", 9000), 17)
    content = _capture(b"", *([packet] * 4098))
    rows = _parse(content, retain_c2_observations=True)
    assert len(rows) == 4098
    first = rows[0]["c2_observation"]
    assert json.loads(first)["state"] == "COMPLETE"
    assert all(row["c2_observation"] == first for row in rows[:4095])
    assert rows[4095]["c2_observation"] == _LIMIT
    assert all("c2_observation" not in row for row in rows[4096:])
    assert sum(len(r["c2_observation"]) + 64 for r in rows[:4096]) <= 1_048_576
    assert _parse(_capture(packet), retain_c2_observations=True)[0]["c2_observation"] == first


def test_byte_credits_include_framing_and_reserve_exact_limit_space() -> None:
    from c2hunter_analysis.c2_packet_observation import PacketObservationBudget

    packet = _ip(_tcp(b"abc"))
    capture = _capture(packet)
    value = _parse(capture, retain_c2_observations=True)[0]["c2_observation"]
    exact = len(value) + 64 + len(_LIMIT) + 64
    for credit, expected in (
        (exact, [value, _LIMIT, None]),
        (exact - 1, [_LIMIT, None, None]),
        (len(_LIMIT) + 63, [None, None, None]),
    ):
        budget = PacketObservationBudget(remaining_bytes=credit)
        rows = _parse(_capture(packet, packet, packet))
        for row in rows:
            budget.attach(row, b"abc", complete=True)
        assert [row.get("c2_observation") for row in rows] == expected
        assert budget.remaining_bytes == credit - sum(len(v) + 64 for v in expected if v)


def _check_metadata(
    packet: bytes, payload: bytes, parser: str, meta: tuple[str, int, int] | tuple[()] = ()
) -> None:
    content = _capture(packet)
    (row,) = _parse(content, retain_c2_observations=True)
    value = row.pop("c2_observation")
    assert row == _parse(content)[0]
    assert value == json.dumps(
        {
            "v": 1,
            "kind": "PACKET",
            "state": "COMPLETE",
            "payload_packets": 1,
            "bursts": [[0, 0, 1, len(payload)]],
            "parser": parser,
            "meta": meta,
        },
        separators=(",", ":"),
    )
    assert len(json.dumps({"c2_observation": value})) <= len(value) + 64 <= 4096


def _dns(
    name: bytes = b"\x04test\x00",
    *,
    flags: int = 0x0100,
    count: int = 1,
    qtype: int = 1,
    qclass: int = 1,
) -> bytes:
    return struct.pack("!6H", 0, flags, count, 0, 0, 0) + name + struct.pack("!HH", qtype, qclass)


def test_dns_retains_only_header_codes_and_accepts_exact_limits() -> None:
    name = (b"\x3f" + b"a" * 63) * 3 + b"\x3d" + b"b" * 61 + b"\0"
    query = _dns(name, qtype=65535)
    response = _dns(flags=0x818F, qtype=28).ljust(16384, b"x")
    root = _dns(b"\0")
    _check_metadata(_ip(_udp(query), 17), query, "HEADER", ("DNS_QUERY", 65535, 0))
    _check_metadata(
        _ipv6(_udp(response, 50000, 53), 17), response, "HEADER", ("DNS_RESPONSE", 28, 15)
    )
    _check_metadata(_ip(_udp(root), 17), root, "HEADER", ("DNS_QUERY", 1, 0))
    _check_metadata(_ip(_tcp(query, 53)), query, "UNSUPPORTED")
    _check_metadata(_ip(_udp(query, 5353), 17), query, "UNSUPPORTED")


def test_dns_malformed_question_or_unavailable_bytes_abstains() -> None:
    oversized_name = (b"\x3f" + b"a" * 63) * 3 + b"\x3e" + b"b" * 62 + b"\0"
    valid = _dns()
    for payload in [
        *(valid[:i] for i in range(1, len(valid))),
        _dns(flags=0x0800),
        _dns(flags=0x8200),
        _dns(flags=1),
        _dns(count=0),
        _dns(count=2),
        _dns(b"\xc0\x0c"),
        _dns(b"\x02ab\xc0\x0c"),
        _dns(b"\x05a"),
        _dns(b"\x40" + bytes(65)),
        _dns(oversized_name),
        _dns(qtype=0),
        _dns(qclass=2),
        valid.ljust(16385, b"x"),
    ]:
        _check_metadata(_ip(_udp(payload), 17), payload, "INCOMPLETE")


def test_http_only_reports_first_line_method_or_status() -> None:
    methods = (b"GET", b"HEAD", b"POST", b"PUT", b"DELETE", b"OPTIONS", b"PATCH")
    for code, method in enumerate(methods, 1):
        request = method + b" /test?x=~ HTTP/1.1\r\nHost: example.test\r\n\r\n"
        _check_metadata(_ip(_tcp(request, 80)), request, "HEADER", ("HTTP_REQUEST", code, 0))
    for status, reason in [(100, b""), (204, b" No Content"), (599, b"  ~")]:
        response = b"HTTP/1.0 %d" % status + reason + b"\r\n\xff"
        _check_metadata(
            _ipv6(_tcp(response, 50000, 8000)), response, "HEADER", ("HTTP_RESPONSE", status, 0)
        )
    request = b"GET / HTTP/1.0\r\n".ljust(16384)
    _check_metadata(_ip(_tcp(request, 8080)), request, "HEADER", ("HTTP_REQUEST", 1, 0))
    _check_metadata(_ip(_tcp(request, 8888)), request, "UNSUPPORTED")
    _check_metadata(_ip(_udp(request, 80), 17), request, "UNSUPPORTED")


def test_http_requires_exact_tokens_crlf_and_ascii() -> None:
    valid = b"GET / HTTP/1.1\r\n"
    for line in [
        b"get / HTTP/1.1",
        b"TRACE / HTTP/1.1",
        b"GET  HTTP/1.1",
        b"GET  / HTTP/1.1",
        b"GET / a HTTP/1.1",
        b"GET /\t HTTP/1.1",
        b"GET /\xff HTTP/1.1",
        b"GET / HTTP/2.0",
        b"GET / HTTP/1.1 ",
        b"HTTP/1.1 099",
        b"HTTP/1.0 600",
        b"HTTP/1.1  200",
        b"HTTP/1.1 20",
        b"HTTP/1.1 2000",
        b"HTTP/1.1 200OK",
        b"HTTP/1.1 200\tOK",
        b"HTTP/1.1 200 \x7f",
        b"HTTP/1.1 +20",
        b"HTTP/1.1 2a0",
        b"HTTP/1.2 200",
    ]:
        payload = line + b"\r\n" + valid
        _check_metadata(_ip(_tcp(payload, 80)), payload, "INCOMPLETE")
    for payload in [valid[:-1], valid[:-2] + b"\n", valid.ljust(16_385)]:
        _check_metadata(_ip(_tcp(payload, 8080)), payload, "INCOMPLETE")
    rows = _parse(
        _capture(_ip(_tcp(valid[:6], 80)), _ip(_tcp(valid[6:], 80))), retain_c2_observations=True
    )
    assert [json.loads(r["c2_observation"])["parser"] for r in rows] == ["INCOMPLETE"] * 2


def _hello(kind: int = 1, minor: int = 3, *, body_size: int = 34, record_size: int = 38) -> bytes:
    return (
        struct.pack("!BBBHB", 22, 3, minor, record_size, kind)
        + body_size.to_bytes(3, "big")
        + b"\x03\x03"
        + bytes(range(32))
    )


def test_tls_header_requires_one_record_and_reports_record_not_body_minor() -> None:
    for minor in range(5):
        client = _hello(minor=minor)
        server = _hello(kind=2, minor=minor, record_size=40) + b"xx" + client
        _check_metadata(_ip(_tcp(client, 443)), client, "HEADER", ("TLS_CLIENT_HELLO", minor, 0))
        _check_metadata(
            _ipv6(_tcp(server, 50000, 8443)), server, "HEADER", ("TLS_SERVER_HELLO", minor, 0)
        )
    _check_metadata(_ip(_udp(client, 443), 17), client, "UNSUPPORTED")
    _check_metadata(_ip(_tcp(client, 9443)), client, "UNSUPPORTED")
    _check_metadata(
        _ip(_tcp(client.ljust(16384), 443)),
        client.ljust(16384),
        "HEADER",
        ("TLS_CLIENT_HELLO", 4, 0),
    )


def test_tcp_both_service_ports_use_only_matching_first_payload_framing() -> None:
    request = b"GET / HTTP/1.1\r\n"
    hello = _hello()
    _check_metadata(_ip(_tcp(request, 80, 443)), request, "HEADER", ("HTTP_REQUEST", 1, 0))
    _check_metadata(_ip(_tcp(hello, 443, 80)), hello, "HEADER", ("TLS_CLIENT_HELLO", 3, 0))


def test_tls_rejects_every_truncated_prefix_and_invalid_framing() -> None:
    valid = _hello()
    for payload in [
        *(valid[:i] for i in range(1, len(valid))),
        b"\x17" + valid[1:],
        b"\x16\x02" + valid[2:],
        _hello(minor=5),
        _hello(kind=3),
        _hello(body_size=33),
        _hello(body_size=35) + b"x",
        _hello(record_size=37),
        _hello(record_size=39),
        _hello(record_size=0),
        _hello(body_size=0xFFFFFE),
        valid.ljust(16385),
    ]:
        _check_metadata(_ip(_tcp(payload, 443)), payload, "INCOMPLETE")
