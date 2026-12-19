"""Check both offline producers against the same synthetic IPv6 option boundaries."""

import hashlib
import json
import struct
from itertools import product

import c2_observation_witness as witness
import pytest
from c2hunter_analysis.pcap import parse_pcap
from test_c2_observation_parity import ORIGIN

from c2hunter_controller.flow_batch_delivery import decode_delivery_batch

_FIT = bytes([1, 4]) + bytes(4)
_OVERRUN = bytes([1, 5]) + bytes(4)
_MIXED = bytes([0, 30, 0, 1, 0, 0])  # Pad1, two empty TLVs, final Pad1
_CHAINS = {
    "hop-fit": ([(0, _FIT)], True),
    "hop-overrun": ([(0, _OVERRUN)], False),
    "dest-fit": ([(60, _FIT)], True),
    "dest-overrun": ([(60, _OVERRUN)], False),
    "dest-no-length": ([(60, bytes(5) + b"\x1e")], False),
    "chain-fit": ([(0, _MIXED), (60, bytes(8) + _FIT)], True),
    "chain-first-overrun": ([(0, _OVERRUN), (60, _MIXED)], False),
    "chain-last-overrun": ([(0, _MIXED), (60, bytes(8) + _OVERRUN)], False),
}
_DNS = struct.pack("!6H", 9, 0x0100, 1, 0, 0, 0) + b"\0" + struct.pack("!HH", 1, 1)
_MESSAGES = {
    "http": (6, 80, witness.HTTP, ["HTTP_REQUEST", 1, 0]),
    "ack": (6, 80, b"", []),
    "dns": (17, 53, _DNS, ["DNS_QUERY", 1, 0]),
    "empty-udp": (17, 53, b"", []),
}
_CASES = list(product(_CHAINS, _MESSAGES))


def _frame(index, chain, message):
    # Distinct peers make each aggregate exactly one packet, even under the peer cap.
    src = struct.pack("!8H", 0x2001, 0xDB8, 1, 0, 0, 0, 0, index + 1)
    dst = struct.pack("!8H", 0x2001, 0xDB8, 2, 0, 0, 0, 0, 1)
    protocol, port, body, _ = _MESSAGES[message]
    if protocol == 6:
        segment = struct.pack("!HHIIBBHHH", 40111, port, 1, 1, 80, 16, 1024, 0, 0) + body
        offset = 16
    else:
        segment = struct.pack("!HHHH", 40111, port, 8 + len(body), 0) + body
        offset = 6
    pseudo = src + dst + struct.pack("!I3xB", len(segment), protocol)
    checksum = witness._checksum(pseudo + segment)
    payload = segment[:offset] + checksum + segment[offset + 2 :]
    for header, options in reversed(_CHAINS[chain][0]):
        payload = bytes([protocol, len(options) // 8]) + options + payload
        protocol = header
    ip = struct.pack("!IHBB", 6 << 28, len(payload), protocol, 64) + src + dst
    return bytes(12) + b"\x86\xdd" + ip + payload + bytes(8)  # link padding outside IP


@pytest.fixture(scope="module")
def producers():
    data = witness.capture_bytes((i, _frame(i, *case), 0) for i, case in enumerate(_CASES))
    legacy = witness.go_body(data, ORIGIN, "disabled")
    assert b"c2_observation" not in legacy
    # Frozen before the TLV guard: disabled Hop-by-Hop TCP still includes link padding.
    assert hashlib.sha256(legacy).hexdigest() == (
        "4874af49ba6a8fcae49682c937704a74ee53574546adf34db9dc7ac14cd92ad1"
    )
    raw = witness.go_body(data, ORIGIN, "enabled")
    batch = decode_delivery_batch(
        raw,
        hashlib.sha256(raw).hexdigest(),
        expected_sensor_id="s1",
        max_body_bytes=len(raw),
        preserve_capture_time=True,
    )
    flows = [json.loads(row) for row in batch.projected_records]
    options = dict(sensor_id="s1", internal_networks=["10.0.0.0/8"], retain_packet_bytes=False)
    packets = parse_pcap(data, **options, retain_c2_observations=True).records
    assert len(flows) == len(packets) == len(_CASES)
    assert tuple({k: v for k, v in row.items() if k != "c2_observation"} for row in packets) == (
        parse_pcap(data, **options).records
    )
    return list(zip(flows, packets, strict=True))


@pytest.mark.parametrize("index", range(len(_CASES)), ids=["-".join(case) for case in _CASES])
@pytest.mark.parametrize("kind", ["AGGREGATE", "PACKET"])
def test_ipv6_option_lengths(producers, index, kind):
    flow, packet = producers[index]
    chain, message = _CASES[index]
    _, valid = _CHAINS[chain]
    _, _, body, meta = _MESSAGES[message]
    for key in (
        "source_ip",
        "destination_ip",
        "source_port",
        "destination_port",
        "protocol",
        "packet_count",
        "total_bytes",
        "direction",
    ):
        assert flow[key] == packet[key]
    row = flow if kind == "AGGREGATE" else packet
    assert json.loads(row["c2_observation"]) == {
        "v": 1,
        "kind": kind,
        "state": "COMPLETE" if valid else "UNSUPPORTED",
        "payload_packets": int(bool(body)) if valid else None,
        "bursts": [[0, 0, 1, len(body)]] if valid and body else [],
        "parser": ("HEADER" if body else "NONE") if valid else "UNSUPPORTED",
        "meta": meta if valid else [],
    }
