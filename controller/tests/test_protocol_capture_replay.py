"""One in-memory benign capture; compare only facts actually present in both paths.

The existing Go witness uses Add, not the running metadata pipeline, and checks
batch encode/decode rather than persistence. Never expect transaction identity
or reassembled fields from the first-header observation string.
"""

import hashlib
import json
import runpy
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from c2_observation_witness import go_body
from c2hunter_analysis.pcap import parse_pcap
from c2hunter_analysis.protocol_behavior import analyze_protocol_capture
from c2hunter_analysis.protocol_capture import read_capture
from c2hunter_analysis.protocol_observations import record_observation

from c2hunter_controller.flow_batch_delivery import decode_delivery_batch

CASES = runpy.run_path(str(Path(__file__).parents[2] / "analysis/tests/protocol_cases.py"))
ORIGIN = {
    "capture_id": "01234567-89ab-1cde-8123-456789abcdef",
    "boot_id": "12345678-9abc-2def-9234-56789abcdef0",
    "stream_epoch": "23456789-abcd-3ef0-a345-6789abcdef01",
}


def _corpus():
    dns, tcp = CASES["dns_pair"], CASES["exchange"]
    rows = []
    for i, offset in enumerate((0, 50_000, 100_001, 200_000, 300_000)):
        name = f"record{i}.example.test"
        rows.extend(dns(name, start=offset, number=i, ttl=30 + i, nx=i == 4))
    hello = CASES["client_hello"]()
    request = CASES["http_request"]()
    assert hello[0] == 22 and hello[5] == 1 and b"cdn.example.test" in hello
    # The return sample is only a standalone TLS alert, not a ServerHello.
    alert = b"\x15\x03\x03\x00\x02\x01\x00"
    for i, (port, segments) in enumerate(
        [(443, [hello]), (8443, [hello[:8], hello[8:]]), (9443, [hello])]
    ):
        rows.extend(
            tcp(segments, client=41001 + i, start=(i + 1) * 1_000_000, port=port, response=alert)
        )
    for i in range(5):
        rows.extend(tcp([request], client=42000 + i, start=(i + 4) * 1_000_000))
        rows.extend(
            tcp(
                [hello[:20], hello[20:]],
                client=43000 + i,
                start=(i + 9) * 1_000_000,
                port=9443,
                response=alert,
            )
        )
    return CASES["capture"](sorted(rows, key=lambda item: item[0]))


def _key(row):
    return tuple(
        row[k]
        for k in (
            "sensor_id",
            "source_ip",
            "source_port",
            "destination_ip",
            "destination_port",
            "protocol",
            "direction",
        )
    )


def _decoded(data):
    raw = go_body(data, ORIGIN, "enabled")
    batch = decode_delivery_batch(
        raw,
        hashlib.sha256(raw).hexdigest(),
        expected_sensor_id=CASES["SENSOR"],
        max_body_bytes=len(raw),
        preserve_capture_time=True,
    )
    projected = [json.loads(record) for record in batch.projected_records]
    originals = json.loads(raw)["records"]
    assert [r["c2_observation"] for r in originals] == [r["c2_observation"] for r in projected]
    legacy = json.loads(go_body(data, ORIGIN, "disabled"))["records"]
    assert [{k: v for k, v in r.items() if k != "c2_observation"} for r in originals] == legacy
    assert not any(value in raw for value in (b"example.test", b"/release/", b"Updater/1"))
    return projected


def _coalesced(rows):
    bursts = []
    for row in rows:
        item = record_observation(row)
        assert item.state == "COMPLETE" and item.kind == "PACKET"
        if not item.payload_packets:
            continue
        offset = (row["timestamp"] - rows[0]["timestamp"]) // timedelta(microseconds=1)
        size = row["payload_length"]
        assert item.bursts == ((0, 0, 1, size),)
        if bursts and offset - bursts[-1][1] <= 50_000:
            first, _, count, length = bursts.pop()
            bursts.append((first, offset, count + 1, length + size))
        else:
            bursts.append((offset, offset, 1, size))
    return tuple(bursts)


def _check_aggregate(row, rows):
    assert row["packet_count"] == len(rows)
    assert row["total_bytes"] == sum(r["total_bytes"] for r in rows)
    assert datetime.fromisoformat(row["timestamp"]) == rows[0]["timestamp"]
    if row["protocol"] == "TCP":
        for field in ("syn", "fin", "rst", "psh", "ack", "urg"):
            assert row["tcp_flags"][field] == sum(r["tcp_flags"][field] for r in rows)
    observed = record_observation(row)
    assert observed.kind == "AGGREGATE"
    payload = [r for r in rows if r.get("payload_length")]
    if row["protocol"] == "TCP":
        assert row["transport_payload_packet_count"] == len(payload)
    expected = _coalesced(rows)
    if observed.state == "LIMIT":
        assert observed.payload_packets is None and not observed.bursts and not observed.meta
        return observed
    assert observed.state == "COMPLETE" and observed.payload_packets == len(payload)
    assert observed.bursts == expected
    first = record_observation(payload[0])
    assert (observed.parser, observed.meta) == (first.parser, first.meta)
    return observed


def test_offline_witness_and_packet_capture_agree_only_on_comparable_observations():
    data = _corpus()
    aggregates = _decoded(data)
    packets = parse_pcap(
        data,
        sensor_id=CASES["SENSOR"],
        internal_networks=CASES["NETWORKS"],
        retain_packet_bytes=False,
        retain_c2_observations=True,
    ).records
    bound = read_capture(data, sensor=CASES["SENSOR"], networks=CASES["NETWORKS"])
    grouped = defaultdict(list)
    for i, (row, part, scope) in enumerate(zip(packets, bound.parts, bound.scopes, strict=True)):
        assert part.ordinal == i and len(part.data) == (row.get("payload_length") or 0)
        assert scope.sensor == row["sensor_id"] == "s1"
        assert (scope.host, scope.peer) == (CASES["HOST"], CASES["PEER"])
        assert part.outbound == (row["direction"] == "OUTBOUND")
        grouped[_key(row)].append(row)
    assert Counter(map(_key, aggregates)) == dict.fromkeys(grouped, 1)
    counts = Counter()
    outbound = {}
    for row in aggregates:
        item = _check_aggregate(row, grouped[_key(row)])
        counts[item.state] += 1
        if row["direction"] == "OUTBOUND":
            outbound[row["source_port"]] = item
    # The Go grant has eight trackers for each ordered address pair. A missing
    # tracker must be distinguished from a parsed, but unrecognized, payload.
    assert counts == {"COMPLETE": 16, "LIMIT": 12}
    assert outbound[41000].meta == ("DNS_QUERY", 16, 0)
    assert [b[2] for b in outbound[41000].bursts] == [2, 1, 1, 1]
    assert outbound[41001].meta[0] == "TLS_CLIENT_HELLO"
    assert outbound[41002].parser == "INCOMPLETE" and outbound[41002].payload_packets == 2
    assert outbound[41003].parser == "UNSUPPORTED"
    assert outbound[42000].meta == ("HTTP_REQUEST", 1, 0)
    assert outbound[43000].state == "LIMIT"

    # Use the original bytes, never the aggregate or a reconstructed payload.
    result = analyze_protocol_capture(
        data,
        sensor_id=CASES["SENSOR"],
        internal_networks=CASES["NETWORKS"],
        as_of=CASES["AS_OF"],
        allowlist=(),
        source_complete=True,
    )
    assert result.packet_count == len(packets) == sum(r["packet_count"] for r in aggregates)
    signals = {}
    for stream in result.streams:
        (signal,) = stream.evidence.signals
        assert stream.qualified_packets == stream.packets
        assert all(
            bound.scopes[i] == stream.scope and bound.parts[i].outbound for i in signal.ordinals
        )
        signals[stream.scope.service] = signal
    assert set(signals) == {53, 443, 8443, 9443, 8080}
    dns = dict(signals[53].metrics)
    assert signals[53].supported is False and (dns["paired"], dns["nxdomain"]) == (5, 1)
    assert (dns["min_ttl"], dns["max_ttl"]) == (30, 33)
    for port in (443, 8443, 9443):
        signal = signals[port]
        assert signal.protocol == "TLS" and dict(signal.metrics)["h2_offers"] == signal.samples
        assert signal.supported is (True if port == 9443 else None)
    assert signals[9443].samples == 6 and signals[8080].samples == 5
    assert signals[8080].supported and dict(signals[8080].metrics)["ua_samples"] == 5
    assert "BENIGN_REPETITION_POSSIBLE" in result.warnings
