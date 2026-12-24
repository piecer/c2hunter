"""Bounded offline review only. Never open an interface or a socket."""

from dataclasses import FrozenInstanceError, asdict, replace
from datetime import timedelta
from importlib.util import find_spec

import pytest
from protocol_cases import (
    AS_OF,
    EPOCH,
    HOST,
    NETWORKS,
    PEER,
    SENSOR,
    capture,
    dns_pair,
    exchange,
    frame,
)

from c2hunter_analysis.domain import AllowlistEntry


def test_review_window_is_inclusive_and_chooses_support_then_first_occurrence():
    assert find_spec("c2hunter_analysis.protocol_types") is not None
    from c2hunter_analysis.protocol_types import Header, Part, Signal, select_window

    for times, expected in [
        ((0,), (0,)),
        ((0, 60_000_000, 60_000_001), (0, 60_000_000)),
        ((0, 60_000_001, 60_000_001), (60_000_001, 60_000_001)),
        ((1, 2, 60_000_001, 60_000_002), (1, 2, 60_000_001)),
    ]:
        assert times[select_window(times)] == expected
    with pytest.raises(ValueError):
        select_window([])
    with pytest.raises(ValueError):
        select_window([1, 0])
    part = Part(0, 0, True, 41000, b"private-fixture")
    header = Header("HTTP", "private-fixture.test", (1,), 1)
    assert "private-fixture" not in repr((part, header))
    signal = Signal("HTTP", (0,), 1, 0, None, (("total_samples", 1),))
    assert asdict(signal)["supported"] is None
    with pytest.raises(FrozenInstanceError):
        signal.supported = True


def _read(content, *, networks=NETWORKS):
    assert find_spec("c2hunter_analysis.protocol_capture") is not None
    from c2hunter_analysis.protocol_capture import read_capture

    return read_capture(content, sensor=SENSOR, networks=networks)


@pytest.mark.parametrize("endian", ["<", ">"])
def test_admitted_packets_retain_exact_ordinals_and_transport_roles(endian):
    from c2hunter_analysis.c2_input import normalize_flows
    from c2hunter_analysis.pcap import parse_pcap
    from c2hunter_analysis.protocol_types import Scope

    rows = [*dns_pair("example.test"), *exchange([b"AB", b"CD"], start=1_000_000)]
    wire = capture(rows, endian=endian)
    batch = _read(wire)
    assert batch.packet_count == len(rows) and not batch.ignored
    assert batch.first == AS_OF and batch.last > batch.first
    assert batch.parts[0].at_us == EPOCH * 1_000_000
    assert [p.ordinal for p in batch.parts] == list(range(len(rows)))
    assert batch.parts[2].seq == 100 and batch.parts[2].syn and not batch.parts[2].ack
    assert batch.parts[3].syn and batch.parts[3].ack and not batch.parts[3].outbound
    assert batch.parts[5].data == b"AB" and batch.parts[6].data == b"CD"
    assert batch.scopes[:2] == [Scope(SENSOR, HOST, PEER, "UDP", 53)] * 2
    assert batch.scopes[2:] == [Scope(SENSOR, HOST, PEER, "TCP", 8080)] * 6
    parsed = parse_pcap(
        wire, sensor_id=SENSOR, internal_networks=NETWORKS, retain_packet_bytes=False
    )
    reference = normalize_flows(parsed.records, require_timestamp=True, service_v1=True)
    for a, b in zip(batch.flows, reference, strict=True):
        for field in (
            "source_ip",
            "destination_ip",
            "source_port",
            "destination_port",
            "timestamp",
            "direction",
            "protocol",
            "packet_count",
            "total_bytes",
            "tcp_flags_observed",
            "tcp_flags",
            "tcp_syn_ack_count",
            "tcp_syn_only_count",
            "tcp_ack_only_count",
            "tcp_syn_only_observations",
        ):
            assert getattr(a, field) == getattr(b, field), field
        assert (a.payload_length or 0) == (b.payload_length or 0)
        assert a.domain is a.payload_hash is None


def test_repeated_endpoints_are_classified_once_per_direction_and_capture(monkeypatch):
    from c2hunter_analysis import pcap

    classify = pcap._direction
    calls = []

    def counted(source, destination, networks):
        calls.append((source, destination))
        return classify(source, destination, networks)

    monkeypatch.setattr(pcap, "_direction", counted)
    rows = [*dns_pair("news.example.test"), *exchange([b"AB", b"CD"], start=1000)]
    wire = capture(rows)
    batch = _read(wire)
    assert len(batch.flows) == len(rows) == len({id(flow) for flow in batch.flows})
    assert calls == [(HOST, PEER), (PEER, HOST)]
    assert batch.flows[0].source_ip is batch.flows[2].source_ip
    assert batch.flows[1].source_ip is batch.flows[3].source_ip
    reversed_batch = _read(wire, networks=("203.0.113.0/24",))
    assert reversed_batch.flows[0].direction == "INBOUND"
    assert reversed_batch.flows[1].direction == "OUTBOUND"
    assert calls == [(HOST, PEER), (PEER, HOST)] * 2


def test_same_instant_ipv6_has_zero_observed_span_and_unknown_direction_is_not_external():
    six = frame(host="fd00::1", peer="2001:db8::1")
    batch = _read(capture([(0, six), (0, frame())]), networks=("fd00::/8",))
    assert batch.first == batch.last == AS_OF and batch.ignored == 1
    assert batch.packet_count == 2 and len(batch.flows) == len(batch.parts) == 1
    assert batch.scopes[0].host == "fd00::1" and batch.scopes[0].peer == "2001:db8::1"


def test_unsupported_container_or_clipping_never_yields_an_eligible_prefix():
    ordinary = frame(b"small")
    good = capture([(0, ordinary)])
    tagged = ordinary[:12] + b"\x81\x00\0\0" + ordinary[12:]
    for content in (
        bytearray(good),
        b"",
        good[:24],
        good[:-1],
        good + b"\x00",
        capture([(0, ordinary)], link=65537),
        capture([(1, ordinary), (0, ordinary)]),
        capture([(0, ordinary)], precision=0xA1B23C4D),
        capture([(0, tagged)]),
        good[:28] + (1_000_000).to_bytes(4, "little") + good[32:],
        good[:36] + (len(ordinary) + 1).to_bytes(4, "little") + good[40:],
        capture([(0, ordinary), (1, ordinary[:-1])]),
    ):
        with pytest.raises(ValueError, match="^PROTOCOL_[A-Z_]+$"):
            _read(content)


def test_repeated_service_retains_one_scope_not_one_per_packet():
    rows = [row for i in range(5) for row in dns_pair("news.example.test", number=i, start=i * 500)]
    wire = capture([*rows, (3000, frame(port=123))])
    batch = _read(wire)
    assert len(batch.scopes) == len(batch.parts) == len(rows) + 1
    assert len({id(scope) for scope in batch.scopes}) == 2
    assert batch.scopes[-1].service == 123
    dns, _ = _options(content=wire, source_complete=True).streams
    (signal,) = dns.evidence.signals
    assert signal.ordinals == (0, 2, 4, 6, 8)
    assert signal.supported is False and dict(signal.metrics)["paired"] == 5


def test_raw_scope_caps_precede_filtering_and_count_both_directions():
    both = [(0, frame(inbound=bool(i % 2))) for i in range(129)]
    assert len(_read(capture(both[:-1])).parts) == 128
    with pytest.raises(ValueError, match="^PROTOCOL_STREAM_LIMIT$"):
        _read(capture(both))
    services = [(0, frame(port=9000 + i)) for i in range(9)]
    assert len(_read(capture(services[:-1])).parts) == 8
    with pytest.raises(ValueError, match="^PROTOCOL_SERVICE_LIMIT$"):
        _read(capture(services))
    peers = [(0, frame(peer=f"192.0.{2 + i // 256}.{i % 256}")) for i in range(257)]
    assert len(_read(capture(peers[:-1])).parts) == 256
    with pytest.raises(ValueError, match="^PROTOCOL_PEER_LIMIT$"):
        _read(capture(peers))


@pytest.mark.parametrize("flags,cap,error", [(2, 256, "SYN"), (16, 1024, "CONNECTION")])
def test_tcp_limits_are_global_even_when_no_tuple_would_be_qualified(flags, cap, error):
    entries = [
        (i, frame(tcp=True, flags=flags, peer=f"192.0.2.{i // 128}", port=80, client=40000 + i))
        for i in range(cap + 1)
    ]
    assert _read(capture(entries[:-1])).packet_count == cap
    with pytest.raises(ValueError, match=f"^PROTOCOL_{error}_LIMIT$"):
        _read(capture(entries))


def test_packet_and_global_byte_limits_precede_low_level_decoding():
    ignored = frame(host="10.1.1.1", peer="10.1.1.2")
    rows = [(0, ignored)] * 4096
    assert _read(capture(rows)).ignored == 4096
    with pytest.raises(ValueError, match="PROTOCOL_PACKET_LIMIT"):
        _read(capture([*rows, rows[0]]))
    packets = [(0, frame(bytes(64000)))] * 16
    remaining = (1 << 20) - len(capture(packets)) - 16 - len(frame())
    exact = capture([*packets, (1, frame(bytes(remaining)))])
    assert len(exact) == 1 << 20 and _read(exact).packet_count == 17
    with pytest.raises(ValueError, match="PROTOCOL_CAPTURE_LIMIT"):
        _read(exact + b"x")


def _options(
    *,
    content=None,
    sensor_id=SENSOR,
    internal_networks=NETWORKS,
    as_of=AS_OF,
    allowlist=(),
    source_complete=None,
):
    assert find_spec("c2hunter_analysis.protocol_behavior") is not None
    from c2hunter_analysis.protocol_behavior import analyze_protocol_capture

    return analyze_protocol_capture(
        capture([(0, frame())]) if content is None else content,
        sensor_id=sensor_id,
        internal_networks=internal_networks,
        as_of=as_of,
        allowlist=allowlist,
        source_complete=source_complete,
    )


def test_peer_exclusion_and_explicit_policy_preflight():
    entry = AllowlistEntry("CIDR", "203.0.113.0/24", "fixture", AS_OF + timedelta(microseconds=1))
    report = _options(allowlist=(entry,), source_complete=True)
    assert report.version == "protocol-review-v1" and report.diagnostic_only
    assert report.excluded_packets == 1 and report.packet_count == 1 and not report.streams
    assert report.warnings == ("ALLOWLIST_PEER_EXCLUDED",)
    for changed in (
        replace(entry, type="UNRECOGNIZED"),
        replace(entry, type="DOMAIN_SUFFIX", value="user..test"),
        replace(entry, enabled=1),
        replace(entry, value="user-identifier"),
        replace(entry, expires_at=AS_OF.replace(tzinfo=None)),
    ):
        with pytest.raises(ValueError, match="^PROTOCOL_INVALID_POLICY$"):
            _options(allowlist=(changed,))
    for kwargs in (
        dict(internal_networks=("user-identifier",)),
        dict(internal_networks=NETWORKS * 129),
        dict(sensor_id=""),
        dict(as_of=AS_OF.replace(tzinfo=None)),
        dict(allowlist=(entry,) * 129),
        dict(source_complete=1),
    ):
        with pytest.raises(ValueError, match="^PROTOCOL_INVALID_POLICY$"):
            _options(**kwargs)


def test_service_qualification_keeps_occurrences_and_never_scopes_trust_to_tcp():
    assert find_spec("c2hunter_analysis.protocol_behavior") is not None
    from c2hunter_analysis._protocol_policy import review_rules
    from c2hunter_analysis.protocol_behavior import _qualified_services

    entries = (
        AllowlistEntry("TRUSTED_DNS", PEER, "resolver"),
        AllowlistEntry("IP", PEER, "expired", AS_OF),
        AllowlistEntry("DOMAIN_SUFFIX", "example.test", "only these names"),
        AllowlistEntry("CERT_FINGERPRINT", "local-id", "other identifier"),
    )
    rows = [*dns_pair("update.test"), (500, frame(tcp=True, port=443, flags=4))]
    rows.extend(exchange([b"first"], port=443, start=1000))
    rules = review_rules(SENSOR, NETWORKS, entries, AS_OF, True)
    services = _qualified_services(_read(capture(rows)), SENSOR, NETWORKS, rules)
    assert not services.excluded_packets
    dns, tcp = services.groups
    assert dns.policy.trusted_dns and not tcp.policy.trusted_dns
    assert dns.policy.excluded_name("A.Example.TEST.") and not dns.policy.excluded_name("x.test")
    assert tcp.policy.tls_incomparable and all(p.qualified for p in dns.parts)
    assert tcp.parts[0].ordinal == 2 and not tcp.parts[0].qualified
    assert all(p.qualified for p in tcp.parts[1:])
    assert [p.ordinal for p in tcp.parts] == list(range(2, len(rows)))


def test_policy_snapshot_bounds_apply_to_inactive_entries_before_capture_decoding():
    rule = AllowlistEntry("IP", PEER, "d" * 1000)
    assert _options(allowlist=(rule,) * 128, internal_networks=NETWORKS * 128).excluded_packets == 1
    for description in ("", "d" * 1001):
        invalid = replace(rule, description=description, enabled=False)
        with pytest.raises(ValueError, match="^PROTOCOL_INVALID_POLICY$"):
            _options(allowlist=(invalid,), content=b"")


def test_unknown_direction_and_unsupported_service_are_not_measured_negatives():
    internal = frame(peer="10.0.0.2")
    empty = _options(content=capture([(0, internal)]), source_complete=True)
    assert empty.ignored_packets == empty.packet_count == 1 and not empty.streams
    assert empty.warnings == ("OUT_OF_SCOPE_PACKETS",)
    wire = capture([(0, internal), (1, frame(port=123)), (1, frame(port=123))])
    rule = AllowlistEntry("IP", PEER, "inactive", enabled=False)
    other = _options(content=wire, allowlist=(rule,))
    assert other.packet_count == 3 and other.ignored_packets == 1 and not other.excluded_packets
    (stream,) = other.streams
    assert stream.packets == stream.qualified_packets == 2 and not stream.evidence.signals
    assert other.warnings == ("OUT_OF_SCOPE_PACKETS", "SOURCE_UNVERIFIED", "UNSUPPORTED_SERVICE")


def test_complete_attestation_reuses_unchanged_signals_but_still_normalizes_warnings():
    from c2hunter_analysis.protocol_behavior import _attest
    from c2hunter_analysis.protocol_types import Group, Signal

    warnings = ("INSUFFICIENT_SAMPLES", "RESPONSE_UNAVAILABLE")
    signal = Signal("DNS", (1,), 1, 0, None, (("paired", 0),), warnings)
    repeated = replace(signal, ordinals=(2,), warnings=(*reversed(warnings), warnings[0]))
    group = Group((signal, repeated))
    observed, normalized = _attest(group, True).signals
    assert observed is signal
    assert normalized == replace(signal, ordinals=(2,))
    assert _attest(Group((signal,)), False).signals[0].warnings == (*warnings, "SOURCE_PARTIAL")


def test_untrusted_source_cannot_assert_either_a_positive_or_a_negative():
    assert find_spec("c2hunter_analysis.protocol_behavior") is not None
    from c2hunter_analysis.protocol_behavior import _attest
    from c2hunter_analysis.protocol_types import Group, Signal

    good = Signal("HTTP", (1, 2, 3, 4, 5), 5, 2, True, (("total_samples", 5),))
    group = Group((good, replace(good, supported=False)))
    for value, reason in [(None, "SOURCE_UNVERIFIED"), (False, "SOURCE_PARTIAL")]:
        result = _attest(group, value)
        assert all(s.supported is None and reason in s.warnings for s in result.signals)
        assert all(s.metrics == good.metrics for s in result.signals)
    confirmed, negative = _attest(group, True).signals
    assert confirmed.supported and "BENIGN_REPETITION_POSSIBLE" in confirmed.warnings
    assert negative.supported is False and not negative.warnings
    assert not good.warnings
