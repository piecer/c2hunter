"""Composition of the real parsers, policy and session gates. No external inputs."""

import json
from dataclasses import FrozenInstanceError, asdict, replace
from random import Random

import pytest
from protocol_cases import (
    AS_OF,
    NETWORKS,
    PEER,
    SENSOR,
    capture,
    client_hello,
    dns_pair,
    exchange,
    frame,
    http_request,
)

from c2hunter_analysis.detectors import DEFAULT_DETECTORS
from c2hunter_analysis.domain import AllowlistEntry
from c2hunter_analysis.pcap import parse_pcap
from c2hunter_analysis.protocol_behavior import analyze_protocol_capture


def _review(data, rules=(), complete=True):
    return analyze_protocol_capture(
        data,
        sensor_id=SENSOR,
        internal_networks=NETWORKS,
        as_of=AS_OF,
        allowlist=rules,
        source_complete=complete,
    )


def _mixed():
    events = [(0, frame(port=8080, client=42999, tcp=True, flags=4))]
    for i in range(5):
        when = 1_000_000 * i + 50
        events.extend(
            dns_pair(
                f"abcdefghijklmnopqrstuvw{i}.updates.test",
                start=when,
                number=i,
                txt=b"fixture-note",
                ttl=30 + i,
            )
        )
        request = http_request(f"/archive/{i}/file?locale=ko", name="updates.test")
        events.extend(exchange([request[:4], request[4:]], client=42000 + i, start=when))
        other = http_request(name="other.test")
        events.extend(exchange([other], client=43000 + i, start=when))
    return capture(sorted(events, key=lambda row: row[0]))


def test_review_keeps_same_peer_sibling_evidence_and_explains_each_exclusion():
    data = _mixed()
    trust = AllowlistEntry("TRUSTED_DNS", PEER, "resolver only")
    plain, trusted = _review(data), _review(data, (trust,))
    http, dns = trusted.streams
    assert plain.streams[0] == http and http.packets == http.qualified_packets + 1
    assert "QUALIFICATION_FILTERED" in trusted.warnings
    assert http.scope.transport == "TCP" and dns.scope.transport == "UDP"
    (query,) = dns.evidence.signals
    assert query.supported and query.samples == 5 and "TRUSTED_RESOLVER" in query.warnings
    assert dict(query.metrics)["txt_bytes"] == 5 * len(b"fixture-note")
    one, two = http.evidence.signals
    assert one.supported and two.supported and one.samples == two.samples == 5
    assert not set(one.ordinals).intersection(two.ordinals)
    assert "TRUSTED_RESOLVER" not in one.warnings
    for observed in (query, one, two):
        assert "BENIGN_REPETITION_POSSIBLE" in observed.warnings
    rule = AllowlistEntry("DOMAIN_SUFFIX", ".Updates.TEST.", "full observed name")
    narrowed = _review(data, (trust, rule))
    remaining, resolver = narrowed.streams
    assert remaining.evidence.signals == (two,) and not resolver.evidence.signals
    assert remaining.evidence.excluded == resolver.evidence.excluded == 5
    assert narrowed.excluded_packets == 0 and "ALLOWLIST_NAME_EXCLUDED" in narrowed.warnings
    assert _review(data, (trust, replace(rule, expires_at=AS_OF))) == trusted
    hidden = _review(data, (trust, AllowlistEntry("IP", PEER, "whole peer")))
    assert hidden.excluded_packets == trusted.packet_count and not hidden.streams


def test_real_review_has_no_effect_on_default_parsing_or_detector_registration():
    data = _mixed()
    snapshot = tuple(DEFAULT_DETECTORS)

    def legacy():
        return parse_pcap(
            data, sensor_id=SENSOR, internal_networks=NETWORKS, retain_packet_bytes=False
        )

    before = legacy()
    result = _review(data)
    assert result.diagnostic_only and result == _review(data)
    assert legacy() == before and DEFAULT_DETECTORS == snapshot
    assert all("c2_observation" not in record for record in before.records)
    assert not any("protocol_behavior" in type(d).__module__ for d in DEFAULT_DETECTORS)
    rendered = json.dumps(asdict(result))
    for private in (
        ".test",
        "fixture-note",
        "archive",
        "locale",
        "Updater",
        "payload_hash",
        "candidate_ip",
        "fingerprint",
        "score",
    ):
        assert private not in rendered
    with pytest.raises(FrozenInstanceError):
        result.streams[0].evidence.signals[0].samples = 0
    for complete, reason in ((None, "SOURCE_UNVERIFIED"), (False, "SOURCE_PARTIAL")):
        partial = _review(data, complete=complete)
        assert reason in partial.warnings and "BENIGN_REPETITION_POSSIBLE" not in partial.warnings
        for observed, reference in zip(partial.streams, result.streams, strict=True):
            for signal, original in zip(
                observed.evidence.signals, reference.evidence.signals, strict=True
            ):
                assert signal.supported is None and reason in signal.warnings
                assert signal.metrics == original.metrics and signal.ordinals == original.ordinals


def test_real_tls_and_http_on_one_port_obey_independent_name_and_identifier_rules():
    rows = []
    for i in range(5):
        hello = client_hello("cdn.test")
        rows.extend(
            exchange(
                [hello[:2], hello[2:]],
                start=10_000 * i,
                port=9443,
                client=44000 + i,
                response=b"\x15\x03\x03\x00\x02\x01\x00",
            )
        )
        rows.extend(
            exchange(
                [http_request(name="cdn.test")], start=10_000 * i + 600, port=9443, client=45000 + i
            )
        )
    data = capture(rows)
    (stream,) = _review(data).streams
    tls, http = stream.evidence.signals
    assert tls.protocol == "TLS" and http.protocol == "HTTP" and tls.supported and http.supported
    assert dict(tls.metrics)["h2_offers"] == dict(http.metrics)["ua_samples"] == 5
    assert dict(tls.metrics)["min_lag_us"] == 501
    for kind in ("TLS_FINGERPRINT", "CERT_FINGERPRINT"):
        rule = AllowlistEntry(kind, "unavailable", "no matching identifier version")
        (filtered,) = _review(data, (rule,)).streams
        assert filtered.evidence.signals == (http,) and filtered.evidence.unavailable == 5
        assert "TLS_POLICY_INCOMPARABLE" in filtered.evidence.warnings
    suffix = AllowlistEntry("DOMAIN_SUFFIX", "cdn.test", "applies to both")
    group = _review(data, (suffix,)).streams[0].evidence
    assert not group.signals and group.excluded == 10


def test_seeded_legal_segment_partitions_keep_the_same_message_and_lag():
    def review(parts, endian, response):
        rows = exchange(parts, response=response, port=9080)
        (stream,) = _review(capture(rows, endian=endian)).streams
        assert not stream.evidence.unavailable
        (signal,) = stream.evidence.signals
        return signal

    rng = Random(611)
    for payload, reverse in (
        (client_hello(), b"\x15\x03\x03\x00\x02\x01\x00"),
        (http_request(), b"HTTP/1.1 204 OK\r\n\r\n"),
    ):
        original = review([payload], "<", reverse)
        assert dict(original.metrics)["min_client_bytes"] == len(payload)
        assert dict(original.metrics)["min_lag_us"] == 501
        for i in range(64):
            points = rng.sample(range(1, len(payload)), rng.randint(1, 12))
            cuts = [0, *sorted(points), len(payload)]
            pieces = [payload[a:b] for a, b in zip(cuts[:-1], cuts[1:], strict=True)]
            assert review(pieces, "<>"[i % 2], reverse) == original


_FIRST = b"HTTP/1.1 1"
_REST = b"00 Continue\r\n\r\n"
_CONTINUATION = (len(_FIRST), _REST)
_REPEAT = (0, _FIRST)
_LONGER = (0, _FIRST + _REST)
_CHANGED = (0, b"HTTP/1.1 2")


@pytest.mark.parametrize(
    ("tied", "body", "later", "expected"),
    [
        pytest.param(False, b"note", (_CONTINUATION,), "paired", id="body_continuation"),
        pytest.param(True, b"", (_CONTINUATION,), "timing", id="timing_only"),
        pytest.param(True, b"note", (_REPEAT,), "timing", id="timing_repeat"),
        pytest.param(False, b"note", (_LONGER,), "conflict", id="body_duplicate"),
        pytest.param(True, b"", (_LONGER,), "conflict", id="timing_duplicate"),
        pytest.param(False, b"note", (_REPEAT,), "conflict", id="timely_repeat"),
        pytest.param(True, b"note", (_REPEAT, _CHANGED), "conflict", id="changed_after_repeat"),
        pytest.param(True, b"", ((1, _FIRST),), "conflict", id="shifted_overlap"),
    ],
)
def test_first_reverse_range_controls_fifth_post_sample(tied, body, later, expected):
    header = b"POST /note HTTP/1.1\r\nHost: updates.test\r\nContent-Length: 4\r\n\r\n"
    rows = []
    for i in range(5):
        rows.extend(exchange([header], client=42000 + i, start=i * 1_000_000, response=_FIRST))

    # Only the fifth tuple varies. A client ACK or body can separate reverse fragments.
    at, first = rows[-1]
    if tied:
        at = rows[-2][0]
        rows[-1] = (at, first)
    endpoint = {"tcp": True, "port": 8080, "client": 42004}
    seq = 101 + len(header)
    rows.append((at + 1, frame(body, seq=seq, ack=201 + len(_FIRST), **endpoint)))
    for delay, (offset, data) in enumerate(later, 2):
        reply = frame(data, inbound=True, seq=201 + offset, ack=seq + len(body), **endpoint)
        rows.append((at + delay, reply))

    (stream,) = _review(capture(rows)).streams
    assert stream.qualified_packets == len(rows)
    group = stream.evidence
    (signal,) = group.signals
    metrics = dict(signal.metrics)
    counts, support, warnings = {
        "paired": ((5, 5, 5), True, ()),
        "timing": ((5, 4, 4), True, ("TCP_RESPONSE_TIMING",)),
        "conflict": ((4, 4, 4), None, ("TCP_RESPONSE_CONFLICT",)),
    }[expected]
    assert (signal.samples, metrics["reverse_samples"], metrics["joint_hits"]) == counts
    assert signal.supported is support
    assert group.unavailable == len(warnings) and group.warnings == warnings
