"""Actual parser and stored FlowRecord projection through a reviewed evaluation target."""

import hashlib
import runpy
from datetime import timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import Any

import pytest
from c2hunter_analysis._service_types import VERSION
from c2hunter_analysis.pcap import parse_pcap
from c2hunter_analysis.service_windows import Sample

from c2hunter_controller import historical_ai as dto
from c2hunter_controller.historical_read import memory_snapshot
from c2hunter_controller.schemas import FlowRecord
from c2hunter_controller.service_history import compare_service_history
from tests.historical_ai_fixtures import START, config, job, review, world

_TESTS = Path(__file__).parents[2] / "analysis/tests"
_F = runpy.run_path(str(_TESTS / "protocol_cases.py"))
_DNS = runpy.run_path(str(_TESTS / "test_dns_c2_features.py"))


def _fixture(
    ttl: int,
    address: str = "192.0.2.80",
    *,
    name: str = "updates.example.test",
    shift_us: int = 0,
    mixed: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    answer = _DNS["_answer"](ip_address(address).packed, kind=1, ttl=ttl)
    query, reply = _DNS["_pair"](name, kind=1, answers=(answer,))
    # Use the existing benign envelopes and a final timing marker so the
    # job envelope is an exact whole minute, as required by the baseline.
    frame = _F["frame"]
    rows = [
        (0, frame(query.data, client=query.client)),
        (100, frame(reply.data, client=reply.client, inbound=True)),
    ]
    for i in range(8):
        start = (i + 1) * 1_000_000
        packet = _F["http_request"](name=name)
        if mixed and i == 0:
            packet += _F["http_request"](name="images.example.test")
        if mixed and i >= 4:
            packet = _F["http_request"](name="independent.example.test")
        for stamp, data in _F["exchange"]([packet], start=start, client=43000 + i):
            rows.append((stamp, data))
    # Same host and name, but the DNS record must point to the actual service.
    rows.append((60_000_000, frame(port=123)))
    return _parsed_job([(stamp + shift_us, frame) for stamp, frame in rows])


def _parsed_job(rows: list[tuple[int, bytes]]) -> tuple[bytes, dict[str, Any]]:
    data = _F["capture"](rows)
    parsed = parse_pcap(
        data,
        sensor_id="sensor",
        internal_networks=config().internal_networks,
        retain_packet_bytes=False,
    )
    assert len(parsed.records) == len(rows)
    digest = hashlib.sha256(data).hexdigest()
    raw = dict(
        job(3),
        mode="PCAP_UPLOAD",
        source_type="PCAP_UPLOAD",
        dataset_id="pcap:" + digest,
        source={"sha256": digest},
        start_time=parsed.start_time.isoformat(),
        end_time=parsed.end_time.isoformat(),
        flow_records=[FlowRecord.model_validate(r).model_dump(mode="json") for r in parsed.records],
    )
    return data, raw


def _admission(raw: dict[str, Any]) -> dto.HistoricalAdmissionInput:
    args = world(kind="EVALUATION", target=raw, sources=0)
    args["request"]["admitted_at"] = (_F["AS_OF"] + timedelta(days=1)).isoformat()
    return dto.HistoricalAdmissionInput(**args)


@pytest.mark.parametrize("resolver", [False, True], ids=["internal-client", "internal-resolver"])
@pytest.mark.parametrize("with_capture", [False, True])
def test_dns_only_never_creates_a_service(resolver: bool, with_capture: bool) -> None:
    frame = _F["frame"]
    answer = _DNS["_answer"](ip_address("192.0.2.80").packed, kind=1, ttl=5)
    rows = []
    for i in range(8):
        query, reply = _DNS["_pair"]("updates.example.test", index=i, kind=1, answers=(answer,))
        start = i * 8_000_000 if i < 7 else 59_999_900
        client, port = (53, query.client) if resolver else (query.client, 53)
        rows.append((start, frame(query.data, client=client, port=port, inbound=resolver)))
        rows.append(
            (start + 100, frame(reply.data, client=client, port=port, inbound=not resolver))
        )
    data, raw = _parsed_job(rows)
    result = compare_service_history(
        _admission(raw), (), version=VERSION, captures=(data,) if with_capture else ()
    )
    assert result.diagnostic_only and "PRODUCER_COMPLETENESS_UNKNOWN" in result.warnings
    assert result.rows == 16 and result.dns_matches == 0
    assert not result.changes


@pytest.mark.parametrize("split", [False, True], ids=["complete", "split-host"])
def test_only_complete_packet_local_names_can_join_the_same_dns_answer(split: bool) -> None:
    name = "updates.example.test"
    branch = name + ".branch.test"
    frame = _F["frame"]
    answer = _DNS["_answer"](ip_address(_F["PEER"]).packed, kind=1, ttl=60)
    query, reply = _DNS["_pair"](name, kind=1, answers=(answer,))
    rows = [
        (0, frame(query.data, client=query.client)),
        (100, frame(reply.data, client=reply.client, inbound=True)),
    ]
    for i in range(4):
        request = _F["http_request"](name=name if i < 2 else branch)
        chunks = [request]
        if split and i >= 2:
            cut = request.index(b".branch.test")
            chunks = [request[:cut], request[cut:]]
        rows.extend(_F["exchange"](chunks, start=(i + 1) * 1_000_000, client=43000 + i))
    rows.append((60_000_000, frame(port=123)))
    data, raw = _parsed_job(rows)
    saved = [
        r["domain"] for r in raw["flow_records"] if r["destination_port"] == 8080 and r["domain"]
    ]
    assert saved == [name, name] + [name if split else branch] * 2
    result = compare_service_history(_admission(raw), (), version=VERSION, captures=(data,))
    assert result.rows == len(rows) and result.dns_matches == 2
    assert ("NAME_UNAVAILABLE" in result.warnings) == split
    observed = {
        c.key.domain: (c.actual.outbound_count, c.actual.reply_count, c.actual.dns_count)
        for c in result.changes
    }
    expected = {name: (2, 2, 2)}
    if not split:
        expected[branch] = (2, 2, 0)
    assert observed == expected


_HOST_LINE = b"\r\nHost: updates.example.test"


@pytest.mark.parametrize(
    ("packet", "saved"),
    [
        (b"GET / HTTP/1.1" + _HOST_LINE + b"\r\n", "updates.example.test"),
        (b"GET / HTTP/1.1" + _HOST_LINE * 2 + b"\r\n\r\n", "updates.example.test"),
        (b"POST / HTTP/1.1\r\n\r\nbody" + _HOST_LINE + b"\r\n\r\n", "updates.example.test"),
        (b"sni-updates.example.test", "sni-updates.example.test"),
        (
            b"GET / HTTP/1.1\r\nX-Pad: ".ljust(8192 - len(_HOST_LINE), b"a")
            + _HOST_LINE
            + b".branch.test\r\n\r\n",
            "updates.example.test",
        ),
    ],
    ids=["truncated", "duplicate", "body", "unframed", "producer-prefix"],
)
def test_saved_packet_text_is_not_sufficient_for_http_identity(packet: bytes, saved: str) -> None:
    rows = []
    for i in range(4):
        rows.extend(_F["exchange"]([packet], start=i * 1_000_000, client=43000 + i))
    rows.append((60_000_000, _F["frame"](port=123)))
    data, raw = _parsed_job(rows)
    assert [r["domain"] for r in raw["flow_records"] if r["domain"]] == [saved] * 4
    target = _admission(raw)
    without = compare_service_history(target, (), version=VERSION)
    assert not without.changes and "PCAP_NAMES_UNVERIFIED" in without.warnings
    result = compare_service_history(target, (), version=VERSION, captures=(data,))
    assert result.rows == len(rows) and "NAME_UNAVAILABLE" in result.warnings
    assert not result.changes and not result.dns_matches


def _pipeline(chunks: list[bytes], bodies: list[bytes]) -> list[tuple[int, bytes]]:
    rows = []
    for i in range(4):
        start, client = i * 1_000_000, 43000 + i
        rows.extend(_F["exchange"](chunks, start=start, client=client, response=b""))
        seq = 201
        for j, body in enumerate(bodies):
            header = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode("ascii")
            packet = _F["frame"](
                header + body,
                client=client,
                port=8080,
                tcp=True,
                inbound=True,
                seq=seq,
                ack=101 + sum(map(len, chunks)),
                flags=24,
            )
            rows.append((start + 1000 + j * 2000, packet))
            seq += len(header) + len(body)
    rows.append((60_000_000, _F["frame"](port=123)))
    return rows


def _assert_unattributed(sample: Sample) -> None:
    assert not sample.measured and sample.event_count == sample.reply_count == 0
    assert sample.outbound_bytes is sample.inbound_bytes is sample.outbound_share is None
    assert sample.median_us is sample.mad_us is sample.observed_span_us is None
    assert sample.request_median_bytes is sample.request_mad_bytes is None
    assert sample.reply_median_bytes is sample.reply_mad_bytes is None
    assert sample.peer_switches is None and "AMBIGUOUS_HTTP_PAYLOAD" in sample.warnings


@pytest.mark.parametrize("case", ["first", "excluded", "separate", "combined"])
def test_first_host_does_not_own_a_coalesced_request_or_its_replies(case: str) -> None:
    names = ["updates.example.test", "images.example.test"]
    bodies = [b"update manifest", b"image manifest for a separate tenant"]
    if case in ("first", "excluded"):
        index = int(case == "excluded")
        names, bodies = [names[index]], [bodies[index]]
    chunks = [_F["http_request"](path="/manifest", name=n) for n in names]
    if case == "combined":
        chunks = [b"".join(chunks)]
    rows = _pipeline(chunks, bodies)
    data, raw = _parsed_job(rows)
    assert [r["domain"] for r in raw["flow_records"] if r["domain"]] == names[: len(chunks)] * 4
    raw["allowlist"] = [
        {"type": "DOMAIN_SUFFIX", "value": "images.example.test", "description": "omit images"}
    ]
    target = _admission(raw)
    result = compare_service_history(target, (), version=VERSION, captures=(data,))
    absent = compare_service_history(target, (), version=VERSION)
    assert not absent.changes and "PCAP_NAMES_UNVERIFIED" in absent.warnings
    assert result.diagnostic_only and "PRODUCER_COMPLETENESS_UNKNOWN" in result.warnings
    assert result.rows == absent.rows == len(rows) and result.windows == absent.windows
    assert result.baseline_statuses == absent.baseline_statuses
    if case == "excluded":
        assert not result.changes and "ALLOWLIST_OBSERVATION_EXCLUDED" in result.warnings
        return
    (change,) = result.changes
    actual = change.actual
    assert change.key.domain == names[0] and actual.peers == (_F["PEER"],)
    assert actual.outbound_count == 4 and actual.first_us == change.first_seen_us
    assert actual.first_us == _F["EPOCH"] * 1_000_000 + 30
    assert actual.last_us == actual.first_us + 3_000_000
    if case == "first":
        assert actual.measured and actual.event_count == actual.reply_count == 4
        assert (actual.outbound_bytes, actual.inbound_bytes) == (308, 216)
    elif case == "separate":
        assert not actual.measured and "NAME_UNAVAILABLE" in result.warnings
        assert (actual.outbound_bytes, actual.inbound_bytes) == (308, 0)
    else:
        _assert_unattributed(actual)
        assert actual.inbound_count == 0 and "AMBIGUOUS_HTTP_PAYLOAD" in result.warnings
        assert change.status == "INCOMPATIBLE" and change.delta is None
        for window in change.windows:
            assert not window.measured and window.event_count == window.reply_count == 0
            assert window.samples == (actual,)


@pytest.mark.parametrize(
    ("fields", "body", "owned"),
    [
        (b"Content-Length: 0", b"", True),
        (b"cOnTeNt-LeNgTh:\t003 \t", b"abc", True),
        (b"Content-Length: 3", b"ab", False),
        (b"Content-Length: 3", b"abcd", False),
        (b"Content-Length: 0", b"x", False),
        (b"Content-Length: 1", b"", False),
        (b"Content-Length: 0\r\ncontent-length: 0", b"", False),
        (b"Content-Length: 1\r\nContent-Length: 0", b"", False),
        (b"Content-Length: 0, 0", b"", False),
        (b"Content-Length: +0", b"", False),
        (b"Content-Length: ", b"", False),
        (b"Content-Length: " + b"0" * 5000, b"", False),
        (b"Transfer-Encoding: chunked", b"", False),
        (b"Content-Length: 0\r\nTRANSFER-encoding: identity", b"", False),
        (b"X-Content-Length: 1", b"x", False),
    ],
    ids=[
        "zero",
        "decimal-ows",
        "short",
        "long",
        "suffix",
        "missing-body",
        "duplicate",
        "conflict",
        "list",
        "signed",
        "empty",
        "overlong",
        "chunked",
        "unsupported",
        "unframed",
    ],
)
def test_only_exact_packet_local_http_framing_credits_bytes(
    fields: bytes, body: bytes, owned: bool
) -> None:
    packet = b"POST / HTTP/1.1" + _HOST_LINE + b"\r\n" + fields + b"\r\n\r\n" + body
    data, raw = _parsed_job(_pipeline([packet], [b"ok"]))
    result = compare_service_history(_admission(raw), (), version=VERSION, captures=(data,))
    (change,) = result.changes
    assert change.key.domain == "updates.example.test" and change.actual.outbound_count == 4
    if owned:
        assert change.actual.measured and change.actual.reply_count == 4
        assert change.actual.outbound_bytes == 4 * len(packet)
    else:
        _assert_unattributed(change.actual)
        assert not change.actual.inbound_count


def test_exact_length_body_that_looks_like_a_get_belongs_to_first_host() -> None:
    body = _F["http_request"](name="images.example.test")
    header = f"POST / HTTP/1.1\r\nHost: files.example.test\r\nContent-Length: {len(body)}\r\n\r\n"
    packet = header.encode("ascii") + body
    data, raw = _parsed_job(_pipeline([packet], [b"ok"]))
    result = compare_service_history(_admission(raw), (), version=VERSION, captures=(data,))
    (change,) = result.changes
    assert change.key.domain == "files.example.test"
    assert change.actual.measured and change.actual.reply_count == 4
    assert change.actual.request_median_bytes == len(packet)
    assert change.actual.outbound_bytes == 4 * len(packet)
    assert "AMBIGUOUS_HTTP_PAYLOAD" not in result.warnings


@pytest.mark.parametrize("exclude", [False, True], ids=["direct", "excluded"])
def test_request_shaped_body_cannot_supply_a_second_identity(exclude: bool) -> None:
    body = _F["http_request"](name="body.example.test")
    header = (
        f"POST / HTTP/1.1\r\nHost: files.example.test\r\nContent-Length: {len(body)}\r\n\r\n"
    ).encode("ascii")
    rows = []
    for i in range(4):
        rows.extend(_F["exchange"]([header, body], start=i * 1_000_000, client=43000 + i))
    rows.append((60_000_000, _F["frame"](port=123)))
    data, raw = _parsed_job(rows)
    assert [r["domain"] for r in raw["flow_records"] if r["domain"]] == [
        "files.example.test",
        "body.example.test",
    ] * 4
    if exclude:
        raw["allowlist"] = [
            {"type": "DOMAIN_SUFFIX", "value": "files.example.test", "description": "saved"}
        ]
    result = compare_service_history(_admission(raw), (), version=VERSION, captures=(data,))
    if exclude:
        assert not result.changes and "ALLOWLIST_OBSERVATION_EXCLUDED" in result.warnings
    else:
        assert [c.key.domain for c in result.changes] == ["files.example.test"]
        change = result.changes[0]
        assert change.actual.outbound_count == 4 and change.actual.inbound_count == 0
    assert result.rows == len(rows) and "NAME_UNAVAILABLE" in result.warnings


@pytest.mark.parametrize("reuse", [False, True], ids=["different-client", "same-tuple"])
def test_new_tcp_greeting_cannot_answer_a_request_before_reset(reuse: bool) -> None:
    frame = _F["frame"]
    request = _F["http_request"]()
    rows = []
    for i in range(8):
        response = b"HTTP/1.1 204 OK\r\n\r\n" if i < 7 else b""
        rows.extend(
            _F["exchange"]([request], start=i * 1_000_000, client=43000 + i, response=response)
        )
    reset = frame(
        tcp=True, port=8080, client=43007, flags=20, inbound=True, seq=201, ack=101 + len(request)
    )
    rows.append((7_100_000, reset))
    # A fresh handshake followed by a server greeting, but no new application send.
    for offset, flags, seq, ack, inbound, body in (
        (0, 2, 12000, 0, False, b""),
        (10, 18, 13000, 12001, True, b""),
        (20, 16, 12001, 13001, False, b""),
        (30, 24, 13001, 12001, True, b"Welcome\r\n"),
    ):
        packet = frame(
            body,
            tcp=True,
            port=8080,
            client=43007 if reuse else 43008,
            flags=flags,
            seq=seq,
            ack=ack,
            inbound=inbound,
        )
        rows.append((8_000_000 + offset, packet))
    rows.append((60_000_000, frame(port=123)))
    data, raw = _parsed_job(rows)
    result = compare_service_history(_admission(raw), (), version=VERSION, captures=(data,))
    assert result.diagnostic_only and "PRODUCER_COMPLETENESS_UNKNOWN" in result.warnings
    assert result.rows == 45 and result.dns_matches == 0
    (change,) = result.changes
    assert (change.key.protocol, change.key.port) == ("TCP", 8080)
    actual = change.actual
    assert actual.measured and actual.outbound_count == actual.event_count == 8
    assert actual.inbound_count == actual.reply_count == 7
    assert all(w.measured and w.reply_count == 7 for w in change.windows)
    assert "ORPHAN_REPLY" in result.warnings


def test_wrong_answer_address_never_joins_even_with_matching_host_and_time() -> None:
    data, raw = _fixture(5)
    result = compare_service_history(_admission(raw), (), version=VERSION, captures=(data,))
    assert result.dns_matches == 0 and "NO_CORROBORATING_DNS" in result.warnings
    (change,) = result.changes
    assert change.actual.outbound_count == 8 and change.actual.inbound_count == 8
    assert change.actual.event_count == change.actual.reply_count == 8
    assert change.status == "MISSING" and change.delta is None


def test_exact_capture_confirms_empty_controls_and_only_during_open_lease() -> None:
    data, raw = _fixture(5, _F["PEER"])
    target = _admission(raw)
    without = compare_service_history(target, (), version=VERSION)
    assert without.dns_matches == 0 and not without.changes
    assert {"PAYLOAD_UNAVAILABLE", "PCAP_NAMES_UNVERIFIED"} <= set(without.warnings)
    with_capture = compare_service_history(target, (), version=VERSION, captures=(data,))
    assert "PCAP_NAMES_UNVERIFIED" not in with_capture.warnings
    assert without.rows == with_capture.rows and without.windows == with_capture.windows
    assert without.baseline_statuses == with_capture.baseline_statuses
    # Sends occur at i seconds + 30 us; answer was at +100 us.
    assert with_capture.dns_matches == with_capture.changes[0].actual.dns_count == 5
    assert with_capture.changes[0].actual.reply_count == 8
    start = _F["EPOCH"] * 1_000_000
    matches = with_capture.changes[0].actual.dns
    assert len(matches) == 5
    assert [m.send_us - start for m in matches] == [i * 1_000_000 + 30 for i in range(1, 6)]
    assert {(m.peer, m.resolver) for m in matches} == {(_F["PEER"], _F["PEER"])}
    assert {(m.at_us - start, m.ttl_seconds, m.until_us - start) for m in matches} == {
        (100, 5, 5_000_100)
    }
    assert all(w.samples[-1].dns == matches for w in with_capture.changes[0].windows)
    assert compare_service_history(target, (), version=VERSION) == without
    with pytest.raises(ValueError, match="^SERVICE_BINDING$"):
        compare_service_history(target, (), version=VERSION, captures=(data + b"x",))
    raw["flow_records"][5]["domain"] = "other.example.test"
    with pytest.raises(ValueError, match="^SERVICE_DNS_MISMATCH$"):
        compare_service_history(_admission(raw), (), version=VERSION, captures=(data,))


def test_ambiguous_approved_send_keeps_dns_but_not_metrics_or_a_delta() -> None:
    shift = (START - _F["AS_OF"]) // timedelta(microseconds=1)
    captures = []
    sources = []
    for i, hours in enumerate((0, 12, 24)):
        data, source = _fixture(
            60, _F["PEER"], shift_us=shift + hours * 3_600_000_000, mixed=i == 2
        )
        source["id"] = f"approved-{i}"
        captures.append(data)
        sources.append(source)
    current, raw = _fixture(60, _F["PEER"], shift_us=shift + 86_520_000_000)
    args = world(kind="EVALUATION", target=raw, sources=3, reference_jobs=sources)
    snapshots = tuple(
        memory_snapshot(
            {s["id"]: s}, {}, s["id"], "APPROVAL", config("EVALUATION"), review("EVALUATION")
        )
        for s in sources
    )
    result = compare_service_history(
        dto.HistoricalAdmissionInput(**args),
        snapshots,
        version=VERSION,
        captures=(current, *captures),
    )
    (change,) = result.changes
    assert change.status == "INCOMPATIBLE" and change.delta is None and change.new_peers is None
    assert len(change.receipts) == 3 and all(s.measured for s in change.reference[:2])
    assert change.actual.measured and change.actual.reply_count == 8
    prior = change.reference[-1]
    _assert_unattributed(prior)
    assert prior.dns_count == prior.outbound_count == 4 and prior.inbound_count == 3
    assert prior.dns[0].send_us == prior.first_us
    for window in change.windows:
        assert not window.measured and window.event_count == window.reply_count == 0
        assert window.samples[-2:] == (prior, change.actual)


def test_ambiguous_payload_is_local_to_its_tuple_and_service() -> None:
    data, raw = _fixture(60, _F["PEER"], mixed=True)
    result = compare_service_history(_admission(raw), (), version=VERSION, captures=(data,))
    clean, affected = result.changes
    assert affected.key.domain == "updates.example.test" and affected.actual.inbound_count == 3
    assert affected.actual.outbound_count == affected.actual.dns_count == result.dns_matches == 4
    _assert_unattributed(affected.actual)
    assert clean.key.domain == "independent.example.test" and clean.actual.dns_count == 0
    assert "AMBIGUOUS_HTTP_PAYLOAD" not in clean.warnings
    request = _F["http_request"](name=clean.key.domain)
    assert clean.actual.outbound_bytes == 4 * len(request)
    assert clean.actual.inbound_bytes == 4 * len(b"HTTP/1.1 204 OK\r\n\r\n")
    assert all(w.measured and w.event_count == w.reply_count == 4 for w in clean.windows)
    raw["allowlist"] = [
        {"type": "DOMAIN_SUFFIX", "value": affected.key.domain, "description": "ignore first"}
    ]
    excluded = compare_service_history(_admission(raw), (), version=VERSION, captures=(data,))
    assert [c.key for c in excluded.changes] == [clean.key] and excluded.dns_matches == 0
    assert "ALLOWLIST_OBSERVATION_EXCLUDED" in excluded.warnings
    assert "AMBIGUOUS_HTTP_PAYLOAD" not in excluded.warnings


@pytest.mark.parametrize("same", [True, False])
def test_approved_dns_support_stays_with_its_receipt_and_reported_service(same: bool) -> None:
    shift = (START - _F["AS_OF"]) // timedelta(microseconds=1)
    prior, approved = _fixture(3600, _F["PEER"], shift_us=shift)
    approved["id"] = "approved"
    current, raw = _fixture(
        5,
        name="updates.example.test" if same else "another.example.test",
        shift_us=shift + 120_000_000,
    )
    args = world(kind="EVALUATION", target=raw, sources=1, reference_jobs=[approved])
    snapshot = memory_snapshot(
        {"approved": approved},
        {},
        "approved",
        "APPROVAL",
        config("EVALUATION"),
        review("EVALUATION"),
    )
    value = dto.HistoricalAdmissionInput(**args)
    result = compare_service_history(value, (snapshot,), version=VERSION, captures=(current, prior))
    (change,) = result.changes
    assert not change.actual.dns and len(change.reference) == int(same)
    assert result.dns_matches == (8 if same else 0)
    if same:
        assert change.reference[0].dns_count == 8 and change.status == "INSUFFICIENT"
    else:
        assert "NO_CORROBORATING_DNS" in result.warnings and change.status == "MISSING"
    assert (
        compare_service_history(value, (snapshot,), version=VERSION, captures=(prior, current))
        == result
    )
    target_only = compare_service_history(value, (snapshot,), version=VERSION, captures=(current,))
    assert target_only.changes[0].status == "MISSING" and not target_only.changes[0].reference
    assert "PCAP_NAMES_UNVERIFIED" in target_only.warnings and not target_only.dns_matches
