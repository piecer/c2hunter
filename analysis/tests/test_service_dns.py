"""Offline DNS corroboration using only in-memory synthetic capture fixtures."""

from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timedelta
from importlib import import_module
from importlib.util import find_spec
from ipaddress import ip_address

import pytest
from test_dns_c2_features import _answer, _name, _pair

from c2hunter_analysis._service_types import Lease
from c2hunter_analysis.behavior_baseline import BaselineBuildInput, BaselineScopeIdentity, HostEpoch
from c2hunter_analysis.c2_input import normalize_flows
from c2hunter_analysis.pcap import parse_pcap
from c2hunter_analysis.protocol_types import Part

type _Packet = tuple[int, bytes]
# The shared PCAP envelope fixture predates typed tests.
_cases = import_module("protocol_cases")
_capture: Callable[[tuple[_Packet, ...]], bytes] = _cases.capture
_frame: Callable[..., bytes] = _cases.frame
HOST: str = _cases.HOST
PEER: str = _cases.PEER
SENSOR: str = _cases.SENSOR
AS_OF: datetime = _cases.AS_OF
NETWORKS: tuple[str, ...] = _cases.NETWORKS
_NAME = "files.updates.test"
_IP = "192.0.2.4"
_RR = _answer(ip_address(_IP).packed, kind=1, ttl=3)
_START: int = _cases.EPOCH * 1_000_000
_SCOPE = BaselineScopeIdentity(
    "a" * 64,
    "EVALUATION",
    "logical-sensor",
    None,
    NETWORKS,
    60,
    (HostEpoch(HOST, "epoch"), HostEpoch("10.0.0.2", "other")),
    "behavior-window-v1",
)


def _packet(
    part: Part, *, host: str = HOST, peer: str = PEER, port: int = 53, tcp: bool = False
) -> _Packet:
    return part.at_us, _frame(
        part.data,
        client=part.client,
        host=host,
        peer=peer,
        port=port,
        tcp=tcp,
        inbound=not part.outbound,
    )


def _request(data: bytes) -> BaselineBuildInput:
    parsed = parse_pcap(
        data, sensor_id=SENSOR, internal_networks=NETWORKS, retain_packet_bytes=False
    )
    flows = normalize_flows(parsed.records, require_timestamp=True, service_v1=True)
    return BaselineBuildInput(
        _SCOPE, SENSOR, True, AS_OF, AS_OF + timedelta(seconds=60), tuple(flows), (), None
    )


def _resolve(data: bytes, request: BaselineBuildInput) -> tuple[Lease, ...]:
    assert find_spec("c2hunter_analysis._service_dns") is not None
    from c2hunter_analysis._service_dns import resolutions

    return resolutions(data, request)


def _leases(*packets: _Packet) -> tuple[Lease, ...]:
    data = _capture(packets)
    return _resolve(data, _request(data))


def test_direct_a_uses_exact_question_and_response_time() -> None:
    query, response = _pair(_NAME.upper(), kind=1, answers=(_RR,), lag=123)
    assert _leases(_packet(query), _packet(response)) == (
        Lease(HOST, _IP, _NAME, _START + 123, _START + 3_000_123, PEER, 3),
    )


def test_every_packet_must_match_the_original_directional_job_in_capture_order() -> None:
    query, response = _pair(_NAME, kind=1, answers=(_RR,))
    app = _frame(_cases.http_request(name=_NAME), peer=_IP, tcp=True, port=8080)
    data = _capture((_packet(query), _packet(response), (1_000, app)))
    original = _request(data)
    q, r, other = original.flows
    assert len(_resolve(data, original)) == 1
    for changed in (
        replace(other, sensor_id="other"),
        replace(other, timestamp=other.timestamp + timedelta(microseconds=1)),
        replace(other, source_ip="10.0.0.2"),
        replace(other, destination_ip="192.0.2.3"),
        replace(other, source_port=42001),
        replace(other, destination_port=8000),
        replace(other, protocol="UDP"),
        replace(other, direction="INBOUND"),
        replace(other, total_bytes=other.total_bytes + 1),
        replace(other, packet_count=2),
        replace(other, duration_seconds=1),
        replace(other, bidirectional=True),
        replace(other, payload_length=1),
        replace(other, payload_hash=q.payload_hash),
        replace(other, domain="other.test"),
    ):
        with pytest.raises(ValueError, match="^SERVICE_DNS_MISMATCH$"):
            _resolve(data, replace(original, flows=(q, r, changed)))
    for mismatch in (
        replace(original, flows=(q, r)),
        replace(original, flows=(q, r, other, other)),
        replace(original, flows=(r, q, other)),
        replace(original, event_end=AS_OF),
        replace(original, event_start=r.timestamp),
        replace(original, scope=replace(_SCOPE, kind="OPERATIONAL")),
        replace(original, scope=replace(_SCOPE, hosts=(HostEpoch("10.0.0.2", "other"),))),
        replace(original, sensor_alias_asserted=False),
    ):
        with pytest.raises(ValueError, match="^SERVICE_DNS_MISMATCH$"):
            _resolve(data, mismatch)


def test_request_must_start_the_observed_client_stream_without_a_gap_or_close() -> None:
    from c2hunter_analysis._service_dns import capture_observations

    payload = _cases.http_request(name=_NAME)
    syn, syn_ack, ack, send = _cases.exchange([payload], client=41000, response=b"")
    greeting = _frame(b"welcome", tcp=True, port=8080, inbound=True, seq=201, ack=101)
    reset = _frame(tcp=True, port=8080, inbound=True, flags=20, seq=201, ack=101)
    gap = _frame(payload, tcp=True, port=8080, seq=102, ack=201, flags=24)
    for packets in (
        (send,),
        (syn, syn_ack, ack, (30, gap)),
        (syn, syn_ack, ack, (25, greeting), send),
        (syn, syn_ack, ack, (25, reset), send),
        (syn, syn_ack, ack, (11_000_000, send[1])),
    ):
        data = _capture(packets)
        original = _request(data)
        saved = original.flows[-1]
        assert saved.domain == _NAME
        projected, _ = capture_observations(data, original)
        assert projected.flows[-1] == replace(saved, domain=None)
        assert original == _request(data)


def test_capture_preserves_inbound_conflicts_and_never_repairs_or_replaces_a_saved_name() -> None:
    from c2hunter_analysis._service_dns import capture_observations

    reply = b"HTTP/1.1 200 OK\r\nHost: other.test\r\n\r\n"
    packets = tuple(_cases.exchange([_cases.http_request(name=_NAME)], response=reply))
    data = _capture(packets)
    original = _request(data)
    *controls, send, inbound = original.flows
    assert (send.domain, inbound.domain) == (_NAME, "other.test")
    missing = replace(send, domain=None)
    projected, _ = capture_observations(
        data, replace(original, flows=(*controls, missing, inbound))
    )
    assert projected.flows[-2:] == (missing, inbound)
    # Even an unsupported packet must match the exact producer before its name is omitted.
    standalone = _capture((packets[-2],))
    wrong = replace(send, domain="other.test")
    with pytest.raises(ValueError, match="^SERVICE_DNS_MISMATCH$"):
        capture_observations(standalone, replace(original, flows=(wrong,)))


def test_payload_uncertainty_marks_only_the_confirmed_ordinal_without_changing_the_flow() -> None:
    from c2hunter_analysis._service_dns import capture_observations

    first = _cases.http_request(name=_NAME)
    combined = first + _cases.http_request(name="other.test")
    data = _capture(
        (
            *_cases.exchange([first], client=41000),
            *_cases.exchange([combined], client=41001, start=1_000_000),
        )
    )
    original = _request(data)
    projected, facts = capture_observations(data, original)
    assert facts.ambiguous_http_ordinals == frozenset({8})
    assert projected.flows[3] is original.flows[3] and projected.flows[8] is original.flows[8]
    assert projected.flows[8].domain == _NAME and projected.flows[8].payload_length == len(combined)
    assert original == _request(data)
    unnamed = replace(original.flows[8], domain=None)
    missing = replace(original, flows=(*original.flows[:8], unnamed, original.flows[9]))
    unconfirmed, facts = capture_observations(data, missing)
    assert unconfirmed.flows[8] is unnamed and not facts.ambiguous_http_ordinals


def test_complete_capture_limits_apply_before_any_dns_filter() -> None:
    q, r = _pair(_NAME, kind=1, answers=(_RR,))
    pair = (_packet(q), _packet(r))
    controls = tuple((200, _frame(port=8080, tcp=True, inbound=bool(i % 2))) for i in range(128))
    assert len(_leases(*pair, *controls)) == 1
    data = _capture(pair)
    request = _request(data)
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        _resolve(_capture((*pair, *controls, controls[0])), request)
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        _resolve(_capture(pair + (controls[0],) * 4095), request)
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        _resolve(data, replace(request, flows=request.flows * 2048 + request.flows[:1]))
    large = (300, _frame(b"a" * 32768, port=8080, tcp=True))
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        _resolve(_capture(pair + (large,) * 32), request)
    with pytest.raises(ValueError, match="^SERVICE_DNS_MISMATCH$"):
        _resolve(_cases.capture(pair, precision=0xA1B23C4D), request)
    with pytest.raises(ValueError, match="^SERVICE_DNS_MISMATCH$"):
        _resolve(_capture((*pair, (300, _frame(peer="10.0.0.2")))), request)


def test_one_question_and_one_response_per_exact_udp_transaction_in_this_capture() -> None:
    query, response = _pair(_NAME, kind=1, answers=(_RR,), lag=10_000_000)
    q, r = _packet(query), _packet(response)
    assert _leases(q, r) == (
        Lease(HOST, _IP, _NAME, _START + 10_000_000, _START + 13_000_000, PEER, 3),
    )
    for packets in (
        (r,),  # no question borrowed from the previous call
        (q,),
        (q, q, r),
        (q, r, r),
        (q, r, (20_000_001, q[1])),  # reuse outside the lag window still counts
        (q, (0, r[1])),
        (q, (10_000_001, r[1])),
        (r, (10_000_001, q[1])),
        (q, _packet(response, host="10.0.0.2")),
        (q, _packet(response, peer="203.0.113.2")),
        (q, _packet(replace(response, client=40001))),
        (_packet(query, port=5353), _packet(response, port=5353)),
        (_packet(query, tcp=True), _packet(response, tcp=True)),
        (_packet(_pair(_NAME, index=1, kind=1)[0]), r),
        (_packet(_pair("sibling.updates.test", kind=1)[0]), r),
        (_packet(_pair(_NAME, kind=28)[0]), r),
    ):
        assert _leases(*packets) == ()
    # Same ID on another resolver or question does not duplicate this question.
    sibling = _packet(_pair("sibling.updates.test", kind=1)[0])
    assert _leases(q, _packet(query, peer="203.0.113.2"), sibling, r) == _leases(q, r)


def test_each_direct_address_gets_only_its_own_explicit_positive_ttl() -> None:
    first, second = "2001:db8::3", "2001:db8::4"
    answers = (
        _answer(ip_address(first).packed, kind=28, ttl=2, owner=_name(_NAME.upper())),
        _answer(ip_address(second).packed, kind=28, ttl=1),
    )
    q6, r6 = _pair(_NAME, kind=28, answers=answers, lag=1)
    q4, r4 = _pair(_NAME, kind=1, answers=(_RR,))
    assert _leases(_packet(q4), _packet(q6), _packet(r6), _packet(r4)) == (
        Lease(HOST, first, _NAME, _START + 1, _START + 2_000_001, PEER, 2),
        Lease(HOST, second, _NAME, _START + 1, _START + 1_000_001, PEER, 1),
        Lease(HOST, _IP, _NAME, _START + 100, _START + 3_000_100, PEER, 3),
    )
    address = ip_address(_IP).packed
    for records in (
        (),
        (_answer(address, kind=1, ttl=0),),
        (_answer(address, kind=1, ttl=1 << 31),),
        (_RR, _answer(address, kind=1, ttl=4)),
        (_RR, _answer(address, kind=1, owner=_name("other.test"))),
        (_answer(_name("alias.test"), kind=5), _RR),
    ):
        query, reply = _pair(_NAME, kind=1, answers=records)
        assert not _leases(_packet(query), _packet(reply))
    for query, reply in (
        _pair(_NAME),  # TXT
        _pair(_NAME, kind=1, answers=(), rcode=3),
        _pair("_files.updates.test", kind=1, answers=(_RR,)),
    ):
        assert not _leases(_packet(query), _packet(reply))


def test_a_new_response_retires_the_previous_set_without_revival() -> None:
    first = _pair(_NAME, kind=1, answers=(_RR,))
    old = tuple(map(_packet, first))
    next_ip = "192.0.2.5"
    rr = _answer(ip_address(next_ip).packed, kind=1, ttl=1)
    query, reply = _pair(_NAME, kind=1, index=1, answers=(rr,))
    other = "203.0.113.2"
    cutoff = _START + 1_000_100
    retired = Lease(HOST, _IP, _NAME, _START + 100, cutoff, PEER, 3)
    assert _leases(*old, _packet(query, peer=other), _packet(reply, peer=other)) == (
        retired,
        Lease(HOST, next_ip, _NAME, cutoff, cutoff + 1_000_000, other, 1),
    )
    # Refreshed responses start a new open interval, even for an unchanged peer.
    refresh = _pair(_NAME, kind=1, index=1, answers=(_RR,))
    assert _leases(*old, *map(_packet, refresh)) == (
        retired,
        Lease(HOST, _IP, _NAME, cutoff, cutoff + 3_000_000, PEER, 3),
    )
    zero = _answer(ip_address(_IP).packed, kind=1, ttl=0)
    for later in (
        _pair(_NAME, kind=1, index=1, answers=(zero,)),
        _pair(_NAME, kind=1, index=1, answers=()),
        _pair(_NAME, kind=28, index=1, answers=(), rcode=3),
        (reply,),
        (query, reply, reply),
        (query, query, reply),
        (query, reply, replace(reply, client=41001)),  # same-time ambiguity
    ):
        assert _leases(*old, *map(_packet, later)) == (retired,)
    # NODATA is type-specific, unlike NXDOMAIN; siblings and other hosts are independent.
    for unrelated in (
        _pair(_NAME, kind=28, index=1, answers=()),
        _pair("other.updates.test", kind=1, index=1, answers=()),
    ):
        assert _leases(*old, *map(_packet, unrelated)) == _leases(*old)
    other_host = tuple(_packet(p, host="10.0.0.2") for p in (query, reply))
    assert _leases(*old, *other_host) == (
        *_leases(*old),
        Lease("10.0.0.2", next_ip, _NAME, cutoff, cutoff + 1_000_000, PEER, 1),
    )


def test_unsupported_responses_can_only_shorten_not_create_or_disambiguate_a_lease() -> None:
    prior = tuple(map(_packet, _pair(_NAME, kind=1, answers=(_RR,))))
    cname = _answer(_name("alias.test"), kind=5)
    q, r = _pair(_NAME, kind=1, index=1, answers=(cname,))
    later = tuple(map(_packet, _pair(_NAME, kind=1, index=2, answers=(_RR,))))
    assert _leases(*prior, _packet(q), _packet(r), *later) == (
        Lease(HOST, _IP, _NAME, _START + 100, _START + 1_000_100, PEER, 3),
        Lease(HOST, _IP, _NAME, _START + 2_000_100, _START + 5_000_100, PEER, 3),
    )
    other = tuple(_packet(p, host="10.0.0.2") for p in (q, r))
    assert _leases(*prior, *other) == _leases(*prior)
    # The same resolver/client/ID also sent a non-direct answer. No unique reply.
    _, direct = _pair(_NAME, kind=1, index=1, answers=(_RR,), lag=1)
    assert not _leases(_packet(q), _packet(direct), _packet(r))
    assert not _leases(_packet(q), _packet(r), _packet(replace(direct, at_us=r.at_us)))


def test_answer_expansion_is_bounded_before_pairing_or_deduplication() -> None:
    answers = tuple(_answer(ip_address(f"192.0.2.{i}").packed, kind=1) for i in range(1, 65))
    query, reply = _pair(_NAME, kind=1, answers=answers)
    _, orphan = _pair("other.test", kind=1, answers=answers, index=1)
    boundary = (_packet(query), _packet(reply)) + (_packet(orphan),) * 63
    assert len(_leases(*boundary)) == 64
    _, extra = _pair("extra.test", kind=1, answers=(_RR,), index=2)
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        _leases(*boundary, _packet(extra))
    _, large = _pair("other.test", kind=1, answers=(*answers, _RR), index=1)
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        _leases(_packet(query), _packet(reply), _packet(large))


def test_internal_resolver_answers_are_charged_but_never_supply_leases() -> None:
    answers = tuple(_answer(ip_address(f"192.0.2.{i}").packed, kind=1) for i in range(1, 65))
    query, reply = _pair(_NAME, kind=1, answers=answers)
    incoming = (0, _frame(query.data, client=53, port=query.client, inbound=True))
    outgoing = (100, _frame(reply.data, client=53, port=reply.client))
    assert _leases(incoming, outgoing) == ()
    _, large = _pair(_NAME, kind=1, answers=(*answers, _RR))
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        _leases(incoming, (100, _frame(large.data, client=53, port=large.client)))


def test_one_answer_budget_covers_both_roles_and_counts_each_datagram_once() -> None:
    answers = tuple(_answer(ip_address(f"192.0.2.{i}").packed, kind=1) for i in range(1, 65))
    query, reply = _pair(_NAME, kind=1, answers=answers)
    internal = (200, _frame(reply.data, client=53, port=reply.client))
    both = (300, _frame(reply.data, client=53, port=53))
    boundary = (_packet(query), _packet(reply)) + (internal,) * 62 + (both,)
    assert len(_leases(*boundary)) == 64
    _, extra = _pair("extra.test", kind=1, answers=(_RR,), index=1)
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        _leases(*boundary, _packet(extra))


def test_host_name_leases_are_bounded_across_transactions_before_service_filtering() -> None:
    answers = tuple(_answer(ip_address(f"192.0.2.{i}").packed, kind=1) for i in range(1, 65))
    rows = [_packet(p) for i in range(2) for p in _pair(_NAME, index=i, kind=1, answers=answers)]
    assert len(_leases(*rows)) == 128
    more = tuple(_packet(p) for p in _pair(_NAME, index=2, kind=1, answers=(_RR,)))
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        _leases(*rows, *more)


def test_excluded_ip_cannot_supply_corroboration_or_keep_an_old_answer_alive() -> None:
    old = tuple(map(_packet, _pair(_NAME, kind=1, answers=(_RR,))))
    other = "203.0.113.2"
    later = _pair(_NAME, kind=1, answers=(_RR,), index=1)
    data = _capture((*old, *(_packet(p, peer=other) for p in later)))
    request = _request(data)
    assert _resolve(data, replace(request, trusted_peers=(other,))) == (
        Lease(HOST, _IP, _NAME, _START + 100, _START + 1_000_100, PEER, 3),
    )
    assert not _resolve(data, replace(request, trusted_peers=(_IP,)))


def test_packet_qualification_metadata_cannot_drift_behind_a_matching_tuple() -> None:
    pair = tuple(map(_packet, _pair(_NAME, kind=1, answers=(_RR,))))
    syn = _frame(port=8080, tcp=True, flags=2, ack=0, seq=100)
    data = _capture((*pair, (200, syn)))
    request = _request(data)
    q, r, control = request.flows
    assert len(_resolve(data, request)) == 1
    for changed in (
        replace(control, tcp_flags={"ack": 1}),
        replace(control, tcp_flags_observed=False),
        replace(control, tcp_syn_count=0),
        replace(control, tcp_syn_only_observations=((0, 101),)),
        replace(control, tcp_syn_only_observations_truncated=True),
        replace(control, packet_sizes=(control.total_bytes - 1,)),
    ):
        with pytest.raises(ValueError, match="^SERVICE_DNS_MISMATCH$"):
            _resolve(data, replace(request, flows=(q, r, changed)))
