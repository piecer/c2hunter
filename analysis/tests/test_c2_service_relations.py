"""Offline attribution of synthetic directional metadata to approved streams."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from importlib.util import find_spec
from ipaddress import IPv4Address, IPv6Address, ip_address
from uuid import UUID

import pytest

from c2hunter_analysis import behavior_baseline as baseline
from c2hunter_analysis._service_types import Event, Key, Lease, Period
from c2hunter_analysis.domain import AllowlistEntry, Flow

_START = datetime(1970, 1, 1, tzinfo=UTC)
_HOST = "10.0.0.1"
_PEER = "192.0.2.1"
_OTHER = "192.0.2.2"
_NAME = "sync.office.test"
_SCOPE = baseline.BaselineScopeIdentity(
    "a" * 64,
    "EVALUATION",
    "logical",
    None,
    ("10.0.0.0/8",),
    60,
    (baseline.HostEpoch(_HOST, "epoch-1"),),
    "behavior-window-v1",
)


def _sends(peer: str = _PEER, *, offset: int = 0) -> tuple[Flow, ...]:
    return tuple(
        Flow(
            "local",
            _START + timedelta(seconds=i, microseconds=offset),
            _HOST,
            peer,
            45000,
            443,
            "tcp",
            "OUTBOUND",
            total_bytes=80,
            payload_length=20,
            domain=_NAME,
        )
        for i in range(1, 9)
    )


def _request(*rows: Flow, receipt: str | None = None) -> baseline.BaselineBuildInput:
    return baseline.BaselineBuildInput(
        _SCOPE, "local", True, _START, _START + timedelta(seconds=60), rows, (), receipt
    )


def _windows(request: baseline.BaselineBuildInput) -> tuple[baseline.BehaviorWindow, ...]:
    return tuple(
        p.window
        for p in baseline.build_behavior_windows(request).profiles
        if p.eligible_for_reference and p.window is not None
    )


def _period(
    request: baseline.BaselineBuildInput,
    *,
    entries: tuple[AllowlistEntry, ...] = (),
    leases: tuple[Lease, ...] = (),
) -> Period:
    from c2hunter_analysis.service_relations import service_period

    return service_period(request, windows=_windows(request), entries=entries, leases=leases)


def test_exact_service_spans_only_admitted_peers_and_keeps_source_identity() -> None:
    assert find_spec("c2hunter_analysis.service_relations") is not None
    from c2hunter_analysis.service_relations import service_period

    other = tuple(replace(f, domain="Sync.OFFICE.test.") for f in _sends(_OTHER, offset=1))
    request = _request(*other, *_sends(), *_sends("192.0.2.3"), receipt=str(UUID(int=1)))
    windows = tuple(w for w in _windows(request) if w.key.peer_ip in {_PEER, _OTHER})
    assert len(windows) == 2
    period = service_period(request, windows=windows, entries=())
    assert isinstance(period, Period)
    assert (period.start_us, period.end_us, period.receipt) == (
        0,
        60_000_000,
        request.source_receipt_id,
    )
    assert "PRODUCER_COMPLETENESS_UNKNOWN" in period.warnings
    (series,) = period.series
    assert series.key == Key("logical", _HOST, "epoch-1", "TCP", 443, _NAME)
    assert not series.warnings
    assert series.events == tuple(
        Event(i * 1_000_000 + tick, peer, 45000, True, 20)
        for i in range(1, 9)
        for tick, peer in enumerate((_PEER, _OTHER))
    )
    reversed_job = replace(request, flows=request.flows[::-1])
    assert service_period(reversed_job, windows=windows[::-1], entries=()) == period


def test_repeated_saas_endpoints_are_parsed_per_literal_not_per_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from c2hunter_analysis import domain, service_relations

    sends = tuple(replace(f, protocol="UDP") for peer in (_PEER, _OTHER) for f in _sends(peer))
    job = _request(*sends, *map(_reply, sends))
    windows = _windows(job)
    expected = service_relations.service_period(job, windows=windows, entries=())
    (series,) = expected.series
    assert len(series.events) == len(job.flows) and not series.warnings
    parsed: list[str] = []

    def parse(value: str) -> IPv4Address | IPv6Address:
        parsed.append(value)
        return ip_address(value)

    monkeypatch.setattr(service_relations, "ip_address", parse)
    monkeypatch.setattr(domain, "ip_address", parse)
    for _ in range(2):
        parsed.clear()
        assert service_relations.service_period(job, windows=windows, entries=()) == expected
        # Raw peer scope and full-job qualification validate independently in every job.
        assert sorted(parsed) == sorted([_HOST, _PEER, _PEER, _OTHER, _OTHER])


def test_saas_name_normalization_reuses_only_exact_spellings_within_a_job(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from c2hunter_analysis import service_relations

    alias = "Sync.Office.Test."
    invalid = "sync..office.test"
    rows = tuple(
        replace(f, domain=label, source_port=client)
        for peer in (_PEER, _OTHER)
        for client, label in enumerate((_NAME, alias, invalid), 45000)
        for f in _sends(peer)
    )
    job = _request(*rows)
    windows = _windows(job)
    normalize = service_relations._domain_key
    checked: list[str] = []

    def record(value: str, *, policy: bool) -> str | None:
        checked.append(value)
        return normalize(value, policy=policy)

    monkeypatch.setattr(service_relations, "_domain_key", record)
    for flows in (rows, rows[::-1]):
        checked.clear()
        result = service_relations.service_period(
            replace(job, flows=flows), windows=windows, entries=()
        )
        (series,) = result.series
        assert series.key.domain == _NAME and len(series.events) == 32 and not series.warnings
        assert "NAME_UNAVAILABLE" in result.warnings
        assert sorted(checked) == sorted([_NAME, alias, invalid])


def test_eligible_profile_still_requires_full_context_tcp_qualification() -> None:
    rows = tuple(replace(row, tcp_flags_observed=True) for row in _sends())
    job = _request(*rows)
    assert len(_windows(job)) == 1
    result = _period(job)
    assert not result.series
    assert "UNQUALIFIED" in result.warnings
    # Control metadata matters to qualification but never contributes a send.
    control = replace(
        rows[0],
        timestamp=_START,
        tcp_syn_count=1,
        tcp_syn_only_count=1,
        payload_length=0,
        domain=None,
    )
    unrelated = replace(control, source_port=45001)
    assert not _period(_request(*rows, unrelated)).series
    (series,) = _period(_request(*rows, control)).series
    assert len(series.events) == len(rows) and not series.warnings


@pytest.mark.parametrize(
    "parameter,value,expected",
    [
        ("tcp_allow_legacy_without_flags", False, {_OTHER}),
        ("tcp_require_established_outbound", True, {_PEER}),
        ("tcp_session_gating_enabled", False, {_PEER, _OTHER}),
        ("tcp_allow_legacy_without_flags", True, {_PEER, _OTHER}),
    ],
)
def test_saved_tcp_policy_can_narrow_but_not_widen_default_qualification(
    parameter: str, value: bool, expected: set[str]
) -> None:
    from c2hunter_analysis.service_relations import service_period

    # Legacy, observed outbound SYN only, and observed flags without a session.
    initiated = tuple(replace(f, tcp_flags_observed=True) for f in _sends(_OTHER))
    unqualified = tuple(replace(f, tcp_flags_observed=True) for f in _sends("192.0.2.3"))
    control = replace(
        initiated[0],
        timestamp=_START,
        domain=None,
        payload_length=0,
        tcp_syn_count=1,
        tcp_syn_only_count=1,
    )
    request = _request(*_sends(), *initiated, *unqualified, control)
    windows = _windows(request)
    assert len(windows) == 3
    default = service_period(request, windows=windows, entries=())
    (base,) = default.series
    assert {e.peer for e in base.events} == {_PEER, _OTHER}
    result = service_period(
        request, windows=windows, entries=(), tcp_parameters=((parameter, value),)
    )
    (series,) = result.series
    assert {e.peer for e in series.events} == expected
    assert len(series.events) == len(expected) * 8 and not series.warnings
    assert "UNQUALIFIED" in result.warnings


@pytest.mark.parametrize("label", [None, "-", "unknown", "sync..test", _PEER, "2001:db8::1"])
def test_only_direct_valid_multilabel_names_identify_services(label: str | None) -> None:
    rows = (replace(f, domain=label, certificate_fingerprint="1234") for f in _sends())
    result = _period(_request(*rows))
    assert not result.series and "NAME_UNAVAILABLE" in result.warnings


def test_only_known_singleton_directional_lengths_are_events() -> None:
    row = _sends()[0]
    unavailable = (
        replace(row, duration_seconds=0.01),
        replace(row, packet_count=2),
        replace(row, bidirectional=True),
        replace(row, payload_length=None),
        replace(row, payload_length=row.total_bytes + 1),
        replace(row, direction="UNKNOWN"),
        replace(row, payload_length=0),
        replace(row, source_port=None),
        replace(row, source_port=0),
    )
    job = _request(*unavailable)
    assert len(_windows(job)) == 1
    result = _period(job)
    assert not result.series and "PAYLOAD_UNAVAILABLE" in result.warnings
    mixed = _period(_request(*unavailable, replace(row, payload_length=row.total_bytes)))
    (series,) = mixed.series
    assert series.events == (Event(1_000_000, _PEER, 45000, True, 80),)
    assert "PAYLOAD_UNAVAILABLE" in series.warnings


@pytest.mark.parametrize("protocol,port", [("TCP", 0), ("OTHER", 443)])
def test_unsupported_service_identity_is_not_a_key(protocol: str, port: int) -> None:
    rows = tuple(replace(f, protocol=protocol, destination_port=port) for f in _sends())
    job = _request(*rows)
    assert len(_windows(job)) == 1
    assert not _period(job).series


def _reply(send: Flow, *, delay_us: int = 100) -> Flow:
    return replace(
        send,
        timestamp=send.timestamp + timedelta(microseconds=delay_us),
        source_ip=send.destination_ip,
        destination_ip=send.source_ip,
        source_port=send.destination_port,
        destination_port=send.source_port,
        direction="INBOUND",
        payload_length=36,
        domain=None,
    )


def test_reply_needs_a_prior_named_send_on_the_exact_inverse_tuple() -> None:
    sends = _sends()
    reply = _reply(sends[0])
    others = (
        replace(reply, source_ip=_OTHER),
        replace(reply, destination_port=45001),
        replace(reply, source_port=8443),
        replace(reply, protocol="UDP"),
        replace(reply, timestamp=_START),
    )
    named = replace(_reply(sends[1]), domain=_NAME.upper() + ".")
    period = _period(_request(named, *others, *sends[::-1], reply))
    assert period.receipt is None and "ORPHAN_REPLY" in period.warnings
    (series,) = period.series
    assert tuple(e for e in series.events if not e.outbound) == (
        Event(1_000_100, _PEER, 45000, False, 36),
        Event(2_000_100, _PEER, 45000, False, 36),
    )
    assert len(series.events) == 10
    assert not _period(_request(named, *(replace(f, domain=None) for f in sends))).series


@pytest.mark.parametrize("kind", ["fin", "rst", "syn", "syn-ack"])
def test_empty_tcp_boundary_blocks_only_later_unowned_replies(kind: str) -> None:
    sends = _sends()
    last = sends[-1]
    opening = replace(
        last,
        timestamp=_START,
        domain=None,
        payload_length=0,
        tcp_flags_observed=True,
        tcp_syn_count=1,
        tcp_syn_only_count=1,
    )
    control = replace(_reply(last), payload_length=0, tcp_flags_observed=True)
    boundary = {
        "fin": replace(control, tcp_flags={"fin": 1}),
        "rst": replace(control, tcp_rst_count=1),
        "syn": replace(opening, timestamp=control.timestamp),
        "syn-ack": replace(control, tcp_syn_ack_count=1),
    }[kind]
    other = _sends(_OTHER)
    clean = replace(last, source_port=45001)
    job = _request(
        opening,
        *sends,
        _reply(sends[0]),
        *other,
        clean,
        boundary,
        _reply(last),  # Time tied with the boundary: ownership is uncertain.
        _reply(last, delay_us=200),
        _reply(other[-1], delay_us=200),
        _reply(clean, delay_us=200),
    )
    period = _period(job)
    assert period == _period(replace(job, flows=job.flows[::-1]))
    (series,) = period.series
    assert tuple(e for e in series.events if not e.outbound) == (
        Event(1_000_100, _PEER, 45000, False, 36),
        Event(8_000_200, _PEER, 45001, False, 36),
        Event(8_000_200, _OTHER, 45000, False, 36),
    )
    assert not series.warnings and "ORPHAN_REPLY" in period.warnings


@pytest.mark.parametrize("inbound", [True, False])
@pytest.mark.parametrize("next_is_reply", [True, False])
@pytest.mark.parametrize(
    "client,service,flag,blocked",
    [
        (45000, 443, "rst", True),
        (45001, 443, "rst", False),
        (None, 443, "rst", True),
        (None, 443, "fin", True),
        (45000, None, "syn", True),
        (None, None, "rst", True),
        (0, 0, "fin", True),
        (45001, None, "syn", False),
        (None, 8443, "rst", False),
        (None, None, "ack", False),
    ],
)
def test_empty_tcp_control_fences_only_possible_tuples(
    inbound: bool,
    next_is_reply: bool,
    client: int | None,
    service: int | None,
    flag: str,
    blocked: bool,
) -> None:
    from c2hunter_analysis.service_windows import compare_periods

    sends = _sends()
    last = sends[-1]
    opening = replace(
        last,
        timestamp=_START,
        domain=None,
        payload_length=0,
        tcp_flags_observed=True,
        tcp_syn_count=1,
        tcp_syn_only_count=1,
    )
    # Even a policy-filtered FIN can separate connections, never identify one.
    control = replace(
        _reply(last) if inbound else last,
        timestamp=last.timestamp + timedelta(milliseconds=100),
        source_port=service if inbound else client,
        destination_port=client if inbound else service,
        payload_length=0,
        domain="filtered.test" if flag == "fin" else None,
        tcp_flags_observed=True,
        tcp_flags={flag: 1},
        tcp_rst_count=int(flag == "rst"),
        tcp_syn_count=int(flag == "syn"),
    )
    later = _reply(last, delay_us=200_000)
    following = later if next_is_reply else replace(last, timestamp=later.timestamp)
    udp = tuple(replace(s, protocol="UDP") for s in sends)
    job = _request(opening, *sends, control, following, *udp, _reply(udp[-1], delay_us=200_000))
    entries = (AllowlistEntry("DOMAIN_SUFFIX", "filtered.test", "1"),)
    period = _period(job, entries=entries)
    assert period == _period(replace(job, flows=job.flows[::-1]), entries=entries)
    tcp, clean = compare_periods(period, ())
    assert clean.actual.measured and clean.actual.reply_count == 1
    assert tcp.actual.outbound_count == (8 if next_is_reply else 9)
    assert tcp.actual.reply_count == int(next_is_reply and not blocked)
    assert tcp.actual.inbound_count == tcp.actual.reply_count
    assert tcp.actual.measured == (next_is_reply or not blocked)
    if blocked and not next_is_reply:
        assert "AMBIGUOUS_TUPLE" in tcp.warnings and tcp.actual.median_us is None
        assert all(not w.measured and not w.event_count and not w.reply_count for w in tcp.windows)


@pytest.mark.parametrize("replies", [False, True])
@pytest.mark.parametrize("gap_ms", [20, 100])
def test_reused_tuple_preserves_direct_facts_but_never_merges_bursts(
    replies: bool, gap_ms: int
) -> None:
    from c2hunter_analysis.service_windows import compare_periods

    sends = _sends()
    last = sends[-1]
    # Test both sides of the ordinary 50 ms coalescing gap.
    restart = replace(
        last,
        timestamp=last.timestamp + timedelta(milliseconds=10),
        domain=None,
        payload_length=0,
        tcp_flags_observed=True,
        tcp_syn_only_count=1,
        tcp_syn_count=1,
    )
    fresh = replace(last, timestamp=last.timestamp + timedelta(milliseconds=gap_ms))
    other = tuple(replace(f, domain="unaffected.test") for f in _sends(_OTHER))
    responses = (_reply(last), _reply(fresh)) if replies else ()
    job = _request(*sends, restart, fresh, *responses, *other, _reply(other[0]))
    period = _period(job)
    assert period == _period(replace(job, flows=job.flows[::-1]))
    affected, clean = compare_periods(period, ())
    assert clean.actual.measured and clean.actual.reply_count == 1
    assert affected.actual.outbound_count == 9 and affected.actual.inbound_count == len(responses)
    assert not affected.actual.measured and affected.actual.median_us is None
    assert all(not w.measured and not w.event_count and not w.reply_count for w in affected.windows)
    assert "AMBIGUOUS_TUPLE" in affected.warnings


@pytest.mark.parametrize("case", ["unknown", "conflicting", "invalid", "aggregate", "reverse"])
def test_isolate_ambiguous_tuple_without_erasing_other_clients(case: str) -> None:
    sends = _sends()
    clean = replace(sends[-1], source_port=45001, domain="other.office.test")
    extra = {
        "unknown": replace(sends[2], domain=None),
        "conflicting": replace(sends[2], domain="second.office.test"),
        "invalid": replace(sends[2], domain="-"),
        "aggregate": replace(sends[2], packet_count=2),
        "reverse": replace(_reply(sends[2]), domain="second.office.test"),
    }[case]
    job = _request(*sends, _reply(sends[3]), clean, _reply(clean), extra)
    period = _period(job)
    assert period == _period(replace(job, flows=job.flows[::-1]))
    by_name = {s.key.domain: s for s in period.series}
    affected = by_name[_NAME]
    assert len(affected.events) == 8 and all(e.outbound for e in affected.events)
    assert affected.warnings
    assert ("second.office.test" in by_name) == (case == "conflicting")
    unaffected = by_name["other.office.test"]
    assert not unaffected.warnings and len(unaffected.events) == 2


@pytest.mark.parametrize("protocol", ["TCP", "UDP"])
def test_either_dns_port_is_charged_but_never_owns_evidence(protocol: str) -> None:
    clean = tuple(replace(f, protocol=protocol, destination_port=40000) for f in _sends())
    serving = replace(clean[0], source_port=53, domain="answer.test")
    querying = tuple(replace(f, destination_port=53) for f in clean)
    # The local resolver shares a peer and remote port with an unrelated client.
    rows = (*clean, _reply(clean[0]), serving, _reply(serving), *querying, _reply(querying[0]))
    period = _period(_request(*rows))
    assert period.series == _period(_request(*clean, _reply(clean[0]))).series
    (series,) = period.series
    assert len(series.events) == 9 and not series.warnings
    assert "COMMON_SERVICES_EXCLUDED" in period.warnings
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        _period(_request(*clean, *((serving,) * 120), _reply(serving)))


@pytest.mark.parametrize("kind,value", [("IP", _PEER), ("CIDR", "192.0.2.0/31")])
def test_peer_exclusions_and_common_services_are_scoped(kind: str, value: str) -> None:
    common = [replace(f, destination_port=port) for port in (53, 123) for f in _sends(_OTHER)]
    trusted = "192.0.2.3"
    job = replace(
        _request(*_sends(), *_sends(_OTHER), *_sends(trusted), *common), trusted_peers=(trusted,)
    )
    assert len(_windows(job)) == 2
    result = _period(job, entries=(AllowlistEntry(kind, value, "1"),))
    (series,) = result.series
    assert len(series.events) == 8 and {e.peer for e in series.events} == {_OTHER}
    assert not series.warnings
    assert {
        "ALLOWLIST_PEER_EXCLUDED",
        "TRUSTED_PEERS_EXCLUDED",
        "COMMON_SERVICES_EXCLUDED",
    } <= set(result.warnings)


@pytest.mark.parametrize(
    "entry",
    [
        AllowlistEntry("DOMAIN_SUFFIX", ".Allow.test.", "1"),
        AllowlistEntry("TLS_FINGERPRINT", "123", "1"),
        AllowlistEntry("CERT_FINGERPRINT", "456", "1"),
    ],
)
def test_observation_exception_blocks_only_that_row_and_unsafe_replies(
    entry: AllowlistEntry,
) -> None:
    sends = _sends()
    exempt = replace(
        sends[1], domain="sync.allow.test", tls_fingerprint="123", certificate_fingerprint="456"
    )
    clean = replace(sends[2], domain="notallow.test", source_port=45001)
    replies = (_reply(sends[0]), _reply(exempt), _reply(clean))
    job = _request(*sends, clean, *replies, exempt)
    period = _period(job, entries=(entry,))
    assert period == _period(replace(job, flows=job.flows[::-1]), entries=(entry,))
    assert "ALLOWLIST_OBSERVATION_EXCLUDED" in period.warnings
    surviving, shared = period.series
    assert surviving.key.domain == "notallow.test" and not surviving.warnings
    assert tuple(e.outbound for e in surviving.events) == (True, False)
    assert shared.key.domain == _NAME and shared.warnings
    assert len(shared.events) == len(sends) and all(e.outbound for e in shared.events)


def test_excluded_reverse_metadata_prevents_picking_a_convenient_reply() -> None:
    sends = _sends()
    tagged = replace(_reply(sends[0]), certificate_fingerprint="456")
    job = _request(*sends, tagged, _reply(sends[0], delay_us=200))
    (series,) = _period(job, entries=(AllowlistEntry("CERT_FINGERPRINT", "456", "1"),)).series
    assert series.warnings and len(series.events) == 8 and all(e.outbound for e in series.events)


@pytest.mark.parametrize("missing", ["client", "service", "both"])
def test_incomplete_exempt_tuple_cannot_donate_a_reply(missing: str) -> None:
    sends = _sends()
    incomplete = replace(
        sends[1],
        domain="allowed.test",
        source_port=45000 if missing == "service" else None,
        destination_port=443 if missing == "client" else None,
    )
    separate = tuple(replace(f, protocol="UDP") for f in sends)
    job = _request(*sends, *separate, incomplete, _reply(sends[1]), _reply(separate[1]))
    rule = AllowlistEntry("DOMAIN_SUFFIX", "allowed.test", "1")
    tcp, udp = _period(job, entries=(rule,)).series
    assert tcp.warnings and len(tcp.events) == 8 and all(e.outbound for e in tcp.events)
    assert not udp.warnings and len(udp.events) == 9


def test_dns_corroborates_exact_observed_sends_only_inside_open_interval() -> None:
    sends = _sends()
    lease = Lease(_HOST, _PEER, "Sync.Office.Test.", 1_000_000, 3_000_000)
    mismatches = (
        Lease(_HOST, _OTHER, _NAME, 1, 60_000_000),
        Lease("10.0.0.2", _PEER, _NAME, 1, 60_000_000),
        Lease(_HOST, _PEER, "office.test", 1, 60_000_000),
        Lease(_HOST, _PEER, "sub.sync.office.test", 1, 60_000_000),
    )
    job = _request(*sends, _reply(sends[1]))
    result = _period(job, leases=(*mismatches, lease))
    assert result == _period(job, leases=(lease,))
    (series,) = result.series
    expected = Event(2_000_000, _PEER, 45000, True, 20, 1_000_000, 3_000_000)
    assert [e for e in series.events if e.dns_at_us is not None or e.dns_until_us is not None] == [
        expected
    ]
    unnamed = _request(*(replace(f, domain=None) for f in sends))
    assert not _period(unnamed, leases=(lease,)).series
    rule = AllowlistEntry("DOMAIN_SUFFIX", "office.test", "1")
    assert not _period(job, entries=(rule,), leases=(lease,)).series


def test_raw_limit_charges_control_and_reverse_rows_before_peer_filtering() -> None:
    control = replace(_reply(_sends()[0]), payload_length=0)
    entries = (AllowlistEntry("IP", _PEER, "1"),)
    rows = (*_sends(_OTHER), *_sends(), *((control,) * 120))
    (series,) = _period(_request(*rows), entries=entries).series
    assert len(series.events) == 8
    for attempt in ((*rows, control), (control, *rows[::-1])):
        with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
            _period(_request(*attempt), entries=entries)


def test_peer_stream_limit_includes_ineligible_streams_and_common_ports() -> None:
    control = replace(_reply(_sends()[0]), payload_length=0)
    rows = tuple(replace(control, source_port=i) for i in (53, 123, 444, 445, 446, 447, 448))
    (series,) = _period(_request(*_sends(), *rows)).series
    assert len(series.events) == 8
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        _period(_request(*_sends(), *rows, replace(control, protocol="UDP")))


@pytest.mark.parametrize("distinct", [True, False])
def test_cross_peer_event_and_job_key_limits_are_atomic(distinct: bool) -> None:
    first = _sends()[0]
    rows = tuple(
        replace(
            first,
            destination_ip=_PEER if i % 2 else _OTHER,
            timestamp=first.timestamp + timedelta(microseconds=i),
            source_port=45000 + i,
            domain=f"{i}.test" if distinct else _NAME,
        )
        for i in range(128)
    )
    period = _period(_request(*rows))
    assert len(period.series) == (128 if distinct else 1)
    assert sum(len(s.events) for s in period.series) == 128
    assert [s.key for s in period.series] == sorted(s.key for s in period.series)
    extra = replace(first, domain="128.test", source_port=45128) if distinct else _reply(rows[0])
    with pytest.raises(ValueError, match="^SERVICE_LIMIT$"):
        _period(_request(*rows, extra))
