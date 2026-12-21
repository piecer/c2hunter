"""One synthetic, offline service scope; use placeholders instead of protocol bytes."""

from collections.abc import Callable
from dataclasses import replace
from importlib.util import find_spec

import pytest

from c2hunter_analysis.protocol_types import Group, Header, Part, Policy, Signal

_DEFAULT = Policy(lambda _: False)


def _header(data: bytes) -> Header | None:
    if data.startswith(b"hello"):
        return Header("HTTP", "updates.test", ("ordinary", 1), 5, ua=True)
    return None


def _review(
    *parts: Part,
    policy: Policy = _DEFAULT,
    parse: Callable[[bytes], Header | None] = _header,
) -> Group:
    assert find_spec("c2hunter_analysis.detector_protocol_behavior") is not None
    from c2hunter_analysis.detector_protocol_behavior import analyze_tcp

    return analyze_tcp(parts, policy, _parse=parse)


def test_first_message_across_wrap_counts_once_and_times_the_completing_part() -> None:
    def first(data: bytes) -> Header | None:
        assert data == b"hello world hello"
        return _header(data)

    report = _review(
        Part(0, 0, True, 41000, b"", seq=0xFFFFFFFD, syn=True),
        Part(1, 1, False, 41000, b"", syn=True, ack=True),
        Part(3, 2, True, 41000, b"he", seq=0xFFFFFFFE, ack=True),
        Part(5, 4, True, 41000, b"llo world", seq=0, ack=True),
        Part(6, 7, True, 41000, b" hello", seq=9, ack=True),
        Part(7, 14, False, 41000, b"ok", seq=1, ack=True),
        Part(8, 15, False, 41000, b"more", seq=3, ack=True),
        Part(9, 16, True, 41000, b"hello", seq=15, ack=True),
        parse=first,
    )
    assert report == Group(
        signals=(
            Signal(
                "HTTP",
                (3,),
                1,
                0,
                None,
                (
                    ("alpn_samples", 0),
                    ("h2_offers", 0),
                    ("joint_hits", 1),
                    ("max_client_bytes", 5),
                    ("max_lag_us", 10),
                    ("max_reverse_bytes", 2),
                    ("min_client_bytes", 5),
                    ("min_lag_us", 10),
                    ("min_reverse_bytes", 2),
                    ("reverse_samples", 1),
                    ("shape_hits", 1),
                    ("total_samples", 1),
                    ("ua_samples", 1),
                ),
                ("INSUFFICIENT_SAMPLES",),
            ),
        ),
    )


_START = Part(0, 0, True, 41001, b"", seq=10, syn=True)
_ACK = Part(1, 1, True, 41001, b"", seq=11, ack=True)
_MESSAGE = Part(2, 2, True, 41001, b"hello", seq=11, ack=True)
_CONTROL = Part(3, 3, False, 41001, b"", ack=True)
_REPLY = Part(4, 4, False, 41001, b"noted", ack=True)


def _no_parse(data: bytes) -> Header | None:
    raise AssertionError("invalid assembly must stop before header parsing")


@pytest.mark.parametrize(
    "start",
    [
        replace(_START, syn=False),
        replace(_START, outbound=False),
        replace(_START, ack=True),
        replace(_START, fin=True),
        replace(_START, rst=True),
        replace(_START, data=b"a"),
    ],
)
def test_needs_an_observed_plain_outbound_syn(start: Part) -> None:
    assert _review(start, _MESSAGE, _REPLY, parse=_no_parse) == Group(
        warnings=("TCP_START_UNAVAILABLE",), unavailable=1
    )


@pytest.mark.parametrize(
    ("parts", "warning"),
    [
        ((_MESSAGE, _REPLY), "TCP_START_UNAVAILABLE"),
        ((_START, replace(_MESSAGE, ack=False), _REPLY), "TCP_ACK_UNAVAILABLE"),
        ((_START, replace(_MESSAGE, qualified=False), _REPLY), "TCP_UNQUALIFIED"),
        ((_START, replace(_ACK, qualified=False), _MESSAGE, _REPLY), "TCP_UNQUALIFIED"),
        ((_START, replace(_ACK, seq=12), _MESSAGE, _REPLY), "TCP_SEQUENCE_GAP"),
        ((_START, _MESSAGE, replace(_CONTROL, qualified=False), _REPLY), "TCP_UNQUALIFIED"),
        ((_START, replace(_MESSAGE, seq=10), _REPLY), "TCP_SEQUENCE_OVERLAP"),
        ((_START, replace(_MESSAGE, seq=12), _REPLY), "TCP_SEQUENCE_GAP"),
        ((_START, _MESSAGE, replace(_MESSAGE, ordinal=3), _REPLY), "TCP_SEQUENCE_OVERLAP"),
        ((_START, _MESSAGE, replace(_MESSAGE, ordinal=3, seq=17), _REPLY), "TCP_SEQUENCE_GAP"),
        ((_START, replace(_START, ordinal=1), _MESSAGE, _REPLY), "TCP_AMBIGUOUS_SYN"),
        ((_START, _MESSAGE, replace(_CONTROL, syn=True), _REPLY), "TCP_AMBIGUOUS_SYN"),
        ((_START, _MESSAGE, _REPLY, replace(_START, ordinal=5, at_us=5)), "TCP_AMBIGUOUS_SYN"),
    ],
)
def test_disqualified_or_discontinuous_tuple_is_not_parsed(
    parts: tuple[Part, ...], warning: str
) -> None:
    assert _review(*parts, parse=_no_parse) == Group(warnings=(warning,), unavailable=1)


def test_bound_counts_all_bytes_before_first_reverse_not_only_consumed_bytes() -> None:
    limit = 16_384
    full = replace(_MESSAGE, data=b"hello".ljust(limit))
    excess = replace(_MESSAGE, ordinal=3, seq=11 + limit, data=b"x")
    for parts in ((replace(full, data=full.data + b"x"),), (full, excess)):
        assert _review(_START, *parts, _REPLY, parse=_no_parse) == Group(
            warnings=("TCP_ASSEMBLY_LIMIT",), unavailable=1
        )
    (signal,) = _review(_START, _ACK, replace(full, ack=False), _REPLY).signals
    assert dict(signal.metrics)["max_client_bytes"] == 5


def test_unknown_prefix_never_scanned_and_control_only_has_no_observation() -> None:
    assert _review(_START, _ACK, _CONTROL, parse=_no_parse) == Group()
    unknown = replace(_MESSAGE, data=b"ordinary hello")
    assert _review(_START, unknown, _REPLY) == Group(
        warnings=("TCP_HEADER_UNAVAILABLE",), unavailable=1
    )


@pytest.mark.parametrize("outbound", [True, False])
@pytest.mark.parametrize("flag", ["fin", "rst"])
def test_terminal_boundaries_cannot_join_segments_or_supply_a_later_reply(
    outbound: bool, flag: str
) -> None:
    close = replace(_CONTROL, outbound=outbound, fin=flag == "fin", rst=flag == "rst")
    first = replace(_MESSAGE, data=b"hel")
    last = replace(_MESSAGE, data=b"lo", seq=14, ordinal=4, at_us=4)
    reply = replace(_REPLY, ordinal=5, at_us=5)
    split = _review(_START, first, close, last, reply)
    assert split.unavailable == 1 and split.warnings and not split.signals
    ended = _review(_START, _MESSAGE, close, reply)
    assert ended.unavailable == 1 and "TCP_TERMINATED" in ended.warnings
    assert dict(ended.signals[0].metrics)["reverse_samples"] == 0
    # A clean close after the pair must not revoke it.
    assert _review(_START, _MESSAGE, _REPLY, replace(close, ordinal=5, at_us=5)) == _review(
        _START, _MESSAGE, _REPLY
    )


@pytest.mark.parametrize(
    ("tail", "reason"),
    [
        ((), "RESPONSE_UNAVAILABLE"),
        ((_CONTROL,), "RESPONSE_UNAVAILABLE"),
        ((replace(_REPLY, at_us=2),), "TCP_RESPONSE_TIMING"),
        ((replace(_REPLY, at_us=10_000_003),), "TCP_IDLE_LIMIT"),
        ((_CONTROL, replace(_REPLY, at_us=10_000_003)), "TCP_RESPONSE_TIMING"),
        ((replace(_REPLY, fin=True),), "TCP_TERMINATED"),
        ((replace(_REPLY, rst=True),), "TCP_TERMINATED"),
        ((replace(_REPLY, ordinal=3, at_us=2), _REPLY), "TCP_RESPONSE_TIMING"),
    ],
)
def test_no_positive_later_reverse_is_unknown_not_zero(tail: tuple[Part, ...], reason: str) -> None:
    group = _review(_START, _MESSAGE, *tail)
    assert group.unavailable == 1 and group.warnings == (reason,)
    (signal,) = group.signals
    assert signal.supported is None
    assert signal.warnings == ("INSUFFICIENT_SAMPLES", "RESPONSE_UNAVAILABLE")
    metrics = dict(signal.metrics)
    assert metrics["joint_hits"] == metrics["reverse_samples"] == 0
    assert metrics["min_reverse_bytes"] is metrics["max_reverse_bytes"] is None
    assert metrics["min_lag_us"] is metrics["max_lag_us"] is None


def test_first_reverse_or_idle_ends_assembly_and_limits_are_inclusive() -> None:
    first = replace(_MESSAGE, data=b"he", at_us=10_000_000)
    last = replace(_MESSAGE, data=b"llo", ordinal=4, seq=13, at_us=20_000_000)
    reply = replace(_REPLY, ordinal=5, at_us=30_000_000)
    (signal,) = _review(_START, first, last, reply).signals
    assert dict(signal.metrics)["min_lag_us"] == 10_000_000
    early = replace(_REPLY, ordinal=3, at_us=15_000_000)
    assert not _review(_START, first, early, last, reply).signals
    expired = _review(_START, first, replace(last, at_us=20_000_001), reply)
    assert expired.unavailable == 1 and "TCP_IDLE_LIMIT" in expired.warnings
    assert not expired.signals
    assert not _review(_START, early, last, reply, parse=_no_parse).signals


def _placeholder(data: bytes) -> Header:
    item = data[:1]
    tls = item in (b"t", b"e", b"n")
    name = "downloads.updates.test" if item == b"d" else "cdn.updates.test"
    return Header(
        "TLS" if tls else "HTTP",
        None if item in (b"e", b"n") else name,
        ("placeholder", 2 if item == b"b" else 1),
        len(data),
        ua=not tls,
        alpn=tls,
        h2=tls,
        ech=item == b"e",
    )


def _tuple(
    i: int, item: bytes = b"a", size: int = 10, reverse: int | None = 10, at: int | None = None
) -> tuple[Part, ...]:
    base = 3 * i
    stamp = 1_000_000 * i if at is None else at
    client = 42000 + i
    pair = (
        Part(base, stamp, True, client, b"", syn=True),
        Part(base + 1, stamp, True, client, item * size, seq=1, ack=True),
    )
    if reverse is None:
        return pair
    return (*pair, Part(base + 2, stamp + 1, False, client, b"x" * reverse, ack=True))


def test_protocol_name_and_policy_are_scoped_before_any_aggregation() -> None:
    parts = (*_tuple(0, b"t"), *_tuple(1, b"d"), *_tuple(2), *_tuple(3, b"t"))
    report = _review(*parts, parse=_placeholder)
    assert [(s.protocol, s.ordinals) for s in report.signals] == [
        ("TLS", (1, 10)),
        ("HTTP", (4,)),
        ("HTTP", (7,)),
    ]
    tls = dict(report.signals[0].metrics)
    assert tls["alpn_samples"] == tls["h2_offers"] == 2
    assert tls["ua_samples"] == 0
    assert "updates.test" not in repr(report) and "placeholder" not in repr(report)
    trusted = Policy(lambda _: False, trusted_dns=True)
    assert _review(*parts, policy=trusted, parse=_placeholder) == report
    policy = Policy(lambda name: name == "cdn.updates.test", has_suffixes=True)
    excluded = _review(*parts, policy=policy, parse=_placeholder)
    assert excluded.signals == (report.signals[1],)
    assert (excluded.excluded, excluded.unavailable) == (3, 0)
    incomparable = _review(
        *parts, policy=replace(_DEFAULT, tls_incomparable=True), parse=_placeholder
    )
    assert incomparable == Group(report.signals[1:], ("TLS_POLICY_INCOMPARABLE",), unavailable=2)


def test_unknown_and_excluded_coverage_use_disjoint_tuple_counts() -> None:
    def match(name: object) -> bool:
        assert name == "cdn.updates.test"
        return True

    group = _review(
        *_tuple(0, b"e"),
        *_tuple(1, b"n"),
        *_tuple(2, b"t", reverse=None),
        *_tuple(3, b"e"),
        policy=Policy(match, has_suffixes=True, tls_incomparable=True),
        parse=_placeholder,
    )
    assert not group.signals
    assert (group.excluded, group.unavailable) == (1, 3)
    assert group.warnings == ("NAME_UNAVAILABLE", "TLS_ECH")


def test_interleaved_ports_are_independent_and_ordered_by_first_payload() -> None:
    # The first SYN is for the *second* client message. A control-only tuple intervenes.
    a, b = _tuple(0, b"t"), _tuple(1)
    parts = (a[0], _START, b[0], b[1], _ACK, a[1], a[2], b[2], _CONTROL)
    ordered = [replace(p, ordinal=i, at_us=i) for i, p in enumerate(parts)]
    group = _review(*ordered, parse=_placeholder)
    assert not group.warnings and not group.unavailable
    assert [(s.protocol, s.ordinals) for s in group.signals] == [("HTTP", (3,)), ("TLS", (5,))]
    # A segment from another client cannot complete the initial header.
    first = replace(_MESSAGE, data=b"he")
    last = replace(_MESSAGE, data=b"llo", client=41002, ordinal=3, seq=13)
    fragmented = _review(_START, first, last, _REPLY)
    assert fragmented.unavailable == 2 and not fragmented.signals


def _summary(*streams: tuple[Part, ...]) -> Signal:
    parts = [part for stream in streams for part in stream]
    (signal,) = _review(*parts, parse=_placeholder).signals
    return signal


def test_joint_support_uses_the_same_samples_and_exact_inclusive_distance() -> None:
    regular = (_tuple(0), _tuple(1), _tuple(2))
    boundary = _tuple(3, size=8, reverse=12)
    other = _tuple(4, b"b", size=20, reverse=20)
    at_limit = _summary(*regular, boundary, other)
    assert at_limit.supported is True and not at_limit.warnings
    assert at_limit.samples == 5 and at_limit.span_us == 4_000_000
    metrics = dict(at_limit.metrics)
    assert metrics["shape_hits"] == metrics["joint_hits"] == 4
    assert (metrics["min_client_bytes"], metrics["max_reverse_bytes"]) == (8, 20)
    for fourth, fifth in [
        (_tuple(3, size=7), _tuple(4, b"b")),
        (_tuple(3, reverse=13), _tuple(4, b"b")),
        (_tuple(3, size=7), _tuple(4, reverse=13)),
        (_tuple(3, b"b"), _tuple(4, b"b")),
    ]:
        # Marginal counts in different directions/structural shapes do not combine.
        different = _summary(*regular, fourth, fifth)
        assert different.supported is False
        assert dict(different.metrics)["joint_hits"] == 3
    # Two central observations at 10 and 11: do not round 10.5 down to 10.
    even = _summary(*(_tuple(i, size=n) for i, n in enumerate((8, 8, 10, 11, 11, 11))))
    assert even.supported is False and dict(even.metrics)["joint_hits"] == 4


def test_missing_observations_withhold_nonmatches_and_repeated_tuples_never_inflate() -> None:
    regular = [_tuple(i) for i in range(4)]
    one_missing = _summary(*regular, _tuple(4, reverse=None))
    assert one_missing.supported is True
    assert one_missing.warnings == ("RESPONSE_UNAVAILABLE",)
    assert dict(one_missing.metrics)["reverse_samples"] == 4
    two_missing = _summary(*regular, _tuple(4, reverse=None), _tuple(5, reverse=None))
    assert two_missing.supported is None and two_missing.samples == 6
    assert dict(two_missing.metrics)["joint_hits"] == 4
    # The one missing reply is not a zero in the median for the four observed replies.
    partial = _summary(*(_tuple(i, reverse=n) for i, n in enumerate((8, 10, 11, 12, None))))
    assert partial.supported is None and dict(partial.metrics)["joint_hits"] == 3
    reused = tuple(replace(p, client=42000) for p in _tuple(4))
    short = _summary(*regular, reused)
    assert short.supported is None and short.ordinals == (4, 7, 10)


def test_window_selection_precedes_grading_and_only_total_spans_windows() -> None:
    earlier = [_tuple(i, b"b" if i < 2 else b"a", at=i * 15_000_000) for i in range(5)]
    later = [_tuple(i, size=30, at=120_000_000 + i) for i in range(5, 11)]
    tie = _summary(*earlier, *later[:-1])
    assert tie.ordinals == (1, 4, 7, 10, 13)
    assert tie.span_us == 60_000_000 and tie.supported is False
    assert dict(tie.metrics)["total_samples"] == 10
    assert dict(tie.metrics)["max_client_bytes"] == 10
    denser = _summary(*earlier, *later)
    assert denser.supported is True and denser.samples == 6 and denser.span_us == 5
    assert denser.ordinals == (16, 19, 22, 25, 28, 31)
    assert dict(denser.metrics)["total_samples"] == 11
    assert dict(denser.metrics)["min_client_bytes"] == 30


def test_benign_twins_and_unrelated_controls_do_not_change_descriptive_result() -> None:
    parts = [p for i in range(5) for p in _tuple(i, b"t")]
    control = replace(_CONTROL, ordinal=15, at_us=5_000_000, qualified=False)
    twins = [replace(p, client=p.client + 1000, at_us=p.at_us + 123) for p in parts]
    baseline = _review(*parts, parse=_placeholder)
    assert baseline.signals[0].supported is True
    assert _review(*twins, control, parse=_placeholder) == baseline
    trusted = replace(_DEFAULT, trusted_dns=True)
    assert _review(*parts, policy=trusted, parse=_placeholder) == baseline
    assert not _review(
        *parts, policy=replace(_DEFAULT, tls_incomparable=True), parse=_placeholder
    ).signals


def test_conflicting_first_reverse_does_not_supply_the_fifth_tuple() -> None:
    parts = [p for i in range(5) for p in _tuple(i)]
    conflict = replace(parts[-1], ordinal=15, at_us=4_000_002, data=b"more")
    report = _review(*parts, conflict, parse=_placeholder)
    assert report.unavailable == 1 and report.warnings == ("TCP_RESPONSE_CONFLICT",)
    assert report.signals[0].samples == 4 and report.signals[0].supported is None
    # A contiguous continuation does not revise the first size, even across wrap.
    reply = replace(_REPLY, seq=0xFFFFFFFE)
    continuation = replace(reply, ordinal=5, at_us=5, seq=3, data=b"more")
    assert _review(_START, _MESSAGE, reply, continuation) == _review(_START, _MESSAGE, reply)


def test_observed_reverse_syn_ack_anchors_reverse_payload_not_just_any_later_bytes() -> None:
    syn_ack = replace(_CONTROL, ordinal=1, at_us=1, syn=True, seq=0xFFFFFFFF)
    complete = _review(_START, syn_ack, _MESSAGE, _REPLY)
    assert dict(complete.signals[0].metrics)["reverse_samples"] == 1
    discontinuous = _review(_START, syn_ack, _MESSAGE, replace(_REPLY, seq=1))
    assert discontinuous == Group(warnings=("TCP_RESPONSE_CONFLICT",), unavailable=1)
