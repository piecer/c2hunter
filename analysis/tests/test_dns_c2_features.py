"""In-memory, single-scope DNS module checks. No transport or capture fixtures."""

import struct
from dataclasses import asdict, replace
from importlib.util import find_spec

import pytest

from c2hunter_analysis.domain_suffix import suffix_matcher
from c2hunter_analysis.protocol_types import Group, Part, Policy, Signal

_DEFAULT = Policy(lambda _: False)


def _analyze(parts: tuple[Part, ...], policy: Policy = _DEFAULT) -> Group:
    assert find_spec("c2hunter_analysis.detector_dns") is not None
    from c2hunter_analysis.detector_dns import analyze_dns

    return analyze_dns(parts, policy)


def _name(name: str) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def _answer(data: bytes, *, kind: int = 16, ttl: int = 60, owner: bytes = b"\xc0\x0c") -> bytes:
    return owner + struct.pack("!HHIH", kind, 1, ttl, len(data)) + data


def _pair(
    name: str,
    *,
    index: int = 0,
    kind: int = 16,
    answers: tuple[bytes, ...] = (_answer(b"\x05hello"),),
    rcode: int = 0,
    lag: int = 100,
) -> tuple[Part, Part]:
    question = _name(name) + struct.pack("!HH", kind, 1)
    query = struct.pack("!6H", index, 0x0100, 1, 0, 0, 0) + question
    reply = struct.pack("!6H", index, 0x8180 | rcode, 1, len(answers), 0, 0)
    stamp = index * 1_000_000
    return (
        Part(2 * index, stamp, True, 40000, query),
        Part(2 * index + 1, stamp + lag, False, 40000, reply + question + b"".join(answers)),
    )


def test_txt_lengths_and_ttl_are_descriptive_not_content() -> None:
    pair = _pair("PrivateTitle.note.test", answers=(_answer(b"\x05hello\x00\x06marker", ttl=0),))
    result = _analyze(pair)
    (signal,) = result.signals
    assert (signal.protocol, signal.ordinals, signal.samples, signal.span_us) == ("DNS", (0,), 1, 0)
    assert signal.supported is None and signal.warnings == ("INSUFFICIENT_SAMPLES",)
    assert result.warnings == () and result.excluded == result.unavailable == 0
    metrics = dict(signal.metrics)
    assert signal.metrics == tuple(sorted(metrics.items()))
    assert metrics["min_ttl"] == metrics["max_ttl"] == 0
    assert metrics["min_lag_us"] == metrics["max_lag_us"] == 100
    assert metrics["txt_queries"] == metrics["txt_replies"] == metrics["paired"] == 1
    assert metrics["response_bytes"] == len(pair[1].data)
    assert metrics["txt_bytes"] == 11
    report = str(asdict(result)).lower()
    for private in ("privatetitle", "note.test", "hello", "marker", "candidate_ip", "40000"):
        assert private not in report


def _label(index: int) -> str:
    return "abcdefghijklmnopqrstuvw" + str(index)


def _series(labels: tuple[str, ...], suffix: str = "cache.test") -> tuple[Part, ...]:
    return tuple(
        part
        for index, label in enumerate(labels)
        for part in _pair(f"{label}.{suffix}", index=index)
    )


def _one(parts: tuple[Part, ...], policy: Policy = _DEFAULT) -> Signal:
    signals = _analyze(parts, policy).signals
    assert len(signals) == 1
    return signals[0]


def test_compound_txt_observation_includes_ordinary_twins_and_exact_threshold() -> None:
    labels = tuple(_label(i) for i in range(4)) + ("normal",)
    parts = _series(labels)
    signal = _one(parts)
    assert signal.supported is True
    assert signal.ordinals == (0, 2, 4, 6, 8)
    assert signal.samples == 5 and signal.span_us == 4_000_000
    metrics = dict(signal.metrics)
    assert metrics["total_samples"] == metrics["paired"] == metrics["distinct_labels"] == 5
    assert metrics["long_diverse"] == 4
    assert (metrics["min_label_bytes"], metrics["max_label_bytes"]) == (6, 24)
    assert (metrics["min_entropy_millibits"], metrics["max_entropy_millibits"]) == (2585, 4585)
    assert metrics["response_bytes"] == sum(len(p.data) for p in parts if not p.outbound)
    assert metrics["txt_bytes"] == 25
    assert _one(_series(labels, "other.test")) == signal
    assert _one(parts[:-2]).supported is None
    assert _one(_series(labels[:3] + ("normal", "daily"))).supported is False
    assert _one(_series(labels[:4] + (labels[0].upper(),))).supported is True
    assert _one(_series(labels[:3] + (labels[0], labels[1].upper()))).supported is False


def test_unrelated_short_name_cannot_supply_the_fourth_distinct_label() -> None:
    labels = (_label(0), _label(0).upper(), _label(1), _label(2), "normal")
    signal = _one(_series(labels))
    metrics = dict(signal.metrics)
    assert metrics["distinct_labels"] == metrics["long_diverse"] == 4
    assert metrics["txt_replies"] == signal.samples == 5
    assert signal.supported is False


@pytest.mark.parametrize("missing", [0, 3, 4])
@pytest.mark.parametrize("nx", [False, True])
def test_reply_and_label_must_support_the_same_questions(missing: int, nx: bool) -> None:
    labels = tuple(_label(i) for i in range(4)) + ("normal",)
    parts = []
    for i, label in enumerate(labels):
        answers = () if nx or i == missing else (_answer(b"\x01a"),)
        code = 3 if nx and i != missing else 0
        parts.extend(_pair(f"{label}.cache.test", index=i, rcode=code, answers=answers))
    signal = _one(tuple(parts))
    metrics = dict(signal.metrics)
    assert signal.ordinals == (0, 2, 4, 6, 8) and signal.warnings == ()
    assert metrics["paired"] == metrics["distinct_labels"] == 5
    assert metrics["long_diverse"] == metrics["nxdomain" if nx else "txt_replies"] == 4
    assert signal.supported is (missing == 4)


def test_length_and_entropy_must_be_joint_on_each_label() -> None:
    exact = "abcdefghijkl" * 2 + "abcd" * 2
    labels = tuple(exact[i:] + exact[:i] for i in range(5))
    signal = _one(_series(labels))
    assert dict(signal.metrics)["min_entropy_millibits"] == 3500
    assert signal.supported is True
    mixed = _one(_series(labels[:3] + ("a" * 24, _label(0)[1:])))
    assert dict(mixed.metrics)["long_diverse"] == 3
    assert mixed.supported is False


def test_densest_inclusive_minute_uses_earliest_tie_not_best_support() -> None:
    parts = _series(("one", "two") + tuple(_label(i) for i in range(4)))
    times = (0, 2, 4, 6, 60_000_000, 60_000_002)
    ordered = tuple(replace(p, at_us=times[p.ordinal // 2] + p.ordinal % 2) for p in parts)
    first = _one(ordered)
    assert first.supported is False and first.ordinals == (0, 2, 4, 6, 8)
    assert first.span_us == 60_000_000 and first.samples == 5
    assert dict(first.metrics)["total_samples"] == 6
    assert dict(first.metrics)["txt_bytes"] == 25
    later = _one(
        tuple(replace(p, at_us=p.at_us + 1) if p.ordinal in (8, 9) else p for p in ordered)
    )
    assert later.ordinals == (2, 4, 6, 8, 10) and later.supported is True


def _address(index: int, *, absent: bool = False) -> tuple[Part, Part]:
    name = f"{_label(index)}.cdn.test"
    kind = 1 if index % 2 == 0 else 28
    value = bytes((203, 0, 113, 1)) if kind == 1 else bytes.fromhex("20010db8") + bytes(12)
    answers = (
        _answer(value, kind=kind, ttl=5),
        _answer(value, kind=kind, ttl=86400, owner=_name(name.upper())),
    )
    return _pair(
        name, index=index, kind=kind, answers=() if absent else answers, rcode=3 if absent else 0
    )


def test_cdn_replies_count_datagrams_not_records_or_character_strings() -> None:
    parts = tuple(p for i in range(5) for p in _address(i))
    signal = _one(parts)
    assert signal.supported is False
    metrics = dict(signal.metrics)
    assert metrics["paired"] == metrics["noerror"] == metrics["long_diverse"] == 5
    assert (metrics["a_queries"], metrics["aaaa_queries"], metrics["txt_queries"]) == (3, 2, 0)
    assert metrics["txt_bytes"] is None and metrics["txt_replies"] == metrics["nxdomain"] == 0
    assert (metrics["min_ttl"], metrics["max_ttl"]) == (5, 86400)
    assert "203.0.113.1" not in str(asdict(signal))


def test_nxdomain_ratio_and_no_answer_ttl_are_independent() -> None:
    parts = tuple(p for i in range(5) for p in _address(i, absent=True))
    signal = _one(parts)
    assert signal.supported is True
    metrics = dict(signal.metrics)
    assert metrics["nxdomain"] == 5 and metrics["noerror"] == 0
    assert metrics["min_ttl"] is metrics["max_ttl"] is None
    assert _one(parts[:8] + _address(4)).supported is True
    assert _one(parts[:6] + _address(3) + _address(4)).supported is False
    nodata = _one(_pair("empty.cdn.test", answers=()))
    assert dict(nodata.metrics)["noerror"] == 1 and dict(nodata.metrics)["min_ttl"] is None


def test_only_nonempty_txt_per_question_supports_txt_branch() -> None:
    def item(i: int, *, empty: bool) -> tuple[Part, Part]:
        answers = (_answer(b"\0", ttl=0), _answer(b"\0" if empty else b"\x01a\x01b"))
        return _pair(f"{_label(i)}.cache.test", index=i, answers=answers)

    parts = tuple(p for i in range(5) for p in item(i, empty=i == 4))
    signal = _one(parts)
    assert signal.supported is True
    metrics = dict(signal.metrics)
    assert metrics["paired"] == 5 and metrics["txt_replies"] == 4 and metrics["txt_bytes"] == 8
    assert (metrics["min_ttl"], metrics["max_ttl"]) == (0, 60)
    assert _one(parts[:6] + item(3, empty=True) + parts[8:]).supported is False
    assert dict(_one(item(0, empty=True)).metrics)["txt_bytes"] == 0
    mixed = parts[:6] + tuple(
        p for i in (3, 4) for p in _pair(f"{_label(i)}.cache.test", index=i, rcode=3, answers=())
    )
    assert _one(mixed).supported is False


def test_unanswered_questions_are_not_zero_or_evidence_against_support() -> None:
    parts = _series(tuple(_label(i) for i in range(5)))
    assert _analyze(()) == Group()
    result = _analyze(parts[::2])
    assert result.unavailable == 5 and "RESPONSE_UNAVAILABLE" in result.warnings
    (signal,) = result.signals
    assert signal.samples == 5 and signal.supported is None
    metrics = dict(signal.metrics)
    assert metrics["paired"] == 0 and metrics["txt_queries"] == 5
    for key in (
        "min_ttl",
        "max_ttl",
        "min_lag_us",
        "max_lag_us",
        "txt_bytes",
        "response_bytes",
        "txt_replies",
        "nxdomain",
        "noerror",
    ):
        assert metrics[key] is None
    partial = _one(parts[:-1])
    assert dict(partial.metrics)["paired"] == 4 and partial.supported is None
    assert "RESPONSE_UNAVAILABLE" in partial.warnings
    orphan = _analyze(parts[1::2])
    assert orphan.unavailable == 0 and not orphan.signals
    assert "QUESTION_UNAVAILABLE" in orphan.warnings


def test_equal_unanswered_metrics_share_storage_without_merging_dns_observations() -> None:
    parts = (
        _pair("item.one.test")[0],
        _pair("item.two.test", index=1)[0],
        _pair("item.three.test", kind=1, index=2)[0],
        _pair("weekly.four.test", index=3)[0],
        *_pair("item.five.test", index=4),
        _pair("item.six.test", index=5)[0],
        _pair("item.six.test", index=66)[0],
    )
    group = _analyze(parts)
    assert group.unavailable == 6
    assert [s.ordinals for s in group.signals] == [(0,), (2,), (4,), (6,), (8,), (10,)]
    assert all(s.supported is None for s in group.signals)
    first, second, address, other, paired, split = group.signals
    assert first.metrics is second.metrics
    assert dict(first.metrics)["txt_replies"] is None
    assert dict(address.metrics)["a_queries"] == 1
    assert dict(other.metrics)["min_label_bytes"] == 6
    assert dict(paired.metrics)["txt_replies"] == 1
    assert dict(split.metrics)["total_samples"] == 2
    assert _analyze(parts).signals[0].metrics is not first.metrics


def test_full_identity_including_direction_survives_interleaving_and_case() -> None:
    question, response = _pair("sample.cache.test")
    upper = _pair("SAMPLE.CACHE.TEST")[1]
    other = _pair("sample.cache.test", kind=1, answers=())
    siblings = (
        (question, upper),
        tuple(replace(p, client=40001) for p in (question, response)),
        other,
        _pair("daily.cache.test"),
    )
    interleaved = tuple(pair[0] for pair in siblings) + tuple(
        pair[1] for pair in reversed(siblings)
    )
    signal = _one(tuple(replace(p, ordinal=i) for i, p in enumerate(interleaved)))
    assert signal.ordinals == (0, 1, 2, 3)
    assert dict(signal.metrics)["paired"] == 4 and dict(signal.metrics)["txt_replies"] == 3
    for mismatch in (
        other[1],
        replace(response, client=40001),
        _pair("other.cache.test")[1],
        _pair("sample.cache.test", index=1)[1],
    ):
        group = _analyze((question, mismatch))
        assert dict(group.signals[0].metrics)["paired"] == 0
        assert {"QUESTION_UNAVAILABLE", "RESPONSE_UNAVAILABLE"} <= set(group.warnings)
    early = _analyze((replace(response, at_us=0, ordinal=0), replace(question, at_us=1, ordinal=1)))
    assert "DNS_RESPONSE_ORDER" in early.warnings and early.unavailable == 1


@pytest.mark.parametrize("lag", [0, 1, 10_000_000, 10_000_001])
def test_reply_must_be_strictly_later_and_within_ten_seconds(lag: int) -> None:
    parts = _series(tuple(_label(i) for i in range(4)))
    pair = _pair(f"{_label(4)}.cache.test", index=4, lag=lag)
    group = _analyze(parts + pair)
    (signal,) = group.signals
    if lag in (0, 10_000_001):
        assert signal.supported is None and dict(signal.metrics)["paired"] == 4
        assert ("DNS_RESPONSE_ORDER" if lag == 0 else "DNS_RESPONSE_EXPIRED") in group.warnings
    else:
        assert signal.supported is True and group.warnings == ()
        assert dict(signal.metrics)["max_lag_us"] == max(100, lag)
        assert dict(signal.metrics)["min_lag_us"] == min(100, lag)


@pytest.mark.parametrize("duplicate", [(0,), (1,), (0, 1)])
def test_reuse_even_after_window_revokes_earlier_pair(duplicate: tuple[int, ...]) -> None:
    parts = _series(tuple(_label(i) for i in range(5)))
    tail = tuple(replace(parts[i], ordinal=10 + i, at_us=61_000_000 + i) for i in duplicate)
    result = _analyze(parts + tail)
    assert "DNS_PAIR_AMBIGUOUS" in result.warnings
    assert result.unavailable == 1 + int(0 in duplicate)
    (signal,) = result.signals
    assert signal.supported is None and signal.ordinals == (0, 2, 4, 6, 8)
    assert dict(signal.metrics)["paired"] == 4 and dict(signal.metrics)["txt_bytes"] == 20
    assert dict(signal.metrics)["total_samples"] == 5 + int(0 in duplicate)
    retry = _analyze(parts + tuple(replace(p, at_us=p.at_us - 50_000_000) for p in tail))
    assert retry.signals[0].supported is None and dict(retry.signals[0].metrics)["paired"] == 4


def test_short_names_and_observed_suffixes_have_separate_namespaces() -> None:
    names = ("test", "cache.test", "CACHE.test", "tile.cache.test", "new.test", "item.CACHE.TEST")
    result = _analyze(tuple(p for i, name in enumerate(names) for p in _pair(name, index=i)))
    assert tuple(s.ordinals for s in result.signals) == ((0,), (2, 4), (6, 10), (8,))
    assert result.warnings == () and result.excluded == result.unavailable == 0


def _exclude(suffix: str) -> Policy:
    return Policy(suffix_matcher((suffix,)), has_suffixes=True)


def test_full_name_filtered_before_suffix_grouping_resolver_trust_only_annotates() -> None:
    parts = _series(tuple(_label(i) for i in range(5)))
    narrowed = _analyze(parts, _exclude(_label(2).upper() + ".cache.test."))
    assert narrowed.excluded == 1 and narrowed.unavailable == 0
    assert not narrowed.warnings
    (remaining,) = narrowed.signals
    assert remaining.ordinals == (0, 2, 6, 8) and remaining.supported is None
    assert _analyze(parts, _exclude(".CACHE.test")) == Group(excluded=5)
    assert _analyze(parts, _exclude("ache.test")) == _analyze(parts)
    trusted = _one(parts, replace(_DEFAULT, trusted_dns=True))
    assert trusted == replace(_one(parts), warnings=("TRUSTED_RESOLVER",))
    assert trusted.supported is True


def test_acme_is_descriptive_unless_suffix_policy_requires_withholding() -> None:
    acme = _series(("_acme-challenge",) * 5)
    signal = _one(acme)
    assert signal.supported is False and dict(signal.metrics)["paired"] == 5
    assert _analyze(acme, _exclude("cache.test")) == Group(excluded=5)
    unknown = _analyze(acme, _exclude("unrelated.test"))
    assert not unknown.signals and unknown.unavailable == 5 and unknown.excluded == 0
    assert "DNS_NAME_INCOMPARABLE" in unknown.warnings
    parts = _series(tuple(_label(i) for i in range(5)) + ("_acme-challenge",))
    assert _one(parts, _exclude("unrelated.test")).supported is None


def _bad(part: Part, offset: int, value: bytes) -> Part:
    return replace(part, data=part.data[:offset] + value + part.data[offset + len(value) :])


def test_unknown_input_withholds_grade_without_losing_valid_observations() -> None:
    parts = _series(tuple(_label(i) for i in range(5)))
    question, reply = _pair("notes.other.test", index=5)
    for extra in (
        replace(question, data=b""),
        replace(reply, data=reply.data[:-1]),
        replace(question, data=reply.data),
        replace(reply, data=question.data),
        replace(question, data=question.data + b"\0"),
        replace(reply, data=reply.data + b"\0"),
    ):
        result = _analyze(parts + (extra,))
        assert result.unavailable == int(extra.outbound)
        assert "DNS_UNSUPPORTED" in result.warnings
        assert (
            "QUESTION_UNAVAILABLE" if extra.outbound else "RESPONSE_UNAVAILABLE"
        ) in result.warnings
        (signal,) = result.signals
        assert signal.supported is None and "DNS_INCOMPLETE" in signal.warnings
        assert signal.metrics == _one(parts).metrics


def test_one_complete_standard_in_question_is_required() -> None:
    question, reply = _pair("abc.example.test")
    for changed in (
        _bad(question, 2, b"\x09"),  # not a standard query
        _bad(question, 2, b"\x03"),  # truncated
        _bad(question, 3, b"\x40"),  # reserved
        _bad(question, 5, b"\x00"),
        _bad(question, 5, b"\x02"),
        _bad(question, 7, b"\x01"),
        _bad(question, 9, b"\x01"),
        _bad(question, 11, b"\x01"),
        _bad(question, 12, b"\xc0\x0c"),
        _bad(question, 13, b"a.b"),
        _bad(question, 13, b"a\xffb"),
        _bad(question, 13, b"a\0b"),
        _bad(question, 13, b"a_b"),
        _bad(question, 13, b"ab-"),
        _bad(question, 13, b"-ab"),
        _bad(question, 13, b"__a"),
        _bad(question, len(question.data) - 1, b"\x03"),
        _pair("abc.example.test", kind=15)[0],
    ):
        group = _analyze((changed, reply))
        assert "QUESTION_UNAVAILABLE" in group.warnings and "DNS_UNSUPPORTED" in group.warnings
        assert group.unavailable == 1 and not group.signals


def test_response_rejects_partial_answers_and_unsupported_owners_or_framing() -> None:
    name = "example.test"
    query, reply = _pair(name)
    rr = len(query.data)
    invalid = (
        _bad(reply, 2, b"\x83"),
        _bad(reply, 3, b"\xc0"),
        _bad(reply, 3, b"\x82"),
        _bad(reply, 3, b"\x83"),  # positive answer inconsistent with NXDOMAIN
        _bad(reply, 7, b"\x02"),
        _bad(reply, 9, b"\x01"),
        _bad(reply, 11, b"\x01"),
        _bad(reply, rr + 1, b"\x0d"),
        _bad(reply, rr + 3, b"\x01"),
        _bad(reply, rr + 5, b"\x03"),
        _pair(name, answers=(_answer(b"\x01x", owner=_name("sibling.test")),))[1],
        _pair(name, answers=(_answer(b"\x01x"), _answer(b"\x02x")))[1],
        _pair(name, answers=(_answer(b"\x01x\x02y"),))[1],
        _pair(name, answers=(_answer(b""),))[1],
    )
    for changed in invalid:
        group = _analyze((query, changed))
        assert {"RESPONSE_UNAVAILABLE", "DNS_UNSUPPORTED"} <= set(group.warnings)
        assert group.unavailable == 1 and dict(group.signals[0].metrics)["paired"] == 0
    for kind, size in ((1, 3), (1, 5), (28, 15), (28, 17)):
        pair = _pair(name, kind=kind, answers=(_answer(bytes(size), kind=kind),))
        assert "DNS_UNSUPPORTED" in _analyze(pair).warnings


def test_inclusive_name_record_and_service_bounds() -> None:
    label = "a" * 63
    longest = ".".join((label, label, label, "b" * 56, "test"))
    assert len(_name(longest)) == 255
    assert dict(_one(_pair(longest)).metrics)["max_label_bytes"] == 63
    for long_name in (longest.replace(".test", "b.test"), f"{label}a.cache.test"):
        group = _analyze(_pair(long_name))
        assert group.unavailable == 1 and not group.signals
    answer = _answer(b"\xff" + bytes(255))
    maximum = _one(_pair("test", answers=(answer,) * 64))
    assert dict(maximum.metrics)["txt_bytes"] == 64 * 255
    extra = _analyze(_pair("test", answers=(answer,) * 65))
    assert extra.unavailable == 1 and "DNS_UNSUPPORTED" in extra.warnings
    dense = _series(tuple(_label(i) for i in range(64)))
    dense = tuple(replace(p, at_us=p.ordinal) for p in dense)
    assert len(dense) == 128 and _one(dense).samples == 64


@pytest.mark.parametrize("index", [0, 1])
def test_unqualified_input_cannot_supply_or_hide_corroboration(index: int) -> None:
    parts = _series(tuple(_label(i) for i in range(6)))
    changed = tuple(replace(p, qualified=False) if p.ordinal == index else p for p in parts)
    result = _analyze(changed)
    assert result.unavailable == 1 and result.excluded == 0 and "UNQUALIFIED" in result.warnings
    (signal,) = result.signals
    assert signal.supported is None and dict(signal.metrics)["paired"] == 5
    assert (0 in signal.ordinals) == (index == 1)
    duplicate = replace(parts[index], ordinal=12, at_us=7_000_000, qualified=False)
    repeated = _analyze(parts + (duplicate,))
    assert "DNS_PAIR_AMBIGUOUS" in repeated.warnings
    assert dict(repeated.signals[0].metrics)["paired"] == 5
    assert _analyze(changed, _exclude("cache.test")) == Group(excluded=6)


def test_service_labels_require_nonempty_identifiers_and_a_valid_parent() -> None:
    for name in ("_.cache.test", "_app._.cache.test", "_app._tcp.invalid_.test"):
        result = _analyze(_pair(name))
        assert "DNS_UNSUPPORTED" in result.warnings and result.unavailable == 1
        assert not result.signals
    normal = _pair("_app._tcp.cache.test")
    assert dict(_one(normal).metrics)["paired"] == 1
    assert _analyze(normal, _exclude("cache.test")) == Group(excluded=1)
