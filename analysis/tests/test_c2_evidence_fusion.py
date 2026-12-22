from importlib.util import find_spec
from typing import Any

import pytest


def test_order_by_presence_not_timing_rule_score_or_indicator_count() -> None:
    assert find_spec("c2hunter_analysis.evidence_fusion") is not None
    from c2hunter_analysis.evidence_fusion import Evidence, fuse_evidence

    a, b, c, d, e, f, g = (f"192.0.2.{i}" for i in range(1, 8))
    kinds = ("CERT_SHA256", "DOMAIN", "IP")
    rules = ((g, 90), (b, 100), (a, 0))
    behavior = ((f, 100, True), (e, 100, False), (d, 0, True), (c, 1, False))
    matches = ((d, kinds, 2048), (b, kinds, 77), (a, ("IP",), 1), (c, ("DOMAIN",), 1))
    expected = (
        Evidence(c, None, 1, False, ("DOMAIN",), 1, "BOTH"),
        Evidence(d, None, 0, True, kinds, 2048, "BOTH"),
        Evidence(a, 0, None, False, ("IP",), 1, "IOC"),
        Evidence(b, 100, None, False, kinds, 77, "IOC"),
        Evidence(e, None, 100, False, (), 0, "BEHAVIOR"),
        Evidence(f, None, 100, True, (), 0, "BEHAVIOR"),
    )
    assert fuse_evidence(rules=rules, behavior=behavior, matches=matches) == (dict(rules), expected)
    assert fuse_evidence(rules=rules[::-1], behavior=behavior[::-1], matches=matches[::-1]) == (
        dict(rules),
        expected,
    )


def test_aliases_in_different_lanes_describe_one_peer() -> None:
    from c2hunter_analysis.evidence_fusion import Evidence, fuse_evidence

    peer = "2001:db8::a"
    scores, groups = fuse_evidence(
        rules=(("2001:0DB8:0000:0000:0000:0000:0000:000A", 42),),
        behavior=(("2001:db8::0a", 0, False),),
        matches=((peer, ("IP",), 1),),
    )
    assert scores == {peer: 42}
    assert groups == (Evidence(peer, 42, 0, False, ("IP",), 1, "BOTH"),)


def _reject(**change: Any) -> None:
    from c2hunter_analysis.evidence_fusion import fuse_evidence

    lanes: dict[str, Any] = {"rules": (), "behavior": (), "matches": ()}
    with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
        fuse_evidence(**(lanes | change))


@pytest.mark.parametrize("second", ["2001:db8::a", "2001:0DB8::000A"])
def test_no_last_writer_wins_within_a_lane(second: str) -> None:
    peer = "2001:db8::a"
    _reject(rules=((peer, 5), (second, 5)))
    _reject(behavior=((peer, 10, True), (second, 20, False)))
    _reject(matches=((peer, ("IP",), 1), (second, ("DOMAIN",), 1)))


@pytest.mark.parametrize(
    "peer", ["2001:db8::a%test", "192.0.2.1/32", "peer.test", " 192.0.2.1", "x" * 100, 1, None]
)
def test_only_numeric_unscoped_text_peers_and_closed_errors(peer: object) -> None:
    _reject(rules=((peer, 0),))
    _reject(behavior=((peer, 1, True),))
    _reject(matches=((peer, ("IP",), 1),))


@pytest.mark.parametrize("invalid", [False, True, -1, 101, 1.0, "1", None])
def test_scores_and_timing_have_disjoint_strict_types(invalid: object) -> None:
    peer = "192.0.2.1"
    _reject(rules=((peer, invalid),))
    _reject(behavior=((peer, invalid, True),))
    _reject(behavior=((peer, 0, 1 if isinstance(invalid, bool) else invalid),))


@pytest.mark.parametrize(
    ("kinds", "count"),
    [
        ((), 1),
        (("DOMAIN", "DOMAIN"), 2),
        (("IP", "CERT_SHA256"), 2),
        (("IP",) * 4, 4),
        (("TLS",), 1),
        (("ip",), 1),
        ((1,), 1),
        (["IP"], 1),
        (("IP",), True),
        (("IP",), 1.0),
        pytest.param(("IP",), 2, id="ip-only-distinct-two"),
        (("DOMAIN",), 0),
        (("DOMAIN", "IP"), 1),
        (("DOMAIN",), 2049),
    ],
)
def test_only_canonical_nonempty_hit_summaries(kinds: object, count: object) -> None:
    _reject(matches=(("198.51.100.1", kinds, count),))


@pytest.mark.parametrize("lane", ["rules", "behavior", "matches"])
def test_require_immutable_lanes_and_exact_row_shape(lane: str) -> None:
    peer = "192.0.2.1"
    row = {"rules": (peer, 0), "behavior": (peer, 0, False), "matches": (peer, ("IP",), 1)}[lane]
    for invalid in ([row], (list(row),), (row[:-1],), (row + (0,),), (None,), None):
        _reject(**{lane: invalid})


def test_bound_raw_lanes_and_canonical_union_not_the_sum_of_lanes() -> None:
    from c2hunter_analysis.evidence_fusion import fuse_evidence

    peers = tuple(f"2001:db8::{n:x}" for n in range(1, 257))
    rules = tuple((peer, 1) for peer in peers)
    behavior = tuple((peer, 0, False) for peer in peers)
    matches = tuple((peer, ("IP",), 1) for peer in peers)
    scores, groups = fuse_evidence(rules=rules, behavior=behavior, matches=matches)
    assert len(scores) == len(groups) == 256
    with pytest.raises(ValueError, match="^REVIEW_LIMIT$"):
        fuse_evidence(rules=rules, behavior=behavior, matches=(("192.0.2.1", ("IP",), 1),))
    with pytest.raises(ValueError, match="^REVIEW_LIMIT$"):
        fuse_evidence(rules=(), behavior=behavior[:1] * 257, matches=())
