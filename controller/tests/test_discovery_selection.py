from importlib.util import find_spec
from typing import Any
from unittest.mock import patch

import pytest


@pytest.mark.parametrize("limit", [1, 5])
@pytest.mark.parametrize("empty", [True, False])
def test_without_discovery_all_four_replays_keep_the_original_rules(
    limit: int, empty: bool
) -> None:
    assert find_spec("c2hunter_controller._discovery_selection") is not None
    from c2hunter_controller import ai_discovery
    from c2hunter_controller._discovery_selection import Arm, Selection, select_review

    a, b, c = "192.0.2.1", "192.0.2.2", "192.0.2.3"
    rules = () if empty else ((b, 0), (c, 100), (a, 0))
    expected = () if empty else (c, a, b)[:limit]
    with patch.object(
        ai_discovery, "select_shadow_candidates", wraps=ai_discovery.select_shadow_candidates
    ) as replay:
        result = select_review(rules=rules, behavior=(), matches=(), limit=limit)
    assert [call.kwargs["limit"] for call in replay.call_args_list] == [limit] * 4
    assert result == Selection(
        items=(),
        arms=tuple(
            Arm(name, len(rules), expected, (), ())
            for name in ("RULE", "BEHAVIOR", "IOC", "COMBINED")
        ),
    )


@pytest.mark.parametrize("score", [85, 0])
def test_saved_literal_breaks_rule_ties_before_formatting_the_first_five(score: int) -> None:
    from c2hunter_controller import ai_discovery
    from c2hunter_controller._discovery_selection import Arm, Selection, select_review

    peers = tuple(f"2001:db8::{n}" for n in range(1, 7))
    rules = tuple((peer, score) for peer in reversed(peers[:5])) + (("2001:0db8::6", score),)
    with patch.object(
        ai_discovery, "select_shadow_candidates", wraps=ai_discovery.select_shadow_candidates
    ) as replay:
        result = select_review(rules=rules, behavior=(), matches=(), limit=5)
    expected = (peers[5], *peers[:4])
    assert result == Selection(
        items=(),
        arms=tuple(
            Arm(name, 6, expected, (), ()) for name in ("RULE", "BEHAVIOR", "IOC", "COMBINED")
        ),
    )
    assert replay.call_count == 4
    for call in replay.call_args_list:
        legacy, discovery = call.args
        assert tuple((row["candidate_ip"], row["score"]) for row in legacy) == rules
        assert discovery == []
        assert call.kwargs == {"limit": 5}


def test_canonical_overlaps_share_saved_zero_score_rule_keys_not_reservations() -> None:
    from c2hunter_controller import ai_discovery
    from c2hunter_controller._discovery_selection import Arm, Item, Selection, select_review

    a, b, c, d, e, f, new_behavior, new_ioc = (f"2001:db8::{n}" for n in range(1, 9))
    saved_d, saved_f = "2001:0db8::4", "2001:0db8::6"
    rules = ((a, 85), (b, 85), (c, 0), (saved_f, 0), (e, 0), (saved_d, 0))
    behavior = ((f, 100, True), (d, 100, True), ("2001:0db8::7", 0, False))
    matches = ((d, ("IP",), 1), (f, ("IP",), 1), (new_ioc, ("IP",), 1))
    with patch.object(
        ai_discovery, "select_shadow_candidates", wraps=ai_discovery.select_shadow_candidates
    ) as replay:
        with pytest.raises(ValueError, match="^REVIEW_SOURCE$"):
            select_review(rules=rules + ((d, 0),), behavior=behavior, matches=matches, limit=5)
        replay.assert_not_called()
        result = select_review(rules=rules, behavior=behavior, matches=matches, limit=5)
    pair = (new_ioc, new_behavior)
    assert result == Selection(
        items=(
            Item(d, 0, 100, True, ("IP",), 1, "BOTH", "RANKED"),
            Item(new_ioc, None, None, False, ("IP",), 1, "IOC", "DISCOVERY_RESERVED"),
            Item(new_behavior, None, 0, False, (), 0, "BEHAVIOR", "DISCOVERY_RESERVED"),
            Item(f, 0, 100, True, ("IP",), 1, "BOTH", "BUDGET_LIMIT"),
        ),
        arms=(
            Arm("RULE", 6, (a, b, d, f, c), (), ()),
            Arm("BEHAVIOR", 7, (new_behavior, a, b, d, f), (new_behavior,), (c,)),
            Arm("IOC", 7, (new_ioc, a, b, d, f), (new_ioc,), (c,)),
            Arm("COMBINED", 8, (*pair, a, b, d), pair, (f, c)),
        ),
    )
    assert [
        tuple(row["candidate_ip"] for row in call.args[1]) for call in replay.call_args_list
    ] == [
        (),
        (saved_d, saved_f, new_behavior),
        (saved_d, saved_f, new_ioc),
        (saved_d, saved_f, *pair),
    ]


def test_one_slot_is_shared_and_each_arm_can_only_use_its_own_evidence() -> None:
    from c2hunter_controller._discovery_selection import Arm, Item, Selection, select_review

    rule = "2001:db8::1"
    b, c, d = "192.0.2.2", "192.0.2.3", "192.0.2.4"
    kinds = ("CERT_SHA256", "DOMAIN", "IP")
    rules = ((rule, 99),)
    behavior = (("2001:0db8::1", 99, True), (d, 0, False), (b, 100, True))
    matches = ((rule, ("IP",), 1), (d, ("DOMAIN",), 1), (c, kinds, 2048))
    expected = Selection(
        items=(
            Item(d, None, 0, False, ("DOMAIN",), 1, "BOTH", "DISCOVERY_RESERVED"),
            Item(rule, 99, 99, True, ("IP",), 1, "BOTH", "BUDGET_LIMIT"),
            Item(c, None, None, False, kinds, 2048, "IOC", "BUDGET_LIMIT"),
            Item(b, None, 100, True, (), 0, "BEHAVIOR", "BUDGET_LIMIT"),
        ),
        arms=(
            Arm("RULE", 1, (rule,), (), ()),
            Arm("BEHAVIOR", 3, (b,), (b,), (rule,)),
            Arm("IOC", 3, (c,), (c,), (rule,)),
            Arm("COMBINED", 4, (d,), (d,), (rule,)),
        ),
    )
    assert select_review(rules=rules, behavior=behavior, matches=matches, limit=1) == expected
    assert (
        select_review(rules=rules, behavior=behavior[::-1], matches=matches[::-1], limit=1)
        == expected
    )


def test_replay_requires_exact_integer_k_and_never_adds_reservations_to_the_budget() -> None:
    from c2hunter_controller import ai_discovery
    from c2hunter_controller._discovery_selection import Arm, Item, select_review

    r1, r2, r3, r4, r5 = (f"198.51.100.{i}" for i in range(1, 6))
    a, b, c, d = (f"192.0.2.{i}" for i in range(1, 5))
    rules = ((r1, 20), (r2, 60), (r3, 30), (r4, 85), (r5, 70))
    behavior = ((b, 99, True), (a, 99, False), (r5, 100, True), (d, 0, False))
    matches = ((r5, ("IP",), 1), (c, ("DOMAIN",), 3), (d, ("IP",), 1))
    baseline = (r4, r5, r2, r3, r1)
    for k in range(1, 6):
        result = select_review(rules=rules, behavior=behavior, matches=matches, limit=k)
        assert result.arms[0] == Arm("RULE", 5, baseline[:k], (), ())
        for arm, pair in zip(result.arms[1:], ((a, b), (c, d), (d, c)), strict=True):
            assert arm.selected == (pair + baseline)[:k]
            assert arm.gained == pair[:k]
            assert arm.displaced == baseline[max(0, k - 2) : k]
    assert result.items == (
        Item(r5, 70, 100, True, ("IP",), 1, "BOTH", "RANKED"),
        Item(d, None, 0, False, ("IP",), 1, "BOTH", "DISCOVERY_RESERVED"),
        Item(c, None, None, False, ("DOMAIN",), 3, "IOC", "DISCOVERY_RESERVED"),
        Item(a, None, 99, False, (), 0, "BEHAVIOR", "BUDGET_LIMIT"),
        Item(b, None, 99, True, (), 0, "BEHAVIOR", "BUDGET_LIMIT"),
    )
    invalid: tuple[Any, ...] = (True, 1.0, "5", None, 0, 6)
    with patch.object(
        ai_discovery, "select_shadow_candidates", wraps=ai_discovery.select_shadow_candidates
    ) as replay:
        for value in invalid:
            with pytest.raises(ValueError, match="^REVIEW_LIMIT$"):
                select_review(rules=rules, behavior=behavior, matches=matches, limit=value)
        replay.assert_not_called()
