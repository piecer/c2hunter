"""Replay a saved rule lane at a fixed review budget, with no job or model calls."""

from dataclasses import dataclass
from ipaddress import ip_address
from typing import Any

from c2hunter_analysis.evidence_fusion import Evidence, fuse_evidence

from . import ai_discovery


@dataclass(frozen=True, slots=True)
class Item(Evidence):
    reason: str


@dataclass(frozen=True, slots=True)
class Arm:
    name: str
    pool: int
    selected: tuple[str, ...]
    gained: tuple[str, ...]
    displaced: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Selection:
    items: tuple[Item, ...]
    arms: tuple[Arm, ...]


def _review_items(groups: tuple[Evidence, ...], reasons: dict[str, str]) -> tuple[Item, ...]:
    # Stable partition: preserve evidence priority within each side of the budget.
    ordered = sorted(groups, key=lambda group: reasons[group.peer] == "BUDGET_LIMIT")
    return tuple(
        Item(
            group.peer,
            group.rule_score,
            group.behavior_score,
            group.timing,
            group.kinds,
            group.distinct,
            group.priority,
            reasons[group.peer],
        )
        for group in ordered
    )


def _lanes(groups: tuple[Evidence, ...]) -> dict[str, dict[str, int]]:
    # Only the reservation comparator sees these keys. IOC alone is a tie;
    # COMBINED uses the private ordinal of the already ordered evidence groups.
    return {
        "RULE": {},
        "BEHAVIOR": {g.peer: g.behavior_score for g in groups if g.behavior_score is not None},
        "IOC": {g.peer: 0 for g in groups if g.kinds},
        "COMBINED": {g.peer: len(groups) - i for i, g in enumerate(groups)},
    }


def _shadow_candidates(keys: dict[str, int], literals: dict[str, str]) -> list[dict[str, Any]]:
    # The selector merges by exact string, so overlaps need the same key as the rule.
    return [
        {"id": peer, "candidate_ip": literals.get(peer, peer), "behavior_anomaly_score": key}
        for peer, key in keys.items()
    ]


def select_review(
    *,
    rules: tuple[tuple[str, int], ...],
    behavior: tuple[tuple[str, int, bool], ...],
    matches: tuple[tuple[str, tuple[str, ...], int], ...],
    limit: int,
) -> Selection:
    if type(limit) is not int or not 1 <= limit <= 5:
        raise ValueError("REVIEW_LIMIT")
    scores, groups = fuse_evidence(rules=rules, behavior=behavior, matches=matches)
    # The selector breaks score ties on the saved spelling. Carry the canonical
    # identity separately so the literal never enters the public comparison.
    literals = {str(ip_address(literal)): literal for literal, _ in rules}
    legacy: list[dict[str, Any]] = [
        {"id": peer, "candidate_ip": literals[peer], "score": score}
        for peer, score in scores.items()
    ]
    arms: list[Arm] = []
    reasons: dict[str, str] = {}
    for name, keys in _lanes(groups).items():
        selected, inventory, summary = ai_discovery.select_shadow_candidates(
            legacy, _shadow_candidates(keys, literals), limit=limit
        )
        peers = tuple(item["id"] for item in selected)
        baseline = arms[0].selected if arms else peers
        gained = tuple(peer for peer in peers if peer not in baseline)
        displaced = tuple(peer for peer in baseline if peer not in peers)
        arms.append(Arm(name, summary["candidate_pool_count"], peers, gained, displaced))
        if name == "COMBINED":
            reasons = {row["candidate_id"]: row["reason"] for row in inventory}
    return Selection(_review_items(groups, reasons), tuple(arms))
