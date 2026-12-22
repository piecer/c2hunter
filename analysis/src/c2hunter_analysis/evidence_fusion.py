"""Group saved signals for review without recomputing any detector score."""

from collections.abc import Collection
from dataclasses import dataclass
from ipaddress import ip_address

_KINDS = ("CERT_SHA256", "DOMAIN", "IP")
_MAX_PEERS = 256


@dataclass(frozen=True, slots=True)
class Evidence:
    peer: str
    rule_score: int | None
    behavior_score: int | None
    timing: bool
    kinds: tuple[str, ...]
    distinct: int
    priority: str


def _check_rows(rows: tuple[object, ...], width: int) -> None:
    if type(rows) is not tuple:
        raise ValueError("REVIEW_SOURCE")
    if len(rows) > _MAX_PEERS:
        raise ValueError("REVIEW_LIMIT")
    if any(type(row) is not tuple or len(row) != width for row in rows):
        raise ValueError("REVIEW_SOURCE")


def _peer(raw: str, seen: Collection[str]) -> str:
    if type(raw) is not str or len(raw) > 45 or "%" in raw:
        raise ValueError("REVIEW_SOURCE")
    try:
        peer = str(ip_address(raw))
    except ValueError:
        raise ValueError("REVIEW_SOURCE") from None
    if peer in seen:
        raise ValueError("REVIEW_SOURCE")
    return peer


def _score(value: int) -> int:
    if type(value) is not int or not 0 <= value <= 100:
        raise ValueError("REVIEW_SOURCE")
    return value


def _check_hit(kinds: tuple[str, ...], count: int) -> None:
    if (
        type(kinds) is not tuple
        or not 1 <= len(kinds) <= len(_KINDS)
        or any(type(kind) is not str for kind in kinds)
        or kinds != tuple(kind for kind in _KINDS if kind in kinds)
        or type(count) is not int
        or not len(kinds) <= count <= 2048
        or (kinds == ("IP",) and count != 1)
    ):
        raise ValueError("REVIEW_SOURCE")


def _order(item: Evidence) -> tuple[int, int, str]:
    return ("BOTH", "IOC", "BEHAVIOR").index(item.priority), -(item.behavior_score or 0), item.peer


def fuse_evidence(
    *,
    rules: tuple[tuple[str, int], ...],
    behavior: tuple[tuple[str, int, bool], ...],
    matches: tuple[tuple[str, tuple[str, ...], int], ...],
) -> tuple[dict[str, int], tuple[Evidence, ...]]:
    """Return the separate rule lane and one evidence group per discovery peer."""
    _check_rows(rules, 2)
    _check_rows(behavior, 3)
    _check_rows(matches, 3)
    scores: dict[str, int] = {}
    anomalies: dict[str, tuple[int, bool]] = {}
    hits: dict[str, tuple[tuple[str, ...], int]] = {}
    for raw, value in rules:
        scores[_peer(raw, scores)] = _score(value)
    for raw, value, flag in behavior:
        if type(flag) is not bool:
            raise ValueError("REVIEW_SOURCE")
        anomalies[_peer(raw, anomalies)] = _score(value), flag
    for raw, names, count in matches:
        _check_hit(names, count)
        hits[_peer(raw, hits)] = names, count
    discovery = anomalies.keys() | hits.keys()
    if len(scores.keys() | discovery) > _MAX_PEERS:
        raise ValueError("REVIEW_LIMIT")
    groups = []
    for peer in discovery:
        score, timing = anomalies.get(peer, (None, False))
        kinds, distinct = hits.get(peer, ((), 0))
        priority = "BOTH" if score is not None and kinds else "IOC" if kinds else "BEHAVIOR"
        groups.append(Evidence(peer, scores.get(peer), score, timing, kinds, distinct, priority))
    return scores, tuple(sorted(groups, key=_order))
