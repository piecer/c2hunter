"""Label-blind offline review priorities. Never a production filter or a benign verdict."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any

from c2hunter_analysis.domain import AnalysisContext, Candidate, Evidence, Flow

from ._discovery_selection import select_review
from .c2_evaluation_matching import _identity

_CADENCE = {"SINGLE_HOST_BEACON", "PERIODIC_BEACON"}
_FAMILIES = {
    "PERIODIC_BEACON": "CADENCE",
    "SINGLE_HOST_BEACON": "CADENCE",
    "NON_WELL_KNOWN_PORT": "PORT",
    "ANALYST_PAYLOAD_SIGNATURE": "SIGNATURE",
    "COMMAND_ATTACK_CORRELATION": "COMMAND",
    "SYNCHRONIZED_COMMUNICATION": "SYNCHRONIZED",
    "COMMON_DESTINATION": "SHARED",
    "MULTI_SENSOR_CONTEXT": "SENSORS",
    "LOW_VOLUME_PERSISTENCE_RARITY": "PERSISTENCE",
    "PROTOCOL_PAYLOAD_SIMILARITY": "SIMILARITY",
    "ML_POPULATION_ANOMALY": "ANOMALY",
}


@dataclass(frozen=True, slots=True)
class Priority:
    families: tuple[str, ...]
    indicators: tuple[str, ...]
    defer: bool

    def report(self) -> dict[str, Any]:
        return {
            "families": list(self.families),
            "indicators": list(self.indicators),
            "defer": self.defer,
        }


def _observations(flows: list[Flow]) -> dict[str, list[Flow]]:
    groups: dict[str, list[Flow]] = defaultdict(list)
    for flow in flows:
        key = _identity(flow)
        if key:
            groups[key[2]].append(flow)
        else:
            # A row with unknown roles vetoes deferral for either endpoint.
            groups[flow.source_ip].append(flow)
            groups[flow.destination_ip].append(flow)
    return groups


def _single_service(flows: list[Flow]) -> bool:
    if not flows:
        return False
    key = _identity(flows[0])
    return (
        key is not None
        and key[3] in {"TCP", "UDP"}
        and key[4] is not None
        and all(_identity(flow) == key for flow in flows)
    )


def _indicators(
    candidate: Candidate, flows: list[Flow], context: AnalysisContext
) -> tuple[str, ...]:
    tags = set()
    adjustments = {item.kind for item in candidate.adjustments}
    if adjustments & {"HIGH_VOLUME", "HIGH_VOLUME_TCP_SESSION"}:
        tags.add("BULK_TRANSFER")
    if "CDN_CLOUD" in adjustments:
        tags.add("CLOUD_CDN_SAAS")
    for item in candidate.evidence:
        if (
            item.type == "TCP_SESSION_QUALITY"
            and item.metrics.get("established_connections", 0) > 1
        ):
            tags.add("RECONNECT")
    peer = candidate.candidate_ip
    services = {key[3:5] for flow in flows if (key := _identity(flow)) is not None}
    for kind, port in (("DNS", 53), ("NTP", 123)):
        trusted = context.parameters.get(f"trusted_{kind.lower()}_servers", ())
        if peer in trusted and ("UDP", port) in services:
            tags.add(kind)
    return tuple(sorted(tags))


def _priority(
    candidate: Candidate,
    flows: list[Flow],
    gate_kinds: set[str],
    context: AnalysisContext,
    applied: bool,
) -> Priority:
    weights = context.parameters.get("detector_weights", {})
    families = {
        _FAMILIES.get(item.type, "OTHER")
        for item in candidate.evidence
        if item.type != "TCP_SESSION_QUALITY"
        and item.contribution > 0
        and weights.get(item.detector, 1) > 0
    }
    # Even a different service that lost IP-level arbitration can veto demotion.
    defer = (
        applied
        and families == {"CADENCE"}
        and not gate_kinds.difference(_CADENCE, {"TCP_SESSION_QUALITY"})
        and _single_service(flows)
    )
    return Priority(tuple(sorted(families)), _indicators(candidate, flows, context), defer)


def review_priorities(
    pool: list[Candidate],
    flows: list[Flow],
    context: AnalysisContext,
    gate: list[Evidence],
    warnings: set[str],
) -> dict[str, Priority]:
    groups = _observations(flows)
    kinds: dict[str, set[str]] = defaultdict(set)
    for item in gate:
        kinds[item.candidate_ip].add(item.type)
    applied = "SERVICE_POLICY_APPLIED" in warnings and "SERVICE_SCOPE_FALLBACK" not in warnings
    return {
        c.candidate_ip: _priority(
            c, groups[c.candidate_ip], kinds[c.candidate_ip], context, applied
        )
        for c in pool
        if c.candidate_kind == "C2"
    }


def benign_controls(ledger: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    controls: dict[str, dict[str, int]] = {}
    for row in ledger:
        if row["label"] != "CONFIRMED_BENIGN":
            continue
        counts = controls.setdefault(
            row["control_group"] or "UNSPECIFIED",
            {"episodes": 0, "observed": 0, "selected": 0, "defer_eligible": 0},
        )
        counts["episodes"] += 1
        counts["observed"] += row["observed"]
        counts["selected"] += row["selected"]
        counts["defer_eligible"] += bool(row["review_context"] and row["review_context"]["defer"])
    return controls


_ARMS = ("RULE", "CONTEXT", "DIVERSE")
_LABELS = ("CONFIRMED_C2", "CONFIRMED_BENIGN", "UNKNOWN")


def _challenger(profile: Priority) -> bool:
    # Distinct evidence types, not statistical independence or a verdict.
    known = set(profile.families) - {"OTHER", "SENSORS", "ANOMALY"}
    return len(known) >= 2 or bool(known & {"COMMAND", "SIGNATURE"})


def _alternatives(
    rules: tuple[str, ...], scores: dict[str, int], priorities: dict[str, Priority]
) -> dict[str, tuple[str, ...]]:
    """At most one exchange at the boundary, never across a production score gap."""
    orders = dict.fromkeys(_ARMS, rules)
    if not rules:
        return orders
    cutoff = scores[rules[-1]]
    slots = [i for i, p in enumerate(rules) if scores[p] == cutoff and priorities[p].defer]
    if not slots or cutoff <= 0:
        return orders
    challengers = [
        p
        for p, score in scores.items()
        if p not in rules and score == cutoff and _challenger(priorities[p])
    ]
    if not challengers:
        return orders
    index = slots[-1]
    kept = rules[:index] + rules[index + 1 :]
    covered = {family for p in kept for family in priorities[p].families}
    diverse = max(challengers, key=lambda p: len(set(priorities[p].families) - covered))
    orders["CONTEXT"] = (*kept, challengers[0])
    orders["DIVERSE"] = (*kept, diverse)
    return orders


def _arm(
    selected: tuple[str, ...], baseline: tuple[str, ...], priorities: dict[str, Priority]
) -> dict[str, Any]:
    return {
        "selected": list(selected),
        "gained": [p for p in selected if p not in baseline],
        "displaced": [p for p in baseline if p not in selected],
        "family_counts": dict(Counter(f for p in selected for f in priorities[p].families)),
    }


def compare_review(
    pool: list[Candidate],
    priorities: dict[str, Priority],
    candidate_limit: int,
    review_limit: int,
) -> dict[str, Any]:
    """Compare against S08's rule lane, not the independent AI shadow selector."""
    report: dict[str, Any] = {
        "candidate_limit": candidate_limit,
        "review_limit": review_limit,
        "eligible_c2": len(priorities),
        "status": "POOL_LIMIT",
        "arms": None,
    }
    # Do not truncate the pool to fit S08 or consume a communication-status slot.
    if len(priorities) > 256:
        return report
    rules = tuple(
        (c.candidate_ip, c.score) for c in pool[:candidate_limit] if c.candidate_kind == "C2"
    )
    baseline = select_review(rules=rules, behavior=(), matches=(), limit=review_limit)
    peers = baseline.arms[0].selected
    scores = {c.candidate_ip: c.score for c in pool if c.candidate_kind == "C2"}
    orders = _alternatives(peers, scores, priorities)
    report.update(
        status="READY",
        arms={name: _arm(order, peers, priorities) for name, order in orders.items()},
        peers={
            p: {"score": scores[p], **priorities[p].report()}
            for p in sorted({p for order in orders.values() for p in order})
        },
    )
    return report


def bind_review(ledger: list[dict[str, Any]], comparison: dict[str, Any]) -> None:
    # Only score against labels *after* the complete label-blind ordering is frozen.
    arms = comparison["arms"]
    for row in ledger:
        row["review_selected"] = (
            {
                name: row["policy_scored_evidence"] and row["peer"] in arm["selected"]
                for name, arm in arms.items()
            }
            if arms is not None
            else None
        )


def _movement(rows: list[dict[str, Any]], name: str) -> dict[str, int]:
    votes = [r["review_selected"] for r in rows]
    return {
        "selected": sum(v[name] for v in votes),
        "gained": sum(v[name] and not v["RULE"] for v in votes),
        "lost": sum(v["RULE"] and not v[name] for v in votes),
    }


def _effect(cases: list[dict[str, Any]], rows: list[dict[str, Any]], name: str) -> dict[str, Any]:
    assigned = {(r["case_id"], r["peer"]) for r in rows if r["policy_scored_evidence"]}
    result: dict[str, Any] = {
        label: _movement([r for r in rows if r["label"] == label], name) for label in _LABELS
    }
    for field in ("selected", "gained", "displaced"):
        result[f"unassigned_{field}"] = sum(
            (case["case_id"], peer) not in assigned
            for case in cases
            for peer in case["review_comparison"]["arms"][name][field]
        )
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        if row["label"] == "CONFIRMED_BENIGN":
            groups[row["control_group"] or "UNSPECIFIED"].append(row)
    result["controls"] = {key: _movement(data, name) for key, data in groups.items()}
    return result


def review_effect(cases: list[dict[str, Any]], ledger: list[dict[str, Any]]) -> dict[str, Any]:
    ready = [c for c in cases if c["review_comparison"]["status"] == "READY"]
    rows = [row for row in ledger if row["review_selected"] is not None]
    return {
        "measured_cases": len(ready),
        "excluded_cases": len(cases) - len(ready),
        "eligible_benign_episodes": sum(
            r["label"] == "CONFIRMED_BENIGN" and r["review_context"] is not None for r in rows
        ),
        **{name: _effect(ready, rows, name) if ready else None for name in _ARMS},
    }
