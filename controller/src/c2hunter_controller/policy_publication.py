"""Admit service-v1 reports before publishing any worker-owned fields."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from c2hunter_analysis.candidate_selection import candidate_limit
from c2hunter_analysis.policy_trace import (
    SIGNATURE_PIN,
    TRUNCATED,
    VERSION,
    Fact,
    bound_policy_coverage,
    candidate_fact,
    peer_key,
    signature_digest,
    validate_policy_trace,
)

from .api_errors import ApiError

_INVALID = "invalid C2 policy result"


def pin_policy_signatures(job: dict[str, Any]) -> None:
    """Keep a controller-owned commitment in metadata before signatures detach."""
    if job.get("analysis", {}).get("c2_policy_version") != VERSION:
        return
    try:
        job[SIGNATURE_PIN] = signature_digest(job["payload_signatures"])
    except ValueError as exc:
        raise ApiError(
            409, "C2_POLICY_SNAPSHOT_INVALID", "Unsupported saved C2 policy snapshot"
        ) from exc


def require_policy_pin(job: dict[str, Any]) -> None:
    """A repository summary omits detached rows, even for nonempty signatures."""
    if job.get("analysis", {}).get("c2_policy_version") == VERSION and SIGNATURE_PIN not in job:
        raise ValueError(_INVALID)


def _check_fields(value: Any, expected: dict[str, Any]) -> None:
    if type(value) is not dict or value.keys() != expected.keys():
        raise ValueError(_INVALID)
    if any(type(value[k]) is not type(v) or value[k] != v for k, v in expected.items()):
        raise ValueError(_INVALID)


def private_policy_keys(job: dict[str, Any]) -> set[str]:
    """Never forward arbitrary stored warning text or peer-level diagnostics."""
    hidden = {"c2_policy_trace", "c2_policy_binding", SIGNATURE_PIN}
    if "c2_policy_coverage" not in job:
        return hidden
    policy = job.get("analysis")
    trace = job.get("c2_policy_trace")
    if (
        job.get("status") in ("COMPLETED", "PARTIALLY_COMPLETED")
        and type(policy) is dict
        and policy.get("module", "c2") == "c2"
        and policy.get("c2_policy_version") == VERSION
        and type(trace) is dict
    ):
        try:
            _check_fields(job["c2_policy_coverage"], bound_policy_coverage(job, trace))
            return hidden
        except ValueError:
            pass
    return hidden | {"c2_policy_coverage"}


def _selection(policy: dict[str, Any], selection: Any) -> int:
    limit = candidate_limit(policy)
    if type(selection) is not dict or type(selection.get("eligible_count")) is not int:
        raise ValueError(_INVALID)
    eligible = selection["eligible_count"]
    if not 0 <= eligible < 2**63:
        raise ValueError(_INVALID)
    selected = min(limit, eligible)
    _check_fields(
        selection,
        {
            "limit": limit,
            "eligible_count": eligible,
            "selected_count": selected,
            "omitted_count": eligible - selected,
            "truncated": eligible > selected,
        },
    )
    return selected


def _retained(policy: dict[str, Any], rows: Any, count: int) -> list[Fact]:
    minimum = policy.get("minimum_candidate_score", 0)
    if (
        type(minimum) is not int
        or not 0 <= minimum <= 100
        or type(rows) is not list
        or len(rows) > count
    ):
        raise ValueError(_INVALID)
    facts = []
    seen: set[str] = set()
    for row in rows:
        if type(row) is not dict:
            raise ValueError(_INVALID)
        fact = candidate_fact(row.get("candidate_ip"), row.get("candidate_kind"), row.get("score"))
        key = peer_key(fact[0])
        if key in seen or (fact[1] == "C2" and fact[2] < minimum):
            raise ValueError(_INVALID)
        seen.add(key)
        facts.append(fact)
    facts.sort(key=lambda item: (-item[2], item[0]))
    return facts


def admit_policy(
    job: dict[str, Any],
    payload: dict[str, Any],
    candidates: list[dict[str, Any]],
    selection: dict[str, int | bool],
) -> dict[str, Any]:
    """Validate both the worker's original and the controller's durable projection."""
    policy = job.get("analysis", {})
    if type(policy) is not dict or type(payload) is not dict or "c2_policy_coverage" in payload:
        raise ValueError(_INVALID)
    version = policy.get("c2_policy_version", "legacy")
    if version == "legacy" and "c2_policy_trace" not in payload:
        return {}
    if version != VERSION:
        raise ValueError(_INVALID)
    count = _selection(policy, selection)
    _check_fields(payload.get("candidate_selection"), selection)
    facts = _retained(policy, candidates, count)
    if len(facts) != count or _retained(policy, payload.get("candidates"), count) != facts:
        raise ValueError(_INVALID)
    trace = payload.get("c2_policy_trace")
    coverage, winners = validate_policy_trace(job, trace, facts)
    if facts != winners or selection["eligible_count"] != coverage["eligible_count"]:
        raise ValueError(_INVALID)
    return {"c2_policy_trace": deepcopy(trace), "c2_policy_coverage": coverage}


def _saved_selection(
    job: dict[str, Any], rows: list[dict[str, Any]]
) -> tuple[list[Fact], dict[str, Any] | None]:
    policy = job.get("analysis")
    if type(policy) is not dict or policy.get("module", "c2") != "c2":
        raise ValueError(_INVALID)
    selection = job.get("candidate_selection", {})
    count = _selection(policy, selection)
    # Retrospective allowlisting updates the visible count. The bound selection
    # remains authoritative for the original count, even after subsequent deletion.
    visible = job.get("candidate_count")
    if type(visible) is not int or not 0 <= visible <= count:
        raise ValueError(_INVALID)
    retained = _retained(policy, rows, count)
    if policy.get("c2_policy_version", "legacy") == "legacy":
        if visible != count or len(retained) != count:
            raise ValueError(_INVALID)
        if "c2_policy_trace" in job or "c2_policy_coverage" in job:
            raise ValueError(_INVALID)
        return retained, None

    trace = job.get("c2_policy_trace", {})
    coverage, winners = validate_policy_trace(job, trace, retained)
    _check_fields(job.get("c2_policy_coverage"), coverage)
    # Deletions do not rewrite a complete, bound selection. A substituted peer,
    # changed kind or inconsistent score cannot be treated as the original run.
    if selection["eligible_count"] != coverage["eligible_count"]:
        raise ValueError(_INVALID)
    if not set(retained) <= set(winners):
        raise ValueError(_INVALID)
    return winners, None if TRUNCATED in coverage["warnings"] else trace["peers"]


def _miss(peers: dict[str, Any] | None, key: str, minimum: int) -> tuple[str, int | None]:
    if peers is None:
        return "UNKNOWN", None
    for ip, row in peers.items():
        if peer_key(ip) == key:
            if row is None:
                return "POLICY_FILTERED", None
            below = row["kind"] == "C2" and row["score"] < minimum
            return ("BELOW_MINIMUM" if below else "TOP_N_CAP"), row["score"]
    return "NO_POST_GATE_EVIDENCE", None


def actual_publication(
    job: dict[str, Any], rows: list[dict[str, Any]] | None, candidate_ip: str
) -> dict[str, Any]:
    """Project only the requested IP. No detector or today's policy is consulted."""
    unknown = {
        "scope": "IP",
        "status": "UNKNOWN",
        "reason": "UNKNOWN",
        "retention": "UNKNOWN",
        "score": None,
    }
    if rows is None or job.get("status") not in ("COMPLETED", "PARTIALLY_COMPLETED"):
        return unknown
    try:
        key = peer_key(candidate_ip)
        winners, peers = _saved_selection(job, rows)
    except ValueError:
        return unknown
    winner = next((fact for fact in winners if peer_key(fact[0]) == key), None)
    if winner is None:
        reason, score = _miss(peers, key, job["analysis"].get("minimum_candidate_score", 0))
        return {
            **unknown,
            "status": "NOT_PUBLISHED",
            "reason": reason,
            "score": score,
            "retention": "NOT_RETAINED",
        }
    ip, kind, original = winner
    current = next((row for row in rows if row["candidate_ip"] == ip), None)
    retention = "NOT_RETAINED"
    if current is not None:
        retention = "EXCLUDED" if current.get("excluded") is True else "RETAINED"
    return {
        "scope": "IP",
        "status": kind,
        "reason": "PUBLISHED" if kind == "C2" else "COMMUNICATION_STATUS",
        "retention": retention,
        # Legacy rows can be manually rescored; no immutable score was captured.
        "score": original if "c2_policy_trace" in job else None,
    }
