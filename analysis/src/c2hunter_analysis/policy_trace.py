"""Private IP-level facts from one service-v1 run. Never rerun a detector here."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from datetime import datetime
from ipaddress import ip_address, ip_network
from typing import Any

from .candidate_selection import candidate_limit
from .domain import Candidate, Evidence

VERSION = "service-v1"
SIGNATURE_PIN = "c2_policy_signature_digest"
TRUNCATED = "TRACE_TRUNCATED"
_WARNINGS = frozenset(
    {
        "COMMAND_LEGACY_FALLBACK",
        "SERVICE_SCOPE_FALLBACK",
        "SERVICE_SCOPE_AMBIGUOUS",
        "SERVICE_POLICY_APPLIED",
    }
)
_MAX_PEERS = 2048
_MAX_EVIDENCE = 8192
_MAX_SNAPSHOT_UNITS = 2**20
_COUNTS = ("scored_count", "eligible_count", "selected_count")
_INVALID = "invalid C2 policy trace"
Fact = tuple[str, str, int]


def _scalar_cost(value: Any) -> int:
    if type(value) is str and len(value) <= 4096:
        return len(value) + 1
    if value is None or type(value) in (bool, float):
        return 1
    if type(value) is int and value.bit_length() <= 4096:
        return 1
    raise ValueError(_INVALID)


def _check_snapshot(value: Any, depth: int = 0) -> int:
    """Bound scalar escaping, integer rendering and key sorting before JSON encoding."""
    children: Iterable[Any]
    if depth > 4:
        raise ValueError(_INVALID)
    if type(value) is dict:
        if len(value) > 128 or any(type(k) is not str or len(k) > 128 for k in value):
            raise ValueError(_INVALID)
        children = value.values()
    elif type(value) is list:
        if len(value) > 65536:
            raise ValueError(_INVALID)
        children = value
    else:
        return _scalar_cost(value)
    cost = 1
    for child in children:
        cost += _check_snapshot(child, depth + 1)
        if cost > _MAX_SNAPSHOT_UNITS:
            raise ValueError(_INVALID)
    return cost


def _check_scope(snapshot: dict[str, Any]) -> None:
    # Pure selector fixtures can omit scope. Bind supplied literals without coercion.
    for key in ("start_time", "end_time"):
        if key in snapshot:
            if type(snapshot[key]) is not str:
                raise ValueError(_INVALID)
            datetime.fromisoformat(snapshot[key])
    for key in ("internal_networks", "sensor_ids"):
        if key in snapshot:
            values = snapshot[key]
            if type(values) is not list or any(type(v) is not str for v in values):
                raise ValueError(_INVALID)
    for network in snapshot.get("internal_networks", ()):
        ip_network(network, strict=False)


def _snapshot(job: dict[str, Any], *, scope_growth: int = 0) -> dict[str, Any]:
    # The admission reader has job metadata, not the detached dataset/signatures.
    snapshot: dict[str, Any] = {
        key: job.get(key) for key in ("id", "dataset_id", "created_at", "analysis")
    }
    snapshot["allowlist"] = job.get("allowlist", [])
    for key in ("start_time", "end_time", "internal_networks", "sensor_ids"):
        if key in job:
            snapshot[key] = job[key]
    if _check_snapshot(snapshot) + scope_growth > _MAX_SNAPSHOT_UNITS:
        raise ValueError(_INVALID)
    _check_scope(snapshot)
    if any(
        type(snapshot[key]) is not str or not snapshot[key]
        for key in ("id", "dataset_id", "created_at")
    ):
        raise ValueError(_INVALID)
    if datetime.fromisoformat(snapshot["created_at"]).utcoffset() is None:
        raise ValueError(_INVALID)
    return snapshot


def _digest(value: Any) -> str:
    # This detects stale/mixed snapshots, not a malicious worker recomputing the digest.
    digest = hashlib.sha256()
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"), allow_nan=False)
    for part in encoder.iterencode(value):
        digest.update(part.encode("ascii"))
    return digest.hexdigest()


def signature_digest(payload_signatures: Any) -> str:
    """Commit to the ordered signature snapshot, without retaining an encoded copy."""
    if type(payload_signatures) is not list:
        raise ValueError(_INVALID)
    _check_snapshot(payload_signatures)
    for item in payload_signatures:
        if (
            type(item) is not dict
            or type(item.get("id")) is not str
            or not item["id"]
            or ("enabled" in item and type(item["enabled"]) is not bool)
            or any(isinstance(value, dict | list) for value in item.values())
        ):
            raise ValueError(_INVALID)
    return _digest(payload_signatures)


def _saved_signature_digest(job: dict[str, Any]) -> str:
    if SIGNATURE_PIN not in job:
        # Offline and hand-built jobs can omit signatures; admissions always pin them.
        if "c2_policy_binding" in job or "reanalysis_request_binding" in job:
            raise ValueError(_INVALID)
        return signature_digest(job.get("payload_signatures", []))
    pin = job[SIGNATURE_PIN]
    if type(pin) is not str or len(pin) != 64:
        raise ValueError(_INVALID)
    if "payload_signatures" in job and signature_digest(job["payload_signatures"]) != pin:
        raise ValueError(_INVALID)
    return pin


def _limits(job: dict[str, Any]) -> tuple[int, int]:
    policy = job.get("analysis")
    if type(policy) is not dict or policy.get("c2_policy_version") != VERSION:
        raise ValueError(_INVALID)
    minimum = policy.get("minimum_candidate_score", 0)
    window = policy.get("command_correlation_window_seconds", 10)
    if (
        policy.get("module", "c2") != "c2"
        or type(minimum) is not int
        or not 0 <= minimum <= 100
        or type(window) is not int
        or not 1 <= window <= 30
        or type(policy.get("single_host_detection_enabled", False)) is not bool
    ):
        raise ValueError(_INVALID)
    return minimum, candidate_limit(policy)


def validate_policy_snapshot(job: dict[str, Any], *, scope_growth: int = 0) -> None:
    """Reserve space for scope values completed later, without changing the bound input."""
    if type(scope_growth) is not int or scope_growth < 0:
        raise ValueError(_INVALID)
    _limits(job)
    _snapshot(job, scope_growth=scope_growth)


def peer_key(ip: Any) -> str:
    """Compare IP identity without changing the selector's literal tie-break."""
    if type(ip) is not str or len(ip) > 45 or "%" in ip:
        raise ValueError(_INVALID)
    return str(ip_address(ip))


def candidate_fact(ip: Any, kind: Any, score: Any) -> Fact:
    if (
        type(kind) is not str
        or kind not in ("C2", "COMMUNICATION_STATUS")
        or type(score) is not int
        or not 0 <= score <= 100
        or (kind == "COMMUNICATION_STATUS" and score != 0)
    ):
        raise ValueError(_INVALID)
    peer_key(ip)
    return ip, kind, score


def _capture(
    evidence: list[Evidence], scored: list[Candidate], selected: list[Candidate]
) -> dict[str, Any] | None:
    if len(evidence) > _MAX_EVIDENCE or len(scored) > _MAX_PEERS:
        return None
    peers: dict[str, Any] = {}
    for item in evidence:
        peer_key(item.candidate_ip)
        if len(peers) == _MAX_PEERS and item.candidate_ip not in peers:
            return None
        peers[item.candidate_ip] = None
    retained = {row.candidate_ip for row in selected}
    for row in scored:
        if row.candidate_ip not in peers or peers[row.candidate_ip] is not None:
            raise ValueError(_INVALID)
        peers[row.candidate_ip] = {
            "kind": row.candidate_kind,
            "score": row.score,
            "selected": row.candidate_ip in retained,
        }
    return peers


def _selected_facts(selected: list[Candidate], minimum: int) -> list[Fact]:
    facts = [candidate_fact(row.candidate_ip, row.candidate_kind, row.score) for row in selected]
    if len({peer_key(ip) for ip, _, _ in facts}) != len(facts):
        raise ValueError(_INVALID)
    if any(kind == "C2" and score < minimum for _, kind, score in facts):
        raise ValueError(_INVALID)
    return facts


def _ranked_selection(trace: dict[str, Any], minimum: int, limit: int) -> list[Fact]:
    # All keys are unscoped IP literals. Including spaces and punctuation a row
    # occupies <128 ASCII bytes; 2048 such rows + a fixed <1 KiB header fit 512 KiB.
    peers = trace["peers"]
    if len({peer_key(ip) for ip in peers}) != len(peers):
        raise ValueError(_INVALID)
    eligible = []
    scored_count = 0
    for ip, row in peers.items():
        if row is None:
            continue
        if type(row) is not dict or row.keys() != {"kind", "score", "selected"}:
            raise ValueError(_INVALID)
        fact = candidate_fact(ip, row["kind"], row["score"])
        scored_count += 1
        if row["score"] >= minimum or row["kind"] == "COMMUNICATION_STATUS":
            eligible.append(fact)
    if scored_count != trace["scored_count"] or len(eligible) != trace["eligible_count"]:
        raise ValueError(_INVALID)
    eligible.sort(key=lambda fact: (-fact[2], fact[0]))
    expected = eligible[:limit]
    winners = {fact[0] for fact in expected}
    if any(row is not None and row["selected"] is not (ip in winners) for ip, row in peers.items()):
        raise ValueError(_INVALID)
    return expected


def build_policy_trace(
    job: dict[str, Any],
    evidence: list[Evidence],
    scored: list[Candidate],
    selected: list[Candidate],
    warnings: set[str],
) -> dict[str, Any]:
    """Absent peer = no post-gate evidence; null = evidence but no policy survivor."""
    minimum, limit = _limits(job)
    if not warnings <= _WARNINGS or len(selected) > min(limit, len(scored)):
        raise ValueError(_INVALID)
    snapshot = _snapshot(job)
    # A worker must bind the inputs it used, never echo a dispatched controller pin.
    snapshot[SIGNATURE_PIN] = signature_digest(job.get("payload_signatures", []))
    winners = _selected_facts(selected, minimum)
    peers = _capture(evidence, scored, selected)
    trace: dict[str, Any] = {
        "version": VERSION,
        "peers": peers or {},
        "scored_count": len(scored),
        "eligible_count": sum(
            row.score >= minimum or row.candidate_kind == "COMMUNICATION_STATUS" for row in scored
        ),
        "selected_count": len(selected),
        "warnings": sorted(warnings if peers is not None else warnings | {TRUNCATED}),
    }
    if len(winners) != min(limit, trace["eligible_count"]):
        raise ValueError(_INVALID)
    if peers is not None and _ranked_selection(trace, minimum, limit) != winners:
        raise ValueError(_INVALID)
    if peers is None:
        # The omitted map cannot recover winners. Keep their commitment so detail
        # can check the binding without loading candidates or detached datasets.
        trace["c2_policy_selection_digest"] = _digest(winners)
    trace["binding"] = _digest([snapshot, trace])
    return trace


def policy_coverage(trace: dict[str, Any]) -> dict[str, Any]:
    """Only counts and closed warnings cross the public job boundary."""
    warnings: Any = trace.get("warnings")
    if (
        trace.get("version") != VERSION
        or type(warnings) is not list
        or len(warnings) > len(_WARNINGS) + 1
        or any(
            type(code) is not str or len(code) > 64 or code not in _WARNINGS | {TRUNCATED}
            for code in warnings
        )
        or warnings != sorted(set(warnings))
        or type(trace.get("peers")) is not dict
        or len(trace["peers"]) > _MAX_PEERS
        or any(type(trace.get(key)) is not int or not 0 <= trace[key] < 2**63 for key in _COUNTS)
    ):
        raise ValueError(_INVALID)
    return {
        "version": VERSION,
        "traced_peer_count": len(trace["peers"]),
        "scored_count": trace["scored_count"],
        "eligible_count": trace["eligible_count"],
        "selected_count": trace["selected_count"],
        "warnings": trace["warnings"].copy(),
    }


def _bound_report(job: dict[str, Any], trace: Any) -> tuple[dict[str, Any], list[Fact]]:
    minimum, limit = _limits(job)
    if type(trace) is not dict:
        raise ValueError(_INVALID)
    coverage = policy_coverage(trace)
    fields = {"version", "peers", "warnings", "binding", *_COUNTS}
    if TRUNCATED in trace["warnings"]:
        fields.add("c2_policy_selection_digest")
        digest = trace.get("c2_policy_selection_digest")
        if trace["peers"] or type(digest) is not str or len(digest) != 64:
            raise ValueError(_INVALID)
    if (
        trace.keys() != fields
        or trace["eligible_count"] > trace["scored_count"]
        or trace["selected_count"] != min(limit, trace["eligible_count"])
        or type(trace["binding"]) is not str
        or len(trace["binding"]) != 64
    ):
        raise ValueError(_INVALID)
    winners = [] if TRUNCATED in trace["warnings"] else _ranked_selection(trace, minimum, limit)
    body = {key: value for key, value in trace.items() if key != "binding"}
    snapshot = _snapshot(job)
    snapshot[SIGNATURE_PIN] = _saved_signature_digest(job)
    if _digest([snapshot, body]) != trace["binding"]:
        raise ValueError(_INVALID)
    return coverage, winners


def bound_policy_coverage(job: dict[str, Any], trace: Any) -> dict[str, Any]:
    return _bound_report(job, trace)[0]


def validate_policy_trace(
    job: dict[str, Any], trace: Any, retained: list[Fact]
) -> tuple[dict[str, Any], list[Fact]]:
    """Recover original winners; a truncated report requires all retained rows."""
    coverage, winners = _bound_report(job, trace)
    if TRUNCATED in coverage["warnings"]:
        if (
            len(retained) != coverage["selected_count"]
            or _digest(retained) != trace["c2_policy_selection_digest"]
        ):
            raise ValueError(_INVALID)
        winners = retained
    return coverage, winners
