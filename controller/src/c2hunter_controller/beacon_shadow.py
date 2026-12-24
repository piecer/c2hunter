"""Offline comparison only. Never publish, rescore or mutate a saved candidate."""

from __future__ import annotations

import os
from collections.abc import Sequence, Set
from dataclasses import KW_ONLY, dataclass, replace
from datetime import UTC, datetime, timedelta, timezone
from itertools import groupby
from typing import Any

from c2hunter_analysis.beacon_features import BeaconFeatures, analyze_beacons
from c2hunter_analysis.behavior_discovery import (
    MAX_CONTEXT_ITEMS,
    MAX_FIELD_CHARS,
    MAX_INPUT_FLOWS,
    MAX_JOB_STREAMS,
    MAX_PEERS,
    MAX_STREAMS_PER_PEER,
    MAX_SYN_OBSERVATIONS,
    MAX_TCP_FLAGS,
)
from c2hunter_analysis.c2_policy import policy_instant
from c2hunter_analysis.candidate_selection import (
    MAX_CANDIDATES_LIMIT,
    candidate_limit,
    select_scored_candidates,
)
from c2hunter_analysis.domain import (
    AllowlistEntry,
    AnalysisContext,
    Candidate,
    Evidence,
    Flow,
    ServiceAddressPool,
)
from c2hunter_analysis.policy_trace import (
    SIGNATURE_PIN,
    bound_policy_coverage,
    signature_digest,
    validate_policy_snapshot,
)
from c2hunter_analysis.protocol_observations import VERSION, observation_replay, summarize_records

from . import jobs
from ._capture_time import instant as capture_instant
from ._capture_time import within_window

_Scope = tuple[str, str, str, str, int]


def _bounded(value: Any, limit: int = MAX_CONTEXT_ITEMS) -> None:
    if not isinstance(value, list | tuple | dict) or len(value) > limit:
        raise ValueError("beacon replay input outside budget")


def _raw_scope(row: dict[str, Any], pool: ServiceAddressPool) -> _Scope:
    inbound = row.get("direction") == "INBOUND"
    if not inbound and row.get("direction") != "OUTBOUND":
        raise ValueError("explicit flow direction required")
    src, dst = pool.admit(row.get("source_ip")), pool.admit(row.get("destination_ip"))
    peer, host = (src, dst) if inbound else (dst, src)
    port = row.get("source_port" if inbound else "destination_port")
    sensor, protocol = row.get("sensor_id"), row.get("protocol")
    if not isinstance(sensor, str) or not 0 < len(sensor) <= MAX_FIELD_CHARS:
        raise ValueError("invalid beacon sensor")
    if protocol not in ("TCP", "UDP") or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("unsupported beacon service")
    return peer, host, sensor, protocol, port


def _inside_window(
    row: dict[str, Any],
    start: datetime,
    end: datetime,
    accepted: set[tuple[str, type, int | float]],
) -> bool:
    stamp, duration = row["timestamp"], row.get("duration_seconds", 0)
    # Only exact wire times with fixed-offset bounds. Never key by the
    # parsed datetime: two observations one nanosecond apart can compare equal.
    if (
        type(stamp) is not str
        or len(stamp) > 64
        or type(duration) not in (int, float)
        or not 0 <= duration <= 31_536_000
        or type(start.tzinfo) is not timezone
        or type(end.tzinfo) is not timezone
    ):
        return within_window(stamp, start, end, duration)
    key = stamp, type(duration), duration
    if key in accepted:
        return True
    if not within_window(stamp, start, end, duration):
        return False
    if len(accepted) < 128:
        accepted.add(key)
    return True


def _admit_rows(rows: list[dict[str, Any]], start: datetime, end: datetime) -> None:
    # The regular adapter normalizes every row *before* target filtering.
    _bounded(rows, MAX_INPUT_FLOWS)
    pool = ServiceAddressPool()
    streams: dict[str, set[tuple[str, str, str, int]]] = {}
    accepted: set[tuple[str, type, int | float]] = set()
    remaining = MAX_SYN_OBSERVATIONS
    total = 0
    for row in rows:
        _bounded(row)
        _bounded(row.get("packet_sizes", ()), 32)
        _bounded(row.get("tcp_flags") or {}, MAX_TCP_FLAGS)
        syn = row.get("tcp_syn_only_observations") or ()
        _bounded(syn, remaining)
        remaining -= len(syn)
        if not _inside_window(row, start, end, accepted):
            raise ValueError("flow outside beacon replay window")
        peer, host, sensor, protocol, port = _raw_scope(row, pool)
        group = streams.setdefault(peer, set())
        key = host, sensor, protocol, port
        if key not in group:
            total += 1
            group.add(key)
        if len(streams) > MAX_PEERS or len(group) > MAX_STREAMS_PER_PEER or total > MAX_JOB_STREAMS:
            raise ValueError("beacon stream budget exceeded")


def _check_counts(job: dict[str, Any], rows: list[dict[str, Any]]) -> None:
    delivery = job.get("capture_delivery") or {}
    if delivery.get("dataset_id", job["dataset_id"]) != job["dataset_id"]:
        raise ValueError("displaced capture delivery")
    counts = {"flow_count": len(rows), "packet_count": sum(r.get("packet_count", 1) for r in rows)}
    for key, value in counts.items():
        if key in job and (type(job[key]) is not int or job[key] != value):
            raise ValueError("inconsistent beacon dataset counts")


def _check_dataset(job: dict[str, Any]) -> None:
    rows = job["flow_records"]
    start, start_tail = capture_instant(job["start_time"])
    end, end_tail = capture_instant(job["end_time"])
    if start_tail or end_tail or start.utcoffset() is None or end.utcoffset() is None:
        raise ValueError("invalid beacon replay window")
    _admit_rows(rows, start, end)
    _check_counts(job, rows)
    # The S03 reducer charges every observed row before decoding it. Validate
    # retained summaries against these raw rows, never against the target subset.
    expected = summarize_records(rows)
    if expected is not None or "c2_observation_version" in job:
        if job.get("c2_observation_version") != VERSION:
            raise ValueError("observations require a pinned C2 dataset")
    for field in ("expected_c2_observations", "c2_observations"):
        if field in job:
            _check_summary(job[field], expected)


def _check_summary(saved: Any, expected: dict[str, Any] | None) -> None:
    if expected is None or type(saved) is not dict or len(saved) != len(expected):
        raise ValueError("inconsistent beacon observation summary")
    if any(type(saved.get(k)) is not type(v) or saved[k] != v for k, v in expected.items()):
        raise ValueError("inconsistent beacon observation counters")


def _saved_parameters(parameters: dict[str, Any]) -> None:
    for value in parameters.values():
        if isinstance(value, list | tuple | dict):
            _bounded(value)
    for key, low, high in (
        ("minimum_candidate_score", 0, 100),
        ("periodicity_min_samples", 3, 100_000),
        ("max_candidates", 1, MAX_CANDIDATES_LIMIT),
    ):
        value = parameters.get(key)
        if type(value) is not int or not low <= value <= high:
            raise ValueError("invalid or missing saved policy")
    if not isinstance(parameters.get("detector_weights"), dict):
        raise ValueError("missing saved policy weights")


def _check_policy(job: dict[str, Any]) -> None:
    _saved_parameters(job["analysis"])
    validate_policy_snapshot(job)
    signatures = job.get("payload_signatures", [])
    _bounded(signatures)
    digest = signature_digest(signatures)
    # A saved signature pin may describe detached nonempty rows. Never silently
    # evaluate such a summary as an empty signature policy.
    if SIGNATURE_PIN in job or "c2_policy_binding" in job or "reanalysis_request_binding" in job:
        if job.get(SIGNATURE_PIN) != digest:
            raise ValueError("displaced beacon signature policy")
    if "c2_policy_trace" in job:
        bound_policy_coverage(job, job["c2_policy_trace"])


def _admit(job: dict[str, Any]) -> datetime:
    """Bound an already admitted C2 job snapshot, not an untrusted upload parser."""
    if os.getenv("C2HUNTER_CUSTOM_DETECTORS_DIR", "").strip():
        raise ValueError("offline comparison requires built-in detectors")
    if not all(isinstance(job.get(k), str) and job[k] for k in ("id", "dataset_id")):
        raise ValueError("missing job identity")
    for field in ("analysis", "allowlist", "internal_networks", "sensor_ids"):
        _bounded(job.get(field))
    if not isinstance(job["allowlist"], list) or not isinstance(job["analysis"], dict):
        raise ValueError("missing saved policy")
    instant = policy_instant(job)
    if instant is None:
        raise ValueError("beacon comparison requires service-v1")
    _check_policy(job)
    operations = job.get("operations") or {}
    _bounded(operations.get("sensors", {}))
    _bounded(operations.get("warnings", []))
    _bounded(operations.get("failed_sensors", []))
    _bounded(job.get("capture_completions", {}))
    _check_dataset(job)
    return instant


def _stopped_early(job: dict[str, Any]) -> bool:
    requested = (job.get("capture") or {}).get("requested_end_time")
    return bool(
        job.get("error_code") == "LIVE_CAPTURE_RESTART_INCOMPLETE"
        or job.get("capture_completions")
        or (requested and capture_instant(requested) > capture_instant(job["end_time"]))
    )


def _loss_reported(job: dict[str, Any]) -> bool:
    delivery = job.get("capture_delivery") or {}
    states = (job.get("operations") or {}).get("sensors", {})
    return bool(
        (delivery and delivery.get("status") != "COMPLETE")
        or (job.get("capture_quality") or {}).get("dropped_packet_count")
        or (job.get("capture_limit") or {}).get("discarded_packets")
        or (job.get("source") or {}).get("skipped_packet_count")
        or any(
            isinstance(state, dict)
            and (
                state.get("loss_reason") or state.get("status") in ("FAILED", "PARTIALLY_COMPLETED")
            )
            for state in states.values()
        )
    )


def _source_warnings(job: dict[str, Any]) -> tuple[str, ...]:
    quality = job.get("capture_quality") or {}
    operations = job.get("operations") or {}
    warnings: list[str] = []
    if (
        job.get("status") == "PARTIALLY_COMPLETED"
        or job.get("capture_incomplete") is True
        or quality.get("capture_incomplete") is True
        or operations.get("failed_sensors")
        or _stopped_early(job)
        or _loss_reported(job)
    ):
        warnings.append("SOURCE_PARTIAL")
    elif job.get("status") != "COMPLETED" or job.get("capture_incomplete") is not False:
        warnings.append("SOURCE_UNVERIFIED")
    if quality.get("clock_skew_detected") or "CLOCK_SKEW" in operations.get("warnings", ()):
        warnings.append("CLOCK_UNCERTAIN")
    return tuple(warnings)


def _unique_peer_rows(
    job: dict[str, Any], context: AnalysisContext
) -> dict[str, tuple[_Scope, list[Flow]]]:
    # Only a one-to-one mapping from the entire replay input proves which service
    # won. A candidate's combined hosts, sensors and timestamps are not row links.
    records = job["flow_records"]
    if len(records) != len(context.flows) or context.dataset_id != job["dataset_id"]:
        return {}
    pool = ServiceAddressPool()
    ambiguous: set[str] = set()
    groups: dict[str, tuple[_Scope, list[Flow]]] = {}
    for row, flow in zip(records, context.flows, strict=True):
        key = _raw_scope(row, pool)
        peer, host = key[:2]
        ambiguous.add(host)
        previous, selected = groups.setdefault(peer, (key, []))
        if key != previous:
            ambiguous.add(peer)
        selected.append(flow)
    return {ip: group for ip, group in groups.items() if ip not in ambiguous}


def _port_support(item: Evidence, key: _Scope, flows: list[Flow]) -> bool:
    _, host, sensor, _, port = key
    return (
        item.type == "NON_WELL_KNOWN_PORT"
        and item.detector == "non_well_known_port"
        and item.contribution > 0
        and item.hosts == (host,)
        and item.sensors == (sensor,)
        and item.metrics.get("service_ports") == (port,)
        and item.metrics.get("sample_count") == len(flows)
        and item.first_seen == min(row.timestamp for row in flows)
        and item.last_seen == max(row.timestamp for row in flows)
    )


def _exact(item: Evidence) -> bool:
    return (
        item.type == "ANALYST_PAYLOAD_SIGNATURE"
        and item.detector == "analyst_payload_signature"
        and item.contribution > 0
        and item.metrics.get("match_mode") == "EXACT"
        and item.metrics.get("analyst_confirmed") is True
    )


def _anchored(candidate: Candidate, key: _Scope, flows: list[Flow], gate: set[int]) -> bool:
    _, host, sensor, _, port = key
    if candidate.candidate_kind != "C2" or port in (53, 123):
        return False
    if candidate.hosts != (host,) or candidate.sensors != (sensor,):
        return False
    return _verified_evidence(candidate, key, flows, gate)


def _verified_evidence(
    candidate: Candidate, key: _Scope, flows: list[Flow], gate: set[int]
) -> bool:
    anchor = False
    for item in candidate.evidence:
        if id(item) not in gate or item.candidate_ip != key[0]:
            return False
        if item.type == "TCP_SESSION_QUALITY" or _exact(item):
            continue
        # The built-in port evidence contributes each qualified row once. Equal
        # cardinality in a sole scope rules out dropped or exempt contributors.
        if anchor or not _port_support(item, key, flows):
            return False
        anchor = True
    return anchor


def _winner_scopes(job: dict[str, Any], stages: dict[str, Any]) -> dict[str, _Scope]:
    if stages["POLICY_WARNINGS"] != {"SERVICE_POLICY_APPLIED"}:
        return {}
    weights = job["analysis"].get("detector_weights", {})
    required = ("non_well_known_port", "periodic_beacon", "single_host_composite_beacon")
    if not all(weights.get(name, 1.0) > 0 for name in required):
        return {}
    evidence = stages["POST_DETECTOR_GATE"]
    gate = {id(item) for item in evidence}
    prior = {
        item.candidate_ip
        for item in evidence
        if item.type in {"PERIODIC_BEACON", "SINGLE_HOST_BEACON"}
    }
    groups = _unique_peer_rows(job, stages["CONTEXT"])
    floor = job["analysis"]["minimum_candidate_score"]
    result = {}
    for candidate in stages["SCORED"]:
        peer = candidate.candidate_ip
        if candidate.score >= floor and peer in groups and peer not in prior:
            key, rows = groups[peer]
            if _anchored(candidate, key, rows, gate):
                result[peer] = key
    return result


@dataclass(frozen=True, slots=True)
class Ordering:
    baseline: tuple[str, ...]
    comparison: tuple[str, ...]
    eligible: int


def _eligible(pool: Sequence[Candidate], floor: int) -> list[Candidate]:
    if len(pool) > MAX_CANDIDATES_LIMIT:
        raise ValueError("shadow candidate budget exceeded")
    eligible, _ = select_scored_candidates(pool, floor, MAX_CANDIDATES_LIMIT)
    return eligible


def _rank(eligible: list[Candidate], k: int, supported: Set[str]) -> tuple[str, ...]:
    """Break ties before the cutoff; a communication status is a fixed barrier."""
    if not supported:
        return tuple(row.candidate_ip for row in eligible[:k])
    changed: list[str] = []
    for (_, kind), run in groupby(eligible, key=lambda row: (row.score, row.candidate_kind)):
        peers = [row.candidate_ip for row in run]
        if kind == "C2":
            peers.sort(key=lambda peer: peer not in supported)
        changed.extend(peers)
        if len(changed) >= k:
            break
    return tuple(changed[:k])


def _compare(eligible: list[Candidate], k: int, supported: Set[str]) -> Ordering:
    baseline = _rank(eligible, k, set())
    comparison = _rank(eligible, k, supported) if supported else baseline
    return Ordering(baseline, comparison, len(eligible))


@dataclass(frozen=True, slots=True)
class BeaconComparison:
    job_id: str
    dataset_id: str
    as_of: datetime
    features: BeaconFeatures
    order: Ordering
    cadence_only: tuple[str, ...]
    matched_scopes: tuple[_Scope, ...]
    warnings: tuple[str, ...]
    diagnostic_only: bool = True
    _: KW_ONLY
    shape_only: tuple[str, ...] = ()


def _observed_context(job: dict[str, Any], context: AnalysisContext) -> AnalysisContext:
    sensors = (job.get("operations") or {}).get("sensors", {})
    offsets = {}
    for sensor, state in sensors.items():
        if isinstance(state, dict) and "clock_offset_ms" in state and not state.get("loss_reason"):
            offsets[sensor] = state["clock_offset_ms"]
    return replace(context, clock_offsets_ms=offsets)


def _matches(
    features: BeaconFeatures, winners: dict[str, _Scope], pool: Sequence[Candidate], end: datetime
) -> tuple[set[str], tuple[_Scope, ...]]:
    # All rows contributing to the winning evidence must fit the selected window.
    starts = {c.candidate_ip: c.first_seen for c in pool}
    cadence: set[str] = set()
    matched = []
    for series in features.streams:
        peer, best = series.key[0], series.best
        if winners.get(peer) != series.key or best is None or not best.cadence:
            continue
        first = starts.get(peer)
        if first is None or end.astimezone(UTC) - first.astimezone(UTC) > timedelta(
            microseconds=best.available_us
        ):
            continue
        cadence.add(peer)
        if best.corroborated:
            matched.append(series.key)
    return cadence, tuple(matched)


def _priority(job: dict[str, Any], eligible: list[Candidate], shaped: set[str]) -> set[str]:
    # The port anchor already covers every row of the sole scope. Only accept
    # an independent match retained by the same scored winner, never a label
    # attached to the peer elsewhere or a structural resemblance.
    weight = job["analysis"]["detector_weights"].get("analyst_payload_signature", 1.0)
    if SIGNATURE_PIN not in job or type(weight) not in (int, float) or not 0 < weight <= 2:
        return set()
    return {
        c.candidate_ip
        for c in eligible
        if c.candidate_ip in shaped and any(_exact(item) for item in c.evidence)
    }


def _orders(
    job: dict[str, Any],
    eligible: list[Candidate],
    limit: int,
    cadence: set[str],
    matched: tuple[_Scope, ...],
    warnings: set[str],
) -> tuple[Ordering, tuple[str, ...], tuple[str, ...]]:
    shaped = {key[0] for key in matched}
    supported = _priority(job, eligible, shaped)
    if shaped - supported:
        warnings.add("POLLING_PRIORITY_WITHHELD")
    order = _compare(eligible, limit, supported)
    return (
        order,
        _rank(eligible, limit, cadence) if cadence else order.baseline,
        _rank(eligible, limit, shaped) if shaped else order.baseline,
    )


@observation_replay()
def compare_job(job: dict[str, Any]) -> BeaconComparison:
    """Compare one immutable, admitted service-v1 snapshot; never publish its ordering.

    The replay consumes its own saved policy, not today's allowlist or a cached
    result. It is intentionally separate from normal controller and worker jobs.
    """
    instant = _admit(job)
    parameters = job["analysis"]
    limit = candidate_limit(parameters)
    floor = parameters["minimum_candidate_score"]
    stages: dict[str, Any] = {}
    pool = jobs.evaluate_candidates(job, job["allowlist"], observe=stages.__setitem__)
    context = _observed_context(job, stages["CONTEXT"])
    winners = _winner_scopes(job, stages)
    warnings = set(stages["POLICY_WARNINGS"]) - {"SERVICE_POLICY_APPLIED"}
    stages.clear()
    source = _source_warnings(job)
    warnings.update(source)
    features = analyze_beacons(
        context,
        as_of=instant,
        allowlist=[AllowlistEntry.from_mapping(row) for row in job["allowlist"]],
        source_incomplete=None if "SOURCE_UNVERIFIED" in source else "SOURCE_PARTIAL" in source,
        clock_uncertain="CLOCK_UNCERTAIN" in source,
    )
    warnings.update(features.warnings)
    cadence, matched = _matches(features, winners, pool, context.end)
    if any(s.best and s.best.cadence and s.key[0] not in cadence for s in features.streams):
        warnings.add("WINNER_SCOPE_UNRESOLVED")
    order, timing, shape = _orders(job, _eligible(pool, floor), limit, cadence, matched, warnings)
    return BeaconComparison(
        job["id"],
        job["dataset_id"],
        instant,
        features,
        order,
        timing,
        matched,
        tuple(sorted(warnings)),
        shape_only=shape,
    )
