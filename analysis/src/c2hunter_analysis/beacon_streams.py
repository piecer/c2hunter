"""Job-local service-v1 burst collection. Nonempty stream warnings preclude grading."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

from . import behavior_discovery as bounds
from . import protocol_observations as facts
from . import service_scoring as policy
from .domain import AllowlistEntry, AnalysisContext, Flow, ServiceAddressPool
from .tcp_sessions import qualified_candidate_groups

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_TICK = timedelta(microseconds=1)
_INVALID = (AttributeError, KeyError, OverflowError, TypeError, ValueError)
_Key = tuple[str, str, str, str, int]
_Event = tuple[int, int, int, int]


@dataclass(frozen=True, slots=True)
class Stream:
    key: _Key
    outbound: tuple[_Event, ...]
    inbound: tuple[_Event, ...]
    observed_count: int
    retained_count: int
    warnings: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Collection:
    streams: tuple[Stream, ...]
    warnings: tuple[str, ...]
    start_us: int
    end_us: int


class _Rejected(Exception):
    """Abort the entire collection, never return the admitted prefix."""


def _utc(value: datetime) -> datetime:
    if value.utcoffset() is None:
        raise ValueError("missing UTC offset")
    return value.astimezone(UTC)


def _us(value: datetime) -> int:
    return (value - _EPOCH) // _TICK


def _policy(entries: Sequence[AllowlistEntry], instant: datetime) -> tuple[AllowlistEntry, ...]:
    if len(entries) > bounds.MAX_CONTEXT_ITEMS:
        raise _Rejected("ALLOWLIST_BUDGET_EXCEEDED")
    if any(
        not isinstance(value, str) or len(value) > bounds.MAX_FIELD_CHARS
        for rule in entries
        for value in (rule.type, rule.value)
    ):
        raise _Rejected("INVALID_POLICY")
    return tuple(rule for rule in entries if rule.is_active(instant))


def _valid_identity(flow: Flow) -> bool:
    labels = flow.domain, flow.tls_fingerprint, flow.certificate_fingerprint
    return (
        bool(flow.sensor_id)
        and flow.direction.upper() in ("OUTBOUND", "INBOUND")
        and flow.protocol.upper() in ("TCP", "UDP")
        and flow.bidirectional is False
        and bool(flow.source_port and flow.destination_port)
        and all("%" not in ip and len(ip) <= 45 for ip in (flow.source_ip, flow.destination_ip))
        and all(
            v is None or (isinstance(v, str) and len(v) <= bounds.MAX_FIELD_CHARS) for v in labels
        )
    )


def _normalize(flow: Flow, start: datetime, end: datetime, pool: ServiceAddressPool) -> Flow:
    # Same-zone datetime comparisons ignore the fold. Normalize before even the TCP gates.
    stamp = _utc(flow.timestamp)
    if stamp is not flow.timestamp:
        flow = replace(flow, timestamp=stamp)
    if (
        not bounds._valid_measurements(flow)
        or not start <= stamp <= stamp + timedelta(seconds=flow.duration_seconds) <= end
        or not _valid_identity(flow)
    ):
        raise _Rejected("INVALID_FLOW")
    source, destination = pool.admit(flow.source_ip), pool.admit(flow.destination_ip)
    if source == destination:
        raise _Rejected("INVALID_FLOW")
    if source != flow.source_ip or destination != flow.destination_ip:
        flow = replace(flow, source_ip=source, destination_ip=destination)
    return flow


def _admit(context: AnalysisContext) -> AnalysisContext:
    failure = bounds._admission_failure(context)
    if failure:
        raise _Rejected(failure.warnings[0])
    if context.parameters.get("c2_policy_version") != "service-v1":
        raise _Rejected("SERVICE_V1_REQUIRED")
    if any(
        isinstance(v, list | tuple | set | frozenset | Mapping)
        and len(v) > bounds.MAX_CONTEXT_ITEMS
        for v in context.parameters.values()
    ):
        raise _Rejected("CONTEXT_BUDGET_EXCEEDED")
    pool = ServiceAddressPool()
    rows = [_normalize(row, context.start, context.end, pool) for row in context.flows]
    _check_observations(rows, _us(context.end))
    return replace(context, flows=rows)


def _check_observations(rows: list[Flow], end: int) -> None:
    # Preflight even malformed occurrences with the S03 framing charge. Otherwise the
    # same oversized job can hit a decode error or a budget refusal depending on order.
    tagged = [vars(row) for row in rows if hasattr(row, "c2_observation")]
    charge = sum(len(raw) + 64 for row in tagged if type(raw := row["c2_observation"]) is str)
    if len(tagged) > facts.MAX_ROWS or charge > facts.MAX_CHARGE:
        raise _Rejected("OBSERVATION_BUDGET_EXCEEDED")
    budget = facts.ObservationBudget()
    failure: str | None = None
    for record in tagged:
        try:
            item = budget.admit(record)
        except ValueError as exc:
            if "budget exceeded" in str(exc):
                raise _Rejected("OBSERVATION_BUDGET_EXCEEDED") from None
            failure = failure or "INVALID_OBSERVATION"
            continue
        # The decoder rounds a fractional duration up. Check the actual final burst too.
        if item.bursts and _us(record["timestamp"]) + item.bursts[-1][1] > end:
            failure = "INVALID_FLOW"
    if failure:
        raise _Rejected(failure)


def _groups(context: AnalysisContext) -> dict[_Key, list[Flow]]:
    groups: dict[_Key, list[Flow]] = {}
    counts: Counter[str] = Counter()
    overflow = False
    for row in context.scoped_flows():
        outbound = row.direction.upper() == "OUTBOUND"
        peer, host = row.destination_ip, row.source_ip
        if not outbound:
            peer, host = host, peer
        service = row.destination_port if outbound else row.source_port
        if service is None:
            raise _Rejected("INVALID_FLOW")
        key = (peer, host, row.sensor_id, row.protocol.upper(), service)
        if key not in groups:
            if peer not in counts and len(counts) >= bounds.MAX_PEERS:
                raise _Rejected("PEER_BUDGET_EXCEEDED")
            # Continue counting only peers on overflow, so refusal is order independent.
            counts[peer] += 1
            if counts[peer] > bounds.MAX_STREAMS_PER_PEER or len(groups) >= bounds.MAX_JOB_STREAMS:
                overflow = True
                continue
            groups[key] = []
        groups[key].append(row)
    if overflow:
        raise _Rejected("STREAM_BUDGET_EXCEEDED")
    return groups


def _merge(events: list[_Event], warnings: set[str]) -> tuple[_Event, ...]:
    merged: list[_Event] = []
    last: dict[int, int] = {}
    for event in sorted(events):
        start, end, client, size = event
        if client in last:
            index = last[client]
            first, previous, _, total = merged[index]
            if start <= previous:
                warnings.add("AMBIGUOUS_BURSTS")
                return ()
            if start - previous <= facts._GAP_US:
                merged[index] = first, end, client, total + size
                continue
        last[client] = len(merged)
        merged.append(event)
    return tuple(merged)


def _clock_warnings(context: AnalysisContext, sensor: str) -> set[str]:
    if sensor not in context.clock_offsets_ms:
        return {"CLOCK_MISSING"}
    offset = context.clock_offsets_ms[sensor]
    if type(offset) not in (int, float) or not -2000 <= offset <= 2000:
        return {"CLOCK_UNTRUSTED"}
    return set()


def _stream(context: AnalysisContext, key: _Key, rows: list[Flow]) -> Stream:
    warnings: set[str] = set()
    outbound: list[_Event] = []
    inbound: list[_Event] = []
    observed = 0
    for row in rows:
        if not hasattr(row, "c2_observation"):
            warnings.add("OBSERVATION_MISSING")
            continue
        item = facts.record_observation(vars(row))
        if item.state != "COMPLETE":
            warnings.add(f"OBSERVATION_{item.state}")
        observed += len(item.bursts)
        if observed > facts.MAX_BURSTS:
            warnings.add(f"BURST_BUDGET_EXCEEDED:{facts.MAX_BURSTS}")
            outbound.clear()
            inbound.clear()
            continue
        sending = row.direction.upper() == "OUTBOUND"
        client = row.source_port if sending else row.destination_port
        if client is None:
            raise _Rejected("INVALID_FLOW")
        base = _us(row.timestamp)
        events = outbound if sending else inbound
        events.extend((base + a, base + b, client, size) for a, b, _, size in item.bursts)
    if not observed and not warnings:
        warnings.add("OBSERVED_ZERO_PAYLOAD")
    warnings.update(_clock_warnings(context, key[2]))
    retained = len(outbound) + len(inbound)
    requests, replies = _merge(outbound, warnings), _merge(inbound, warnings)
    # A flush continuation may coincide with another client's first burst.
    # Only simultaneous starts of distinct effective requests are ambiguous.
    if len({event[0] for event in requests}) != len(requests):
        warnings.add("AMBIGUOUS_BURSTS")
    return Stream(key, requests, replies, observed, retained, tuple(sorted(warnings)))


def _exclusions(
    groups: dict[_Key, list[Flow]], active: tuple[AllowlistEntry, ...], instant: datetime
) -> tuple[policy._ObservationRules, set[str]]:
    labels = tuple(r for r in active if r.type.upper() in policy._OBSERVATION_RULES)
    rules = policy._ObservationRules(labels)
    addresses = [r for r in active if r.type.upper() in ("IP", "CIDR")]
    excluded = {
        peer
        for peer in {k[0] for k in groups}
        if any(rule.matches_metrics(peer, (), instant) for rule in addresses)
    }
    return rules, excluded


def _collect(
    context: AnalysisContext, active: tuple[AllowlistEntry, ...], instant: datetime
) -> Collection:
    groups = _groups(context)
    candidates = qualified_candidate_groups(context)
    qualified = {id(row) for rows in candidates.values() for _, row in rows}
    rules, excluded = _exclusions(groups, active, instant)
    streams = []
    warnings: set[str] = set()
    for key, rows in sorted(groups.items()):
        if key[0] in excluded:
            warnings.add("ALLOWLIST_PEER_EXCLUDED")
        elif key[-1] in (53, 123):
            warnings.add("SERVICE_EXCLUDED")
        elif rules.entries and any(rules.matches(vars(row)) for row in rows):
            # Never let a sibling request claim the reply to an exempt request.
            warnings.add("ALLOWLIST_STREAM_EXCLUDED")
        elif retained := [row for row in rows if id(row) in qualified]:
            stream = _stream(context, key, retained)
            warnings.update(stream.warnings)
            streams.append(stream)
    return Collection(tuple(streams), tuple(sorted(warnings)), _us(context.start), _us(context.end))


def collect_streams(
    context: AnalysisContext, *, allowlist: Sequence[AllowlistEntry], as_of: datetime
) -> Collection:
    """Collect complete-job diagnostics; never score a chosen subset on admission failure."""
    try:
        start, end = _utc(context.start), _utc(context.end)
        working = replace(context, start=start, end=end)
    except _INVALID:
        return Collection((), ("INVALID_ANALYSIS_WINDOW",), 0, 0)
    reason = "INVALID_POLICY"
    try:
        instant = _utc(as_of)
        active = _policy(allowlist, instant)
        reason = "INVALID_FLOW"
        admitted = _admit(working)
        reason = "SUPPRESSION_UNAVAILABLE"
        return _collect(admitted, active, instant)
    except _Rejected as exc:
        reason = str(exc)
    except _INVALID:
        pass
    return Collection((), (reason,), _us(start), _us(end))
