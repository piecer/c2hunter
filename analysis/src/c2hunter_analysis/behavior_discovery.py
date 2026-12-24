"""Rule-independent, same-job service-cohort discovery; not a threat verdict.

By default each peer contributes one primary (host, sensor, protocol, service-port) stream,
chosen by retained record count and then lexical identity. Cohorts share protocol,
service port and packet/aggregate representation; peers are equally weighted.
Eight outbound records per stream and eight peers per observed feature are required.
The families are normalized MAD of outbound inter-arrivals, normalized MAD of
outbound record means (bytes/packets), and directional byte share. Two families
must exceed a robust z of 3 against the same-job median, with scale
max(0.05, 1.4826 * MAD). Dispersion is tested downward, byte share two-sided.
Each family contributes min(30, 10+z); uncertain reported clocks subtract 10.
These are bounded prioritization points, not probabilities or trained ML accuracy.

Timing requires ALL profiled outbound rows to have packet_count=1 and duration=0,
with eight distinct timestamps. Aggregate flush times and packet_sizes (which
may merely contain min/max) are never interpreted as packet sequences. Aggregate
record means and unidirectional byte totals can still support size/direction
comparisons. Bidirectional rows cannot establish directional totals. No historical
baseline, threat intelligence, port suspicion, or existing detector score is used.
Trusted peers and primary DNS/NTP services are conservatively excluded; uniform
heartbeat populations do not become candidates merely by being periodic.

In service-v1 job-local shadow only, rank eligible streams after removing
control/retry rows, sparse streams and DNS/NTP. Retain up to eight per peer
and 2048 per job (8192 rows / eight outbound records limits this further).
Reduce each feature independently to a median per peer within its cohort.
Compare individual streams to those baselines. Keep only the highest adjusted
score per peer, then the smallest stream key. Only that stream owns the evidence.

Admission is fail-closed, not prefix sampling: at most 8192 input rows, 256 peers,
256 total SYN observations and 128 items per context collection. Input/context/SYN
budget rejection does not enumerate peers (both counts are zero, warning says so).
Peer-budget rejection counts all valid scoped peers as excluded. These fixed caps
also bound calls into shared suppression helpers; new cohort work has no pairwise
comparison loop. Invalid rows are skipped with an explicit warning, never repaired.
Only needed fields are inspected (bounded identifier/flag lengths); payload blobs
and packet-size arrays are not traversed. At most four factors per candidate.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, fields, replace
from datetime import datetime, timedelta
from functools import cmp_to_key
from heapq import nsmallest
from ipaddress import ip_address, ip_network
from math import isfinite
from statistics import median
from typing import Any

from .ai_candidates import PrefilterFactor, _peer_and_host
from .domain import AnalysisContext, Flow
from .tcp_sessions import compare_service_rows as _compare_shadow_rows
from .tcp_sessions import retry_row_order as _flow_order
from .tcp_sessions import syn_retry_duplicate_flow_ids
from .traffic_suppression import outbound_control_flood_flow_ids

MIN_RECORDS = 8
MIN_COHORT_PEERS = 8
ROBUST_Z_THRESHOLD = 3.0
DISPERSION_FLOOR = 0.05
MAX_INPUT_FLOWS = 8192
MAX_PEERS = 256
MAX_SYN_OBSERVATIONS = 256
MAX_CONTEXT_ITEMS = 128
MAX_FIELD_CHARS = 256
MAX_TCP_FLAGS = 16
MAX_STREAMS_PER_PEER = 8
MAX_JOB_STREAMS = 2048


@dataclass(frozen=True)
class BehaviorCandidate:
    candidate_ip: str
    anomaly_score: float
    internal_hosts: tuple[str, ...]
    protocols: tuple[str, ...]
    ports: tuple[int, ...]
    first_seen: datetime
    last_seen: datetime
    factors: tuple[PrefilterFactor, ...]
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class BehaviorDiscoveryResult:
    """Counts describe valid scoped external peers, not malformed/out-of-scope rows.

    Examined means an admitted stream had enough outbound samples (even if its
    cohort was too sparse). Excluded means an enumerated peer could not be
    profiled, or admission/suppression rejected it. Benign examined peers are not
    counted as excluded. Warnings distinguish unenumerated early rejection.
    """

    candidates: tuple[BehaviorCandidate, ...]
    examined_peer_count: int
    excluded_peer_count: int
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class _Profile:
    peer: str
    rows: tuple[Flow, ...]
    host: str
    protocol: str
    port: int
    recurrence: float | None
    size_dispersion: float
    outbound_share: float | None
    packet_level: bool
    hosts: tuple[str, ...]
    protocols: tuple[str, ...]
    ports: tuple[int, ...]
    first_seen: datetime
    last_seen: datetime


def _dispersion(values: list[float]) -> float:
    center = median(values)
    return median(abs(value - center) for value in values) / max(center, 1e-9)


def _finite_nonnegative(value: object) -> bool:
    return (
        isinstance(value, int | float)
        and not isinstance(value, bool)
        and 0 <= value <= 2**53
        and isfinite(value)
    )


def _valid_shape(flow: Flow) -> bool:
    if (
        any(
            not isinstance(value, str) or len(value) > MAX_FIELD_CHARS
            for value in (
                flow.source_ip,
                flow.destination_ip,
                flow.sensor_id,
                flow.protocol,
                flow.direction,
            )
        )
        or len(flow.tcp_flags or {}) > MAX_TCP_FLAGS
    ):
        return False
    if any(not isinstance(key, str) or len(key) > MAX_FIELD_CHARS for key in flow.tcp_flags or {}):
        return False
    if any(
        port is not None and (type(port) is not int or not 0 <= port <= 65535)
        for port in (flow.source_port, flow.destination_port)
    ):
        return False
    return True


def _valid_counters(flow: Flow) -> bool:
    if not all(
        _finite_nonnegative(value)
        for value in (
            flow.packet_count,
            flow.total_bytes,
            flow.duration_seconds,
            flow.tcp_syn_count,
            flow.tcp_ack_count,
            flow.tcp_rst_count,
            flow.tcp_syn_only_count,
            flow.tcp_syn_ack_count,
            flow.tcp_ack_only_count,
            *(flow.tcp_flags or {}).values(),
        )
    ):
        return False
    if (
        not isinstance(flow.packet_count, int)
        or flow.packet_count < 1
        or not isinstance(flow.total_bytes, int)
        or flow.duration_seconds > 31_536_000
    ):
        return False
    return True


def _valid_measurements(flow: Flow) -> bool:
    """Both callers must separately validate both literal IP addresses."""
    if not _valid_shape(flow) or not _valid_counters(flow):
        return False
    try:
        if flow.timestamp.utcoffset() is None:
            return False
        flow.timestamp + timedelta(seconds=flow.duration_seconds)
        for offset, sequence in flow.tcp_syn_only_observations or ():
            if (
                type(offset) is not int
                or not 0 <= offset <= 31_536_000_000_000
                or type(sequence) is not int
                or not 0 <= sequence < 2**32
            ):
                return False
            flow.timestamp + timedelta(microseconds=offset)
    except (AttributeError, OverflowError, TypeError, ValueError):
        return False
    return True


def _valid_row(flow: Flow) -> bool:
    if not _valid_measurements(flow):
        return False
    try:
        ip_address(flow.source_ip)
        ip_address(flow.destination_ip)
    except (AttributeError, OverflowError, TypeError, ValueError):
        return False
    return True


_StreamKey = tuple[str, str, str, int]
_Streams = dict[_StreamKey, list[Flow]]
_Baseline = tuple[str, float, float, int]


def _admission_failure(context: AnalysisContext) -> BehaviorDiscoveryResult | None:
    if context.start.utcoffset() is None or context.end.utcoffset() is None:
        return BehaviorDiscoveryResult((), 0, 0, ("INVALID_ANALYSIS_WINDOW",))
    if len(context.flows) > MAX_INPUT_FLOWS:
        return BehaviorDiscoveryResult(
            (), 0, 0, (f"INPUT_FLOW_BUDGET_EXCEEDED:{MAX_INPUT_FLOWS};PEER_COUNTS_NOT_ENUMERATED",)
        )
    if any(
        len(items) > MAX_CONTEXT_ITEMS
        for items in (
            context.selected_sensors,
            context.internal_cidrs,
            context.clock_offsets_ms,
            context.parameters,
        )
    ):
        return BehaviorDiscoveryResult(
            (), 0, 0, (f"CONTEXT_BUDGET_EXCEEDED:{MAX_CONTEXT_ITEMS};PEER_COUNTS_NOT_ENUMERATED",)
        )
    try:
        for cidr in context.internal_cidrs:
            if len(cidr) > MAX_FIELD_CHARS:
                raise ValueError("overlong CIDR")
            ip_network(cidr, strict=False)
    except (TypeError, ValueError):
        return BehaviorDiscoveryResult((), 0, 0, ("INVALID_INTERNAL_CIDRS",))
    if (
        sum(len(flow.tcp_syn_only_observations or ()) for flow in context.flows)
        > MAX_SYN_OBSERVATIONS
    ):
        return BehaviorDiscoveryResult(
            (),
            0,
            0,
            (f"SYN_OBSERVATION_BUDGET_EXCEEDED:{MAX_SYN_OBSERVATIONS};PEER_COUNTS_NOT_ENUMERATED",),
        )
    return None


@dataclass(frozen=True, slots=True)
class ShadowFlow(Flow):
    """Compact working row; never rewrite the source observations or saved identities."""

    def __post_init__(self) -> None:
        for name in ("source_ip", "destination_ip"):
            value = getattr(self, name)
            if ":" in value and len(value) <= MAX_FIELD_CHARS:
                canonical = str(ip_address(value))
                if canonical != value:
                    object.__setattr__(self, name, canonical)


def _numeric_row(flow: Flow) -> Flow:
    if isinstance(flow, ShadowFlow) or ":" not in flow.source_ip + flow.destination_ip:
        return flow
    return ShadowFlow(**{f.name: getattr(flow, f.name) for f in fields(Flow)})


def _peer_rows(context: AnalysisContext, multistream: bool) -> dict[str, list[Flow]]:
    grouped: dict[str, list[Flow]] = defaultdict(list)
    for flow in context.scoped_flows():
        endpoint = _peer_and_host(context, flow)
        if endpoint is None:
            continue
        peer, _, port = endpoint
        if port is None and not multistream:
            continue
        grouped[peer].append(flow)
    return grouped


def _retained_streams(context: AnalysisContext, rows: list[Flow]) -> _Streams:
    streams: _Streams = defaultdict(list)
    for flow in rows:
        endpoint = _peer_and_host(context, flow)
        if endpoint is not None and endpoint[2] is not None:
            streams[endpoint[1], flow.sensor_id, flow.protocol.upper(), endpoint[2]].append(flow)
    return streams


class AggregateShadowFlow(ShadowFlow):
    """Explicit aggregate metadata overrides singleton shape in manual review."""

    __slots__ = ()


def _packet_sample(flow: Flow) -> bool:
    return (
        flow.packet_count == 1
        and flow.duration_seconds == 0
        and not isinstance(flow, AggregateShadowFlow)
    )


def _packet_intervals(outbound: list[Flow], warnings: set[str]) -> tuple[bool, list[float]]:
    packet_level = all(_packet_sample(flow) for flow in outbound)
    times = sorted({flow.timestamp.timestamp() for flow in outbound}) if packet_level else []
    intervals = [right - left for left, right in zip(times, times[1:], strict=False)]
    if not packet_level:
        warnings.add("AGGREGATED_FLOW_TIMING_UNAVAILABLE")
    return packet_level, intervals


def _profile(
    peer: str,
    streams: _Streams,
    key: _StreamKey,
    rows: tuple[Flow, ...],
    outbound: list[Flow],
    warnings: set[str],
) -> _Profile:
    packet_level, intervals = _packet_intervals(outbound, warnings)
    total_bytes = sum(flow.total_bytes for flow in rows)
    outbound_share = (
        sum(flow.total_bytes for flow in outbound) / total_bytes
        if total_bytes and not any(flow.bidirectional for flow in rows)
        else None
    )
    return _Profile(
        peer,
        rows,
        key[0],
        key[2],
        key[3],
        _dispersion(intervals) if len(intervals) >= MIN_RECORDS - 1 else None,
        _dispersion([flow.total_bytes / flow.packet_count for flow in outbound]),
        outbound_share,
        packet_level,
        tuple(sorted({key[0] for key in streams})),
        tuple(sorted({key[2] for key in streams})),
        tuple(sorted({key[3] for key in streams})),
        min(flow.timestamp for rows in streams.values() for flow in rows),
        max(
            flow.timestamp + timedelta(seconds=flow.duration_seconds)
            for rows in streams.values()
            for flow in rows
        ),
    )


def _peer_medians(cohort: list[_Profile], attribute: str) -> list[float]:
    by_peer: dict[str, list[float]] = defaultdict(list)
    for profile in cohort:
        observed = getattr(profile, attribute)
        if observed is not None:
            by_peer[profile.peer].append(observed)
    return [median(observations) for observations in by_peer.values()]


def _cohort_baselines(cohort: list[_Profile]) -> list[_Baseline]:
    baselines = []
    for attribute in ("recurrence", "size_dispersion", "outbound_share"):
        values = _peer_medians(cohort, attribute)
        if len(values) < MIN_COHORT_PEERS:
            continue
        center = median(values)
        scale = max(DISPERSION_FLOOR, 1.4826 * median(abs(v - center) for v in values))
        baselines.append((attribute, center, scale, len(values)))
    return baselines


def _scoring_baselines(
    cohort: list[_Profile], warnings: set[str], *, multistream: bool, omit_recurrence: bool
) -> list[_Baseline]:
    # A capture-quality veto limits scoring, not the observed sample population.
    baselines = _cohort_baselines(cohort)
    if multistream and len(baselines) < 3:
        warnings.add("INSUFFICIENT_FEATURE_COHORT")
    if omit_recurrence:
        return [baseline for baseline in baselines if baseline[0] != "recurrence"]
    return baselines


def _relative_factors(profile: _Profile, baselines: list[_Baseline]) -> list[PrefilterFactor]:
    factors = []
    for attribute, center, scale, cohort_peers in baselines:
        observed = getattr(profile, attribute)
        if observed is None:
            continue
        z = (abs(center - observed) if attribute == "outbound_share" else center - observed) / scale
        if z < ROBUST_Z_THRESHOLD:
            continue
        factors.append(
            PrefilterFactor(
                name={
                    "recurrence": "RELATIVE_RECURRENCE",
                    "size_dispersion": "RELATIVE_RECORD_SIZE_STABILITY",
                    "outbound_share": "RELATIVE_DIRECTION_BALANCE",
                }[attribute],
                points=round(min(30.0, 10.0 + z), 3),
                explanation=(
                    "Directional byte share differs from same-job service peers."
                    if attribute == "outbound_share"
                    else "Lower normalized dispersion than same-job service peers."
                ),
                metrics={
                    "observed_value": observed,
                    "cohort_median": center,
                    "robust_z": z,
                    "cohort_peers": cohort_peers,
                    "record_count": len(profile.rows),
                    "host": profile.host,
                    "sensor": profile.rows[0].sensor_id,
                    "protocol": profile.protocol,
                    "service_port": profile.port,
                },
            )
        )
    return factors


def _clock_uncertain(context: AnalysisContext, sensor: str) -> bool:
    clock = context.clock_offsets_ms.get(sensor, 0.0)
    return not _finite_nonnegative(abs(clock)) or abs(clock) > 2000


def _candidate(
    context: AnalysisContext,
    profile: _Profile,
    factors: list[PrefilterFactor],
    warnings: set[str],
    scope: str,
) -> BehaviorCandidate:
    uncertain_clock = _clock_uncertain(context, profile.rows[0].sensor_id)
    if uncertain_clock:
        warnings.add("CAPTURE_CLOCK_UNCERTAINTY")
        factors.append(
            PrefilterFactor(
                name="CAPTURE_CLOCK_UNCERTAINTY",
                points=-10.0,
                explanation=(
                    "Reported sensor clock quality reduces confidence, not threat evidence."
                ),
                metrics={"clock_quality": "uncertain"},
            )
        )
    return BehaviorCandidate(
        candidate_ip=profile.peer,
        anomaly_score=sum(factor.points for factor in factors),
        internal_hosts=profile.hosts,
        protocols=profile.protocols,
        ports=profile.ports,
        first_seen=profile.first_seen,
        last_seen=profile.last_seen,
        factors=tuple(factors),
        limitations=(
            "JOB_LOCAL_NO_HISTORICAL_BASELINE",
            "CAPTURE_COMPLETENESS_UNVERIFIED",
            "RECORD_MEANS_NOT_PACKET_SIZE_DISTRIBUTION",
            scope,
            *(("CAPTURE_CLOCK_UNCERTAINTY",) if uncertain_clock else ()),
            *(("AGGREGATED_FLOW_TIMING_UNAVAILABLE",) if not profile.packet_level else ()),
        ),
    )


def _eligible_keys(streams: _Streams, warnings: set[str]) -> Iterator[_StreamKey]:
    for key, rows in streams.items():
        if key[3] in {53, 123}:
            warnings.add("COMMON_SERVICES_EXCLUDED")
            continue
        if sum(flow.source_ip == key[0] for flow in rows) < MIN_RECORDS:
            warnings.add("INSUFFICIENT_STREAM_SAMPLES")
            continue
        yield key


def _peer_profiles(
    peer: str, streams: _Streams, warnings: set[str], multistream: bool, remaining: int
) -> list[_Profile]:
    def order(key: _StreamKey) -> tuple[int, _StreamKey]:
        return -len(streams[key]), key

    if multistream:
        limit = min(MAX_STREAMS_PER_PEER, remaining)
        keys = nsmallest(limit + 1, _eligible_keys(streams, warnings), key=order)
        if len(keys) > limit:
            keys.pop()
            warnings.add("STREAM_BUDGET_PARTIAL")
    else:
        primary = min(streams, key=order)
        keys = list(_eligible_keys({primary: streams[primary]}, warnings))
    profiles = []
    for key in keys:
        # _flow_order has already sorted the rows, including timestamp ties.
        rows = tuple(streams[key])
        outbound = [flow for flow in rows if flow.source_ip == key[0]]
        scope = {key: streams[key]} if multistream else streams
        profiles.append(_profile(peer, scope, key, rows, outbound, warnings))
    return profiles


def _valid_rows(context: AnalysisContext, multistream: bool, warnings: set[str]) -> list[Flow]:
    valid = []
    for flow in context.flows:
        # Only ASCII protocol labels have a nonexpanding uppercase stream key.
        if _valid_row(flow) and (not multistream or flow.protocol.isascii()):
            valid.append(_numeric_row(flow) if multistream else flow)
        else:
            warnings.add("INVALID_FLOW_ROWS_SKIPPED")
    return valid


def discover_behavior_candidates(
    context: AnalysisContext,
    *,
    trusted_peers: set[str] | None = None,
    job_local_shadow: bool = True,
) -> BehaviorDiscoveryResult:
    """Return relative behavior candidates without changing rule scores."""
    multistream = job_local_shadow and context.parameters.get("c2_policy_version") == "service-v1"
    scope = prepare_behavior_scope(context, multistream=multistream, trusted_peers=trusted_peers)
    return scope if isinstance(scope, BehaviorDiscoveryResult) else scope.rank()


@dataclass(frozen=True)
class BehaviorScope:
    """One gated population shared by local discovery, prefilter and evidence."""

    context: AnalysisContext
    grouped: dict[str, list[Flow]]
    warnings: set[str]
    multistream: bool
    omit_recurrence: bool = False

    def rank(self) -> BehaviorDiscoveryResult:
        profiles: list[_Profile] = []
        warnings = self.warnings.copy()
        for peer, rows in sorted(self.grouped.items()):
            streams = _retained_streams(self.context, rows)
            if streams:
                remaining = MAX_JOB_STREAMS - len(profiles)
                profiles.extend(
                    _peer_profiles(peer, streams, warnings, self.multistream, remaining)
                )
        return _rank_profiles(
            self.context,
            profiles,
            len(self.grouped),
            warnings,
            self.multistream,
            omit_recurrence=self.omit_recurrence,
        )


def discovery_parameters(parameters: dict[str, Any], *, multistream: bool) -> dict[str, Any]:
    """Isolate shared TCP gates from a source job's opt-in outside local shadow."""
    working = dict(parameters)
    if not multistream and working.get("c2_policy_version") == "service-v1":
        working["c2_policy_version"] = "legacy"
    return working


def prepare_behavior_scope(
    context: AnalysisContext,
    *,
    multistream: bool,
    trusted_peers: set[str] | None = None,
    exclude_peer: Callable[[str], bool] | None = None,
    exclude_row: Callable[[Flow], bool] | None = None,
    _review_protected: frozenset[int] = frozenset(),
) -> BehaviorScope | BehaviorDiscoveryResult:
    failure = _admission_failure(context)
    if failure is not None:
        return failure
    warnings: set[str] = set()
    valid = _valid_rows(context, multistream, warnings)
    parameters = discovery_parameters(context.parameters, multistream=multistream)
    context = replace(context, flows=valid, parameters=parameters)
    total = len(_peer_rows(context, multistream))
    if total > MAX_PEERS:
        return BehaviorDiscoveryResult(
            (), 0, total, tuple(sorted(warnings | {f"PEER_BUDGET_EXCEEDED:{MAX_PEERS}"}))
        )
    if multistream and trusted_peers:
        # These are expanded matches, not the saved list of policy entries.
        if len(trusted_peers) > MAX_PEERS:
            return BehaviorDiscoveryResult((), 0, total, ("TRUSTED_PEER_BUDGET_EXCEEDED",))
        trusted_peers = {str(ip_address(peer)) for peer in trusted_peers}
    # Sort only after the peer cap, preserving the original stable retry order.
    if multistream:
        valid.sort(key=cmp_to_key(_compare_shadow_rows))
    else:
        valid.sort(key=_flow_order)
    try:
        retry_duplicates = syn_retry_duplicate_flow_ids(context)
    except (OverflowError, TypeError, ValueError):
        return BehaviorDiscoveryResult(
            (), 0, total, tuple(sorted(warnings | {"SUPPRESSION_UNAVAILABLE"}))
        )
    grouped = _peer_rows(context, multistream)
    _suppress_peer_rows(context, grouped, warnings, retry_duplicates, _review_protected)
    _apply_exclusions(grouped, warnings, trusted_peers, exclude_peer, exclude_row)
    retained = [f for rows in grouped.values() for f in rows]
    return BehaviorScope(replace(context, flows=retained), grouped, warnings, multistream)


def _suppress_peer_rows(
    context: AnalysisContext,
    grouped: dict[str, list[Flow]],
    warnings: set[str],
    retry_duplicates: set[int],
    review_protected: frozenset[int],
) -> None:
    for peer, rows in grouped.items():
        # Portless and excepted observations still inform peer-wide suppression.
        # Manual review can attest to facts absent from Flow. Protect only
        # that occurrence's disposition, not peer totals or the retry gate.
        suppressed = outbound_control_flood_flow_ids(context, rows) - review_protected
        kept = [f for f in rows if id(f) not in suppressed and id(f) not in retry_duplicates]
        if len(kept) != len(rows):
            warnings.add("SUPPRESSED_CONTROL_OR_RETRY_ROWS")
            grouped[peer] = kept


def _apply_exclusions(
    grouped: dict[str, list[Flow]],
    warnings: set[str],
    trusted_peers: set[str] | None,
    exclude_peer: Callable[[str], bool] | None,
    exclude_row: Callable[[Flow], bool] | None,
) -> None:
    for peer, rows in grouped.items():
        if rows and (
            (trusted_peers and peer in trusted_peers) or (exclude_peer and exclude_peer(peer))
        ):
            warnings.add("TRUSTED_PEERS_EXCLUDED")
            grouped[peer] = []
        elif exclude_row:
            grouped[peer] = [f for f in rows if not exclude_row(f)]


def _profile_warnings(context: AnalysisContext, profile: _Profile, warnings: set[str]) -> None:
    sensor = profile.rows[0].sensor_id
    if sensor not in context.clock_offsets_ms:
        warnings.add("CAPTURE_CLOCK_UNOBSERVED")
    elif _clock_uncertain(context, sensor):
        warnings.add("CAPTURE_CLOCK_UNCERTAINTY")
    if profile.packet_level and profile.recurrence is None:
        warnings.add("INSUFFICIENT_DISTINCT_TIMESTAMPS")


def _rank_profiles(
    context: AnalysisContext,
    profiles: list[_Profile],
    total: int,
    warnings: set[str],
    multistream: bool,
    *,
    omit_recurrence: bool = False,
) -> BehaviorDiscoveryResult:
    scope = "MULTISTREAM_BEST_ONLY" if multistream else "PRIMARY_STREAM_ONLY"
    examined = len({profile.peer for profile in profiles})
    cohorts: dict[tuple[str, int, bool], list[_Profile]] = defaultdict(list)
    for profile in profiles:
        if multistream:
            _profile_warnings(context, profile, warnings)
        cohorts[profile.protocol, profile.port, profile.packet_level].append(profile)
    best: dict[str, tuple[tuple[float, _StreamKey], BehaviorCandidate]] = {}
    for cohort in cohorts.values():
        if len({profile.peer for profile in cohort}) < MIN_COHORT_PEERS:
            warnings.add("INSUFFICIENT_SERVICE_COHORT")
            continue
        baselines = _scoring_baselines(
            cohort, warnings, multistream=multistream, omit_recurrence=omit_recurrence
        )
        for profile in cohort:
            factors = _relative_factors(profile, baselines)
            if len(factors) < 2:
                continue
            item = _candidate(context, profile, factors, warnings, scope)
            key = (profile.host, profile.rows[0].sensor_id, profile.protocol, profile.port)
            rank = (-item.anomaly_score, key)
            if profile.peer not in best or rank < best[profile.peer][0]:
                best[profile.peer] = rank, item
    candidates = (item for _, item in best.values())
    return BehaviorDiscoveryResult(
        tuple(sorted(candidates, key=lambda item: (-item.anomaly_score, item.candidate_ip))),
        examined,
        total - examined,
        tuple(sorted(warnings)),
    )
