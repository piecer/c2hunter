"""Shared detector evidence, directional roles and qualified candidate grouping.

This lower-level module must not import the detector registry or detector families.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from functools import cached_property

from .domain import AnalysisContext, Evidence, Flow, ServiceAddressPool
from .domain import _bound_sources as _bound_sources
from .domain import _sources as _sources
from .tcp_sessions import _candidate_host as _qualified_role
from .tcp_sessions import _normalized_direction, _TCPRunContext, qualified_candidate_groups

TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION = "1.2.0"
DIRECTIONAL_BEACON_DETECTOR_VERSION = "1.3.0"
SINGLE_HOST_BEACON_DETECTOR_VERSION = "1.5.0"
ANALYST_SIGNATURE_VERSION = "1.2.0"
_OTHER_VERSIONS = {"analyst_payload_signature": ANALYST_SIGNATURE_VERSION}
_DIRECTIONAL_BEACON_DETECTORS = frozenset({"periodic_beacon", "single_host_composite_beacon"})
_TCP_CONTROL_SUPPRESSION_DETECTORS = frozenset(
    {
        "common_destination",
        "non_well_known_port",
        "periodic_beacon",
        "single_host_composite_beacon",
        "synchronized_communication",
        "command_attack_correlation",
        "persistence_rarity",
        "protocol_similarity",
        "ml_population_anomaly",
        "multi_sensor_context",
        "tcp_session_quality",
    }
)


def _candidate_host(
    context: AnalysisContext, flow: Flow, addresses: ServiceAddressPool | None = None
) -> tuple[str, str] | None:
    # Use the same working keys as qualification, including for direct Flow
    # callers. Only service-v1 compares numeric addresses; keep Flow identity.
    return _qualified_role(context, flow, addresses)


class _BuiltinContext(_TCPRunContext):
    """Short-lived view for one uninterrupted run of the built-in detectors."""

    @cached_property
    def _addresses(self) -> ServiceAddressPool | None:
        # A standalone registry has no capture. Share keys across its trusted
        # prefix without caching a pool on the caller's reusable context.
        return super()._service_addresses()

    def _service_addresses(self) -> ServiceAddressPool | None:
        return self._addresses

    @cached_property
    def groups(self) -> dict[str, list[tuple[str, Flow]]]:
        return qualified_candidate_groups(self)

    @classmethod
    def groups_for(cls, context: AnalysisContext) -> dict[str, list[tuple[str, Flow]]]:
        if not isinstance(context, cls):
            return qualified_candidate_groups(context)
        # Isolate each consumer's containers, not the identity-sensitive Flow objects.
        return {peer: rows.copy() for peer, rows in context.groups.items()}


def _groups(
    context: AnalysisContext, *, pre_policy: bool = False
) -> dict[str, list[tuple[str, Flow]]]:
    groups = _BuiltinContext.groups_for(context)
    return _retained_groups(groups, _observation_matches(context), pre_policy=pre_policy)


def _policy_views(
    context: AnalysisContext, rows: list[tuple[str, Flow]]
) -> Iterator[list[tuple[str, Flow]]]:
    # The beacon family can also be called directly. It builds evidence while
    # consuming this view, without passing a context to the evidence helper.
    if _sources.get() is not None and _bound_sources(context) is None:
        with _detector_scope(context):
            yield rows
        return
    # Try surviving support first. If insufficient, the original qualified rows
    # can still establish a genuine post-gate fact. Scoring checks contributors
    # in either case. Never treat an exception match itself as detector evidence.
    excluded = _observation_matches(context)
    if excluded:
        retained = [row for row in rows if id(row[1]) not in excluded]
        if retained and len(retained) < len(rows):
            yield retained
    yield rows


def _retained_groups(
    groups: dict[str, list[tuple[str, Flow]]], excluded: set[int] | None, *, pre_policy: bool
) -> dict[str, list[tuple[str, Flow]]]:
    if excluded and not pre_policy:
        # Only after peer-wide suppression. Never let one permitted row erase
        # a different service's independently sufficient host/sample support.
        for peer, rows in groups.items():
            groups[peer] = [row for row in rows if id(row[1]) not in excluded] or rows
    return groups


def _service_port(context: AnalysisContext, flow: Flow) -> int | None:
    direction = _normalized_direction(context, flow)
    if direction == "OUTBOUND":
        return flow.destination_port
    if direction == "INBOUND":
        return flow.source_port
    return None


class _CaptureLimit(Exception):
    """Abort a replayable built-in pass, never an external detector."""


class _EvidenceSources:
    """Invocation-only row links. Never extend Evidence or its serialized metrics."""

    MAX_ITEMS = 8192
    MAX_LINKS = 131072

    def __init__(self, context: AnalysisContext) -> None:
        self.context = context
        # A refused pass still groups literal Flow endpoints by numeric address.
        # Keep this bounded pool until the end of the invocation, even on abandon.
        self.addresses = ServiceAddressPool()
        self.service_keys: dict[int, tuple[str, str, int]] = {}
        self.excluded: set[int] = set()
        self.mixed_signatures: set[int] = set()
        self.items: dict[int, tuple[Evidence, tuple[Flow, ...]]] = {}
        self.gate: list[Evidence] | None = None
        self.gated_items: tuple[Evidence, ...] = ()
        self.replay: Callable[[], list[Evidence]] | None = None
        self.fallback_warnings: set[str] = set()
        self.links = 0
        self.overflow = False
        self.abort_on_limit = False

    def owns(self, context: AnalysisContext) -> bool:
        # A caller can reuse the very same rows and parameters in another job.
        # Only the registry's private view may stand in for the actual owner.
        return context is self.context or (
            type(context) is _BuiltinContext
            and context.flows is self.context.flows
            and context.parameters is self.context.parameters
        )

    def abandon(self) -> None:
        self.overflow = True
        self.gate = self.replay = None
        self.gated_items = ()
        self.items.clear()
        self.mixed_signatures.clear()
        self.service_keys.clear()
        self.excluded.clear()

    def reserve(self, width: int) -> None:
        if self.overflow:
            return
        if len(self.items) >= self.MAX_ITEMS or self.links + width > self.MAX_LINKS:
            self.abandon()
            if self.abort_on_limit:
                raise _CaptureLimit
            return
        self.links += width

    def support(self, item: Evidence) -> tuple[Flow, ...]:
        # Retry time ranges and command versions may use dataclasses.replace.
        # Retain the original object so the private metrics identity cannot be reused.
        source = self.items.get(id(item.metrics))
        if source is None:
            return ()
        original, flows = source
        if original is item or (
            original.detector == item.detector
            and item.detector in {"tcp_communication_attempt", "command_attack_correlation"}
            and original.candidate_ip == item.candidate_ip
            and original.type == item.type
        ):
            return flows
        return ()


@contextmanager
def _detector_scope(context: AnalysisContext) -> Iterator[None]:
    """Hide another invocation's links, including while custom hooks run."""
    if _sources.get() is None or _bound_sources(context) is not None:
        yield
        return
    token = _sources.set(None)
    try:
        yield
    finally:
        _sources.reset(token)


def _active_sources(context: AnalysisContext) -> _EvidenceSources | None:
    sources = _bound_sources(context)
    return sources if sources and not sources.overflow else None


def _observation_matches(context: AnalysisContext) -> set[int] | None:
    sources = _active_sources(context)
    return sources.excluded if sources else None


def _independent_services(
    context: AnalysisContext, rows: list[tuple[str, Flow]]
) -> Iterator[list[tuple[str, Flow]]]:
    """Extra disjoint views of a genuinely mixed, already qualified IP group."""
    sources = _active_sources(context)
    if not sources:
        return
    parts: dict[tuple[str, str, int], list[tuple[str, Flow]]] = defaultdict(list)
    for row in rows:
        key = sources.service_keys.get(id(row[1]))
        if key is not None:
            parts[key].append(row)
    for part in parts.values():
        if len(part) < len(rows):
            yield part


def _reserve_sources(context: AnalysisContext | None, width: int) -> _EvidenceSources | None:
    # A direct built-in has an explicit owner. Existing context-free hooks
    # participate in the current registry's (possibly masked) capture.
    sources = _sources.get() if context is None else _bound_sources(context)
    if sources is not None:
        sources.reserve(width)
    return sources


def _record_sources(
    sources: _EvidenceSources | None, item: Evidence, rows: list[tuple[str, Flow]]
) -> None:
    if sources is not None and not sources.overflow:
        sources.items[id(item.metrics)] = item, tuple(flow for _, flow in rows)


def _base_evidence(
    candidate: str,
    kind: str,
    detector: str,
    contribution: float,
    rows: list[tuple[str, Flow]],
    metrics: Mapping[str, object],
    description: str,
    *,
    context: AnalysisContext | None = None,
    confidence: float = 1.0,
    warnings: tuple[str, ...] = (),
) -> Evidence:
    sources = _reserve_sources(context, len(rows))
    timestamps = [flow.timestamp for _, flow in rows]
    if detector == "single_host_composite_beacon":
        version = SINGLE_HOST_BEACON_DETECTOR_VERSION
    elif detector in _DIRECTIONAL_BEACON_DETECTORS:
        version = DIRECTIONAL_BEACON_DETECTOR_VERSION
    elif detector in _TCP_CONTROL_SUPPRESSION_DETECTORS:
        version = TCP_CONTROL_SUPPRESSION_DETECTOR_VERSION
    else:
        version = _OTHER_VERSIONS.get(detector, "1.0.0")
    item = Evidence(
        candidate,
        kind,
        detector,
        version,
        contribution,
        contribution,
        description,
        tuple(sorted({host for host, _ in rows})),
        tuple(sorted({flow.sensor_id for _, flow in rows})),
        min(timestamps),
        max(timestamps),
        dict(metrics),
        confidence,
        warnings,
    )
    _record_sources(sources, item, rows)
    return item
