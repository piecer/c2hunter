"""Command correlation for the opt-in service policy."""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from fractions import Fraction

from ._detector_common import _base_evidence, _bound_sources, _observation_matches, _sources
from .domain import AnalysisContext, Evidence, Flow, ServiceAddressPool

_Service = tuple[str, str, int | None]
_Target = tuple[str, int | None, str]
_Instants = dict[timedelta, dict[str, Flow]]
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_NAIVE_EPOCH = _EPOCH.replace(tzinfo=None)
_MAX_ROWS = 8192
_MAX_PEER_STREAMS = 8
_MAX_STREAMS = 2048
_MAX_PEER_ANCHORS = 128
_MAX_ANCHORS = 2048
_MAX_TARGETS = 2048
_MAX_VISITS = 131_072
_MAX_COUNT = 2**53
_SECOND = timedelta(seconds=1)
_ZERO = timedelta(0)
_UNBOUND = object()


class _Refused(Exception):
    """Abandon the entire enhanced lane, never just one peer."""


@dataclass(slots=True)
class _Budget:
    """Reserve before each scan, including duplicates, rejected rows and lookup probes."""

    visits: int = 0

    def charge(self, count: int) -> None:
        if self.visits + count > _MAX_VISITS:
            raise _Refused
        self.visits += count


def _instant(row: Flow) -> timedelta:
    # UTC elapsed time keeps folds distinct; never add a window to a near-max datetime.
    return row.timestamp - (_EPOCH if row.timestamp.tzinfo is not None else _NAIVE_EPOCH)


def _tie(row: Flow) -> tuple[str, int, str]:
    return row.sensor_id, row.total_bytes, row.timestamp.isoformat()


def _admit(row: Flow) -> None:
    # Bound key conversions and integer arithmetic before building any enhanced index entry.
    if len(row.direction) > 32 or not re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", row.protocol):
        raise _Refused
    if len(row.sensor_id) > 128 or max(len(row.source_ip), len(row.destination_ip)) > 45:
        raise _Refused
    if type(row.total_bytes) is not int or not 0 <= row.total_bytes <= _MAX_COUNT:
        raise _Refused
    if type(row.packet_count) is not int or not 1 <= row.packet_count <= _MAX_COUNT:
        raise _Refused
    for port in (row.source_port, row.destination_port):
        if port is not None and (type(port) is not int or not 0 <= port <= 65535):
            raise _Refused


def _episodes(instants: _Instants, budget: _Budget) -> Iterator[tuple[timedelta, dict[str, Flow]]]:
    # Walk backwards so each addition is the earliest command for its host.
    # Consumers borrow this map only until the next anchor; winners keep their own rows.
    budget.charge(2 * len(instants))  # Collect sort keys and visit each anchor.
    times = sorted(instants, reverse=True)
    commands: dict[str, Flow] = {}
    end = 0
    for anchor in times:
        while times[end] - anchor > _SECOND:
            budget.charge(1 + len(instants[times[end]]))
            for host, row in instants[times[end]].items():
                if commands.get(host) is row:
                    del commands[host]
            end += 1
        budget.charge(len(instants[anchor]))
        commands.update(instants[anchor])
        yield anchor, commands


@dataclass(slots=True)
class _Effect:
    commands: dict[str, Flow] = field(default_factory=dict)
    packets: int = 0
    baseline: int = 0
    count: int = 0


def _window(
    flows: list[Flow], seed: timedelta, width: timedelta, budget: _Budget
) -> Iterator[Flow]:
    # Each bisection visits at most bit_length(n) rows. Never copy slices.
    budget.charge(2 * len(flows).bit_length())
    start = bisect_left(flows, seed - width, key=_instant)
    stop = bisect_right(flows, seed + width, lo=start, key=_instant)
    budget.charge(stop - start)
    for index in range(start, stop):
        yield flows[index]


def _effects(
    peer: str, commands: dict[str, Flow], index: _Index, window: int
) -> dict[_Target, _Effect]:
    targets: dict[_Target, _Effect] = defaultdict(_Effect)
    width = timedelta(seconds=window)
    index.budget.charge(len(commands))
    for host, command in commands.items():
        flows = index.outbound.get(host)
        if not flows:
            continue
        baseline: dict[_Target, int] = defaultdict(int)
        seed = _instant(command)
        for row in _window(flows, seed, width, index.budget):
            elapsed = _instant(row) - seed
            destination = index.destinations[row.destination_ip]
            if destination == peer or _ZERO <= elapsed < _SECOND:
                continue
            index.budget.charge(1)  # Every generated target, not just new keys.
            target = (destination, row.destination_port, row.protocol.upper())
            if target not in targets and len(targets) >= _MAX_TARGETS:
                raise _Refused
            effect = targets[target]
            if elapsed < _ZERO:
                baseline[target] += row.packet_count
            else:
                if host not in effect.commands:
                    # Chronological scan: add this host's entire baseline exactly once.
                    effect.baseline += baseline.get(target, 0)
                    effect.commands[host] = command
                effect.packets += row.packet_count
                effect.count += 1
    return targets


@dataclass(slots=True)
class _Match:
    service: _Service
    anchor: timedelta
    target: _Target
    effect: _Effect
    hosts: int
    targets: int

    def rank(self) -> tuple[int, Fraction, int, timedelta, str, int, str, int, str]:
        _, protocol, port = self.service
        address, target_port, target_protocol = self.target
        return (
            -len(self.effect.commands),
            Fraction(-self.effect.packets, max(1, self.effect.baseline)),
            -self.effect.packets,
            self.anchor,
            protocol,
            -1 if port is None else port,
            address,
            -1 if target_port is None else target_port,
            target_protocol,
        )


def _evidence(match: _Match, name: str, window: int, index: _Index) -> Evidence:
    peer, protocol, port = match.service
    target, effect = match.target, match.effect
    # Pairs, bytes, UTC extrema and the shared evidence helper's timestamp/host/sensor scans.
    index.budget.charge(11 * len(effect.commands))
    rows = sorted(effect.commands.items())
    item = _base_evidence(
        peer,
        "COMMAND_ATTACK_CORRELATION",
        name,
        25,
        rows,
        {
            "service_protocol": protocol,
            "service_port": port,
            "streams_examined": index.peer_streams[peer],
            "anchors_examined": index.peer_anchors[peer],
            "episode_hosts": match.hosts,
            "episode_targets": match.targets,
            "command_size": sum(flow.total_bytes for _, flow in rows),
            "affected_hosts": len(rows),
            "attack_target": target[0],
            "target_port": target[1],
            "target_protocol": target[2],
            "window_seconds": window,
            "baseline_packets": effect.baseline,
            "effect_packets": effect.packets,
            "effect_count": effect.count,
            "increase_ratio": effect.packets / max(1, effect.baseline),
            "sample_count": len(rows) + effect.count,
        },
        "호스트별 inbound 명령 직후 공통 target 공격 증가",
        context=index.context,
    )
    return replace(
        item,
        version="2.0.0",
        first_seen=min(rows, key=lambda pair: _instant(pair[1]))[1].timestamp,
        last_seen=max(rows, key=lambda pair: _instant(pair[1]))[1].timestamp,
    )


class _Index:
    def __init__(self, context: AnalysisContext, rows: list[Flow], qualified_tcp: set[int]) -> None:
        self.context = context
        excluded = _observation_matches(context)
        self.addresses = context._service_addresses() or ServiceAddressPool()
        self.budget = _Budget()
        self.budget.charge(len(rows))
        self.streams: dict[_Service, _Instants] = {}
        self.peer_streams: dict[str, int] = defaultdict(int)
        self.peer_anchors: dict[str, int] = defaultdict(int)
        self.anchors = 0
        self.outbound: dict[str, list[Flow]] = defaultdict(list)
        # Direct callers may supply literal Flow objects. Index keys, never copies:
        # TCP qualification and observation exceptions refer to the original rows.
        self.destinations: dict[str, str] = {}
        for row in rows:
            _admit(row)
            direction = row.direction.upper()
            if direction == "INBOUND":
                # Apply scoped exceptions before selecting the sole winning command.
                # Never remove outbound observations from the effect or its baseline.
                if excluded and id(row) in excluded:
                    continue
                protocol = row.protocol.upper()
                if protocol != "TCP" or id(row) in qualified_tcp:
                    self._add(row, protocol)
            elif direction == "OUTBOUND":
                self.outbound[self.addresses.admit(row.source_ip)].append(row)
                self.destinations[row.destination_ip] = self.addresses.admit(row.destination_ip)
        self.budget.charge(len(self.outbound))
        for flows in self.outbound.values():
            self.budget.charge(len(flows))
            flows.sort(key=_instant)

    def _add(self, row: Flow, protocol: str) -> None:
        peer = self.addresses.admit(row.source_ip)
        key = (peer, protocol, row.source_port)
        if key not in self.streams:
            if len(self.streams) >= _MAX_STREAMS or self.peer_streams[peer] >= _MAX_PEER_STREAMS:
                raise _Refused
            self.peer_streams[peer] += 1
            self.streams[key] = {}
        instant = _instant(row)
        instants = self.streams[key]
        if instant not in instants:
            if self.anchors >= _MAX_ANCHORS or self.peer_anchors[peer] >= _MAX_PEER_ANCHORS:
                raise _Refused
            self.anchors += 1
            self.peer_anchors[peer] += 1
            instants[instant] = {}
        commands = instants[instant]
        host = self.addresses.admit(row.destination_ip)
        previous = commands.get(host)
        if previous is None or _tie(row) < _tie(previous):
            commands[host] = row


def _analyze(index: _Index, minimum: int, name: str, window: int) -> list[Evidence]:
    best: dict[str, _Match] = {}
    index.budget.charge(len(index.streams))
    for service, instants in index.streams.items():
        peer = service[0]
        for anchor, commands in _episodes(instants, index.budget):
            if len(commands) < minimum:
                continue
            targets = _effects(peer, commands, index, window)
            index.budget.charge(len(targets))
            for target, effect in targets.items():
                if len(effect.commands) < minimum or effect.packets < 3 * max(1, effect.baseline):
                    continue
                match = _Match(service, anchor, target, effect, len(commands), len(targets))
                if peer not in best or match.rank() < best[peer].rank():
                    best[peer] = match
    index.budget.charge(2 * len(best))
    return [_evidence(best[peer], name, window, index) for peer in sorted(best)]


def command_episodes(
    context: AnalysisContext, rows: list[Flow], qualified_tcp: set[int], minimum: int, name: str
) -> list[Evidence] | None:
    """None delegates the entire job to legacy; [] is a complete negative result."""
    window = context.parameters.get("command_correlation_window_seconds", 10)
    try:
        if type(window) is not int or not 1 <= window <= 30:
            raise _Refused
        if max(len(context.flows), len(rows)) > _MAX_ROWS:
            raise _Refused
        index = _Index(context, rows, qualified_tcp)
        return _analyze(index, minimum, name, window)
    except _Refused:
        sources = _bound_sources(context)
        if sources is not None:
            sources.fallback_warnings.add("COMMAND_LEGACY_FALLBACK")
        elif _sources.get(_UNBOUND) is _UNBOUND:
            # Only standalone callers own a parameter sink. An explicit None
            # masks a nested registry, which may share even a copied sink.
            warnings = context.parameters.get("_c2_policy_warnings")
            if isinstance(warnings, set):
                warnings.add("COMMAND_LEGACY_FALLBACK")
        return None
