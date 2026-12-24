"""Explicit, passive review of one small capture. Not a detector or a saved result.

A caller supplies the capture's single-interface identity, completeness and policy
snapshot. Nothing in classic PCAP proves these facts. No sockets, lookups, stored
payloads or changes to the job, observer, score, candidate or delivery contracts.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from ._protocol_policy import Rules, review_rules
from .c2_input import build_context
from .domain import AllowlistEntry
from .protocol_capture import _Batch, read_capture
from .protocol_types import Group, Part, Policy, Scope, Signal
from .tcp_sessions import qualified_candidate_groups


@dataclass(frozen=True, slots=True)
class StreamReview:
    scope: Scope
    packets: int
    qualified_packets: int
    evidence: Group


@dataclass(frozen=True, slots=True)
class ProtocolReview:
    packet_count: int
    ignored_packets: int
    excluded_packets: int
    streams: tuple[StreamReview, ...]
    warnings: tuple[str, ...]
    version: str = "protocol-review-v1"
    diagnostic_only: bool = True


@dataclass(frozen=True, slots=True, repr=False)
class _Service:
    scope: Scope
    parts: tuple[Part, ...]
    policy: Policy


@dataclass(frozen=True, slots=True, repr=False)
class _Selection:
    groups: tuple[_Service, ...]
    excluded_packets: int


def _qualified_services(
    batch: _Batch, sensor: str, networks: tuple[str, ...], rules: Rules
) -> _Selection:
    # Keep every control through the original per-peer gate, even for peers
    # excluded later. A missing qualified segment must never close a gap.
    context = build_context(
        dataset_id="offline-protocol-review",
        start=batch.first,
        end=max(batch.last, batch.first + timedelta(microseconds=1)),
        flows=batch.flows,
        selected_sensors=(sensor,),
        internal_cidrs=networks,
        parameters={"c2_policy_version": "service-v1"},
        allowlist=rules.active,
        now=rules.instant,
    )
    allowed = {id(row) for rows in qualified_candidate_groups(context).values() for _, row in rows}
    dns = set(context.parameters["trusted_dns_servers"])
    address_rules = tuple(e for e in rules.active if e.type in ("IP", "CIDR"))
    excluded = {
        peer
        for peer in {scope.peer for scope in batch.scopes}
        if any(e.matches_metrics(peer, (), rules.instant) for e in address_rules)
    }
    count = 0
    groups: dict[Scope, list[Part]] = defaultdict(list)
    for scope, flow, part in zip(batch.scopes, batch.flows, batch.parts, strict=True):
        if scope.peer in excluded:
            count += 1
        else:
            groups[scope].append(part if id(flow) in allowed else replace(part, qualified=False))
    services = []
    for scope, parts in groups.items():
        trusted = scope.transport == "UDP" and scope.service == 53 and scope.peer in dns
        policy = replace(rules.policy, trusted_dns=trusted)
        services.append(_Service(scope, tuple(parts), policy))
    return _Selection(tuple(services), count)


def _reason(complete: bool | None) -> str:
    if complete is None:
        return "SOURCE_UNVERIFIED"
    return "" if complete is True else "SOURCE_PARTIAL"


def _attest_signal(signal: Signal, reason: str) -> Signal:
    warnings = set(signal.warnings)
    if reason:
        warnings.add(reason)
    elif signal.supported:
        warnings.add("BENIGN_REPETITION_POSSIBLE")
    ordered = tuple(sorted(warnings))
    if not reason and ordered == signal.warnings:
        return signal
    return replace(signal, supported=None if reason else signal.supported, warnings=ordered)


def _attest(group: Group, complete: bool | None) -> Group:
    reason = _reason(complete)
    signals = tuple(_attest_signal(signal, reason) for signal in group.signals)
    return group if signals == group.signals else replace(group, signals=signals)


def _analyze(service: _Service) -> Group:
    if service.scope.transport == "TCP":
        from .detector_protocol_behavior import analyze_tcp

        return analyze_tcp(service.parts, service.policy)
    if service.scope.service == 53:
        from .detector_dns import analyze_dns

        return analyze_dns(service.parts, service.policy)
    return Group(warnings=("UNSUPPORTED_SERVICE",))


def analyze_protocol_capture(
    content: bytes,
    *,
    sensor_id: str,
    internal_networks: tuple[str, ...],
    as_of: datetime,
    allowlist: tuple[AllowlistEntry, ...],
    source_complete: bool | None = None,
) -> ProtocolReview:
    """Review one immutable classic PCAP under explicit, default service-v1 gates.

    Pass source_complete=True only for an independently confirmed complete
    capture. Even a supported signal is just an observed pattern. Peer denotes
    the observed network endpoint; in DNS it is a resolver, not a suspect.
    """
    rules = review_rules(sensor_id, internal_networks, allowlist, as_of, source_complete)
    batch = read_capture(content, sensor=sensor_id, networks=internal_networks)
    selected = _qualified_services(batch, sensor_id, internal_networks, rules)
    warnings: set[str] = set()
    if reason := _reason(source_complete):
        warnings.add(reason)
    if batch.ignored:
        warnings.add("OUT_OF_SCOPE_PACKETS")
    if selected.excluded_packets:
        warnings.add("ALLOWLIST_PEER_EXCLUDED")
    streams = []
    for service in selected.groups:
        evidence = _attest(_analyze(service), source_complete)
        count = sum(part.qualified for part in service.parts)
        if count != len(service.parts):
            warnings.add("QUALIFICATION_FILTERED")
        if evidence.excluded:
            warnings.add("ALLOWLIST_NAME_EXCLUDED")
        warnings.update(evidence.warnings)
        for signal in evidence.signals:
            warnings.update(signal.warnings)
        streams.append(StreamReview(service.scope, len(service.parts), count, evidence))
    return ProtocolReview(
        batch.packet_count,
        batch.ignored,
        selected.excluded_packets,
        tuple(streams),
        tuple(sorted(warnings)),
    )
