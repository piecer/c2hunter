"""Score independent service evidence from a single, already gated detector run."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime
from itertools import chain, islice

from ._detector_common import _candidate_host, _EvidenceSources, _service_port, _sources
from .c2_input import scoring_options
from .domain import (
    AllowlistEntry,
    AnalysisContext,
    Candidate,
    Evidence,
    Flow,
    ServiceAddressPool,
    service_address,
)
from .domain_suffix import suffix_matcher
from .scoring import OPERATIONAL_EVIDENCE_TYPES, score_candidates

_Service = tuple[str, str, int]
_OBSERVATION_RULES = frozenset({"DOMAIN_SUFFIX", "TLS_FINGERPRINT", "CERT_FINGERPRINT"})
_MAX_ROWS = 8192
_MAX_ALLOWLIST = 128
_MAX_SERVICES = 2048
_MAX_PER_PEER = 8


class _ScopeLimit(Exception):
    """No partial service decisions may survive an exhausted lane."""


def _enabled(context: AnalysisContext) -> bool:
    return context.parameters.get("c2_policy_version") == "service-v1"


class _EvidenceAddresses(ServiceAddressPool):
    """Direct callers and bare Detector implementations may bypass CustomDetector."""

    def __init__(self) -> None:
        super().__init__()
        self._aliases: dict[int, tuple[Evidence, Evidence]] = {}

    def host_key(self, host: str) -> str:
        # Unlike candidate_ip, hosts may contain opaque labels. Only a changed
        # unscoped address needs storage, shared with peers even on fallback.
        return host if service_address(host) == host else self.admit(host)

    def replaced(self, original: Evidence, item: Evidence) -> bool:
        pair = self._aliases.get(id(original))
        return pair is not None and pair[1] is item

    def trace_gate(self, items: list[Evidence]) -> list[Evidence]:
        # A direct callback need not have used run_detectors. Copy only a traceable
        # gate with actual aliases; an oversized gate cannot publish peer facts.
        if not self._aliases or len(items) > _EvidenceSources.MAX_ITEMS:
            return items
        if any(id(item) in self._aliases for item in items):
            return list(map(self.keyed, items))
        return items

    def keyed(self, item: Evidence) -> Evidence:
        if ":" not in item.candidate_ip:
            return item
        pair = self._aliases.get(id(item))
        if pair is not None:
            return pair[1]
        peer = self.admit(item.candidate_ip)
        if peer == item.candidate_ip:
            return item
        # Only unadapted, changed records need an extra immutable object. Bound
        # these like changed endpoints, not by occurrences or total gate length.
        if len(self._aliases) >= self._LIMIT:
            raise ValueError("service-v1 changed evidence identity budget exceeded")
        normalized = replace(item, candidate_ip=peer)
        self._aliases[id(item)] = item, normalized
        return normalized


def evidence_addresses(context: AnalysisContext) -> _EvidenceAddresses | None:
    """Share changed peer spellings across this registry, even after a scope refusal."""
    if not _enabled(context):
        return None
    index = _sources.get()
    if isinstance(index, _ServiceIndex) and index.context is context:
        return index.addresses
    return _EvidenceAddresses()


@contextmanager
def capture_service_evidence(
    context: AnalysisContext, entries: Sequence[AllowlistEntry] = (), now: datetime | None = None
) -> Iterator[None]:
    """Bind private source links only while detecting and scoring this job."""
    sources = _ServiceIndex(context, len(entries)) if _enabled(context) else None
    if sources and not sources.overflow and entries and now is not None:
        sources.prepare_exceptions(entries, now)
    token = _sources.set(sources)
    try:
        yield
    finally:
        _sources.reset(token)
        if sources:
            sources.abandon()
            sources.addresses = _EvidenceAddresses()
            sources.restored = None
            sources.rows.clear()


def _service(context: AnalysisContext, peer: str, flow: Flow) -> _Service | None:
    port = _service_port(context, flow)
    if type(port) is not int or not 0 <= port <= 65535:
        return None
    protocol = flow.protocol.upper()
    return (peer, protocol, port) if protocol in {"TCP", "UDP"} else None


class _ObservationRules:
    def __init__(self, rules: tuple[AllowlistEntry, ...]) -> None:
        self.entries = rules
        values: dict[str, set[str]] = defaultdict(set)
        for rule in rules:
            values[rule.type.upper()].add(rule.value)
        self.domain = suffix_matcher(values["DOMAIN_SUFFIX"])
        self.tls = values["TLS_FINGERPRINT"]
        self.certs = values["CERT_FINGERPRINT"]

    def matches(self, labels: Mapping[str, object]) -> bool:
        tls = labels.get("tls_fingerprint")
        cert = labels.get("certificate_fingerprint")
        return (
            self.domain(labels.get("domain"))
            or (isinstance(tls, str) and tls in self.tls)
            or (isinstance(cert, str) and cert in self.certs)
        )


class _ServiceIndex(_EvidenceSources):
    def __init__(self, context: AnalysisContext, rule_count: int = 0) -> None:
        super().__init__(context)
        self.rules = _ObservationRules(())
        self.addresses: _EvidenceAddresses = _EvidenceAddresses()
        self.restored: list[Evidence] | None = None
        self.rows: dict[_Service, list[Flow]] = defaultdict(list)
        # A refused capture is different from a standalone detector invocation.
        # Keep just the refusal marker; don't enumerate oversized input.
        if len(context.flows) > _MAX_ROWS or rule_count > _MAX_ALLOWLIST:
            self.overflow = True
            return
        counts: dict[str, int] = defaultdict(int)
        for flow in context.scoped_flows():
            role = _candidate_host(context, flow, self.addresses)
            if role is None:
                continue
            peer = role[0]
            key = _service(context, peer, flow)
            if key is not None:
                if key not in self.rows:
                    if len(self.rows) >= _MAX_SERVICES or counts[peer] >= _MAX_PER_PEER:
                        self.overflow = True
                        self.rows.clear()
                        self.service_keys.clear()
                        return
                    counts[peer] += 1
                self.rows[key].append(flow)
                self.service_keys[id(flow)] = key

    def reserve(self, width: int) -> None:
        # A subsequent direct detector may exhaust capture after the registry
        # has returned. Release links, but keep its bounded replay witness.
        gate, prefix, replay = self.gate, self.gated_items, self.replay
        super().reserve(width)
        if self.overflow and replay is not None:
            self.gate, self.gated_items, self.replay = gate, prefix, replay

    def support(self, item: Evidence) -> tuple[Flow, ...]:
        # Only our own working copy inherits the original item's row links.
        source = self.items.get(id(item.metrics))
        if source and self.addresses.replaced(source[0], item):
            return source[1]
        return super().support(item)

    def prepare_exceptions(self, entries: Sequence[AllowlistEntry], now: datetime) -> None:
        rules = tuple(
            e for e in entries if e.type.upper() in _OBSERVATION_RULES and e.is_active(now)
        )
        if rules == self.rules.entries:
            return
        self.rules = _ObservationRules(rules)
        self.excluded.clear()
        if rules:
            for flow in self.context.scoped_flows():
                if self.rules.matches(vars(flow)):
                    self.excluded.add(id(flow))

    def service(self, item: Evidence, support: tuple[Flow, ...]) -> _Service | None:
        # A display port or coincident time range cannot prove which rows contributed.
        keys = {self.service_keys.get(id(flow)) for flow in support}
        key = keys.pop() if len(keys) == 1 else None
        return key if key and key[0] == item.candidate_ip else None


def _partition(
    index: _ServiceIndex,
    evidence: Sequence[Evidence],
) -> dict[_Service | None, list[Evidence]]:
    groups: dict[_Service | None, list[Evidence]] = defaultdict(list)
    remaining = _EvidenceSources.MAX_LINKS
    for item in evidence:
        support = index.support(item)
        remaining -= len(support)  # A caller may repeat the same Evidence object.
        if remaining < 0:
            raise _ScopeLimit
        keyed = index.addresses.keyed(item)
        if index.rules.entries:
            if any(id(flow) in index.excluded for flow in support):
                continue
            if index.rules.matches(item.metrics):
                continue
        groups[index.service(keyed, support)].append(keyed)
    for key, items in groups.items():
        if key and not _has_gated_primary(items):
            groups[key] = _linked_quality(index, items)
    return groups


def _linked_quality(index: _ServiceIndex, items: list[Evidence]) -> list[Evidence]:
    # Raw signatures bypass the TCP gates. Require a contributing Flow in the
    # qualified session itself, not just another session on the same port.
    matched = {
        id(flow)
        for item in items
        if item.type == "ANALYST_PAYLOAD_SIGNATURE" and id(item) not in index.mixed_signatures
        for flow in index.support(item)
    }
    return [
        item
        for item in items
        if item.type != "TCP_SESSION_QUALITY"
        or any(id(flow) in matched for flow in index.support(item))
    ]


def _has_gated_primary(items: list[Evidence]) -> bool:
    other = OPERATIONAL_EVIDENCE_TYPES | {
        "ANALYST_PAYLOAD_SIGNATURE",
        "TCP_SESSION_QUALITY",
        "ML_POPULATION_ANOMALY",
    }
    return any(item.type not in other for item in items)


def _supported(
    context: AnalysisContext, key: _Service | None, items: list[Evidence]
) -> list[Evidence]:
    # The registry gated enrichment per IP, not per surviving primary service.
    enrichment = {"TCP_SESSION_QUALITY", "ML_POPULATION_ANOMALY"}
    if key and any(item.type not in enrichment | OPERATIONAL_EVIDENCE_TYPES for item in items):
        return items
    if context.parameters.get("ml_anomaly_allow_standalone"):
        enrichment.remove("ML_POPULATION_ANOMALY")
    return [item for item in items if item.type not in enrichment]


def _priority(candidate: Candidate) -> tuple[bool, int]:
    return candidate.candidate_kind == "C2", candidate.score


def _lanes(
    index: _ServiceIndex, groups: dict[_Service | None, list[Evidence]]
) -> Iterator[tuple[AnalysisContext, list[Evidence]]]:
    # Prefer concrete services on equal scores, then a deterministic protocol/port tie.
    for key in sorted(k for k in groups if k is not None):
        items = _supported(index.context, key, groups[key])
        if items:
            yield replace(index.context, flows=index.rows[key], selected_sensors=()), items
    # A cross-service signature remains a real exact match but its exemptions
    # cannot vouch for any other IP-level item. Both lanes use the full IP profile.
    exact = []
    ordinary = []
    for item in _supported(index.context, None, groups.get(None, [])):
        if item.type == "ANALYST_PAYLOAD_SIGNATURE" and item.metrics.get("match_mode") == "EXACT":
            exact.append(item)
        else:
            ordinary.append(item)
    for lane in (exact, ordinary):
        if lane:
            yield index.context, lane


def _legacy(
    context: AnalysisContext,
    evidence: Iterable[Evidence],
    allowlist: Sequence[AllowlistEntry],
    minimum_samples: int,
    now: datetime,
) -> list[Candidate]:
    addresses = evidence_addresses(context)
    return score_candidates(
        map(addresses.keyed, evidence) if addresses else evidence,
        host_key=addresses.host_key if addresses else None,
        allowlist=allowlist,
        minimum_samples=minimum_samples,
        traffic_profiles=context.candidate_traffic_profiles(),
        now=now,
        **scoring_options(context.parameters),
    )


def _admit(
    context: AnalysisContext,
    evidence: Sequence[Evidence],
    allowlist: Sequence[AllowlistEntry],
) -> _ServiceIndex:
    if (
        len(context.flows) > _MAX_ROWS
        or len(evidence) > _EvidenceSources.MAX_ITEMS
        or len(allowlist) > _MAX_ALLOWLIST
    ):
        raise _ScopeLimit
    index = _sources.get()
    if not isinstance(index, _ServiceIndex) or index.context is not context:
        index = _ServiceIndex(context)
    if index.overflow:
        raise _ScopeLimit
    return index


def _scoped(
    context: AnalysisContext,
    evidence: Sequence[Evidence],
    *,
    allowlist: Sequence[AllowlistEntry],
    minimum_samples: int,
    now: datetime,
    warnings: set[str],
) -> list[Candidate]:
    index = _admit(context, evidence, allowlist)
    index.prepare_exceptions(allowlist, now)
    explicit = [e for e in allowlist if e.type.upper() in {"IP", "CIDR"}]
    groups = _partition(index, evidence)
    if None in groups:
        warnings.add("SERVICE_SCOPE_AMBIGUOUS")
    best: dict[str, Candidate] = {}
    options = scoring_options(context.parameters)
    for view, items in _lanes(index, groups):
        for candidate in score_candidates(
            items,
            host_key=index.addresses.host_key,
            allowlist=explicit,
            minimum_samples=minimum_samples,
            traffic_profiles=view.candidate_traffic_profiles(),
            now=now,
            **options,
        ):
            peer = candidate.candidate_ip
            if peer not in best or _priority(candidate) > _priority(best[peer]):
                best[peer] = candidate
    # The command lane may have fallen back even when service scoring succeeds.
    warnings.update(index.fallback_warnings)
    warnings.add("SERVICE_POLICY_APPLIED")
    return sorted(best.values(), key=lambda row: (-row.score, row.candidate_ip))


def _restore_gate(index: _ServiceIndex, evidence: Sequence[Evidence]) -> Iterable[Evidence]:
    # A copy or tuple of the same objects still carries the enhanced gate. Never
    # infer provenance from equality, or replace an independent caller's items.
    prefix, gate = index.gated_items, index.gate
    width = len(prefix)
    if not width and len(evidence) and evidence is not gate:
        return evidence
    if len(evidence) < width or any(a is not b for a, b in zip(prefix, evidence, strict=False)):
        return evidence
    replay = index.replay
    if replay is not None:
        index.abandon()
        # Retain only the registry result and its bounded identity witness for
        # other copies in this capture. Never cache a caller's appended tail.
        index.restored = replay()
        index.gated_items, index.gate = prefix, gate
    if index.restored is None:
        return evidence
    if gate is evidence:
        gate[:width] = index.restored
        index.gate = None
        return gate
    return chain(index.restored, islice(evidence, width, None))


def score_service_candidates(
    context: AnalysisContext,
    evidence: Sequence[Evidence],
    *,
    allowlist: Sequence[AllowlistEntry],
    minimum_samples: int,
    now: datetime,
    warnings: set[str],
) -> list[Candidate]:
    """Return one winner per peer. On refusal the captured gate reflects legacy too."""
    items: Iterable[Evidence] = evidence
    if _enabled(context):
        try:
            return _scoped(
                context,
                evidence,
                allowlist=allowlist,
                minimum_samples=minimum_samples,
                now=now,
                warnings=warnings,
            )
        except _ScopeLimit:
            warnings.add("SERVICE_SCOPE_FALLBACK")
            index = _sources.get()
            if isinstance(index, _ServiceIndex) and index.context is context:
                items = _restore_gate(index, evidence)
                warnings.update(index.fallback_warnings)
    return _legacy(context, items, allowlist, minimum_samples, now)
