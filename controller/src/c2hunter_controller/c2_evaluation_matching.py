"""Conservative episode attribution for IP-grouped production evidence.

This does not recover absent flow references: ambiguous services/time support are
unresolved, never inferred from labels or the candidate IP alone.
"""

from __future__ import annotations

import json
import math
from collections import Counter
from collections.abc import Iterable
from dataclasses import asdict
from datetime import datetime, timedelta
from typing import Any

from c2hunter_analysis.candidate_selection import MAX_CANDIDATES_LIMIT, select_scored_candidates
from c2hunter_analysis.domain import Candidate, Evidence, Flow

from .c2_evaluation_manifest import Episode, EvaluationCase, EvaluationFlowRecord


def service_identity(
    row: EvaluationFlowRecord,
) -> tuple[str, str, str, int | None, str | None] | None:
    if row.direction.value == "OUTBOUND":
        return row.source_ip, row.destination_ip, row.protocol, row.destination_port, row.domain
    if row.direction.value == "INBOUND":
        return row.destination_ip, row.source_ip, row.protocol, row.source_port, row.domain
    return None


def episode_observations(case: EvaluationCase, episode: Episode) -> list[EvaluationFlowRecord]:
    return [
        row
        for row in case.job.flow_records
        if row.sensor_id == episode.sensor_id
        and case.job.start_time <= row.timestamp <= case.job.end_time
        and episode.start <= row.timestamp < episode.end
        and observation_matches(row, episode)
    ]


def observation_matches(row: EvaluationFlowRecord, episode: Episode) -> bool:
    identity = service_identity(row)
    if identity is None:
        return False
    host, peer, protocol, port, domain = identity
    return (host, peer, protocol, port) == (
        episode.host,
        episode.peer,
        episode.protocol,
        episode.service_port,
    ) and (episode.domain is None or domain == episode.domain)


def timestamp(value: Any) -> datetime | None:
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    return value if isinstance(value, datetime) and value.utcoffset() is not None else None


def evidence_matches(case: EvaluationCase, episode: Episode, evidence: dict[str, Any]) -> bool:
    if not supported_host_evidence(episode, evidence):
        return False
    if tuple(evidence.get("hosts", ())) != (episode.host,):
        return False
    if tuple(evidence.get("sensors", ())) != (episode.sensor_id,):
        return False
    start, end = timestamp(evidence.get("first_seen")), timestamp(evidence.get("last_seen"))
    if start is None or end is None or not episode.start <= start <= end < episode.end:
        return False
    if evidence.get("contribution", 0) <= 0:
        return False
    return unambiguous_support(case, episode, start, end)


def supported_host_evidence(episode: Episode, evidence: dict[str, Any]) -> bool:
    # Pin the reviewed producer contract. A new detector version must not silently
    # inherit this attribution capability; generic IP evidence remains unresolved.
    metrics = evidence.get("metrics", {})
    return (
        evidence.get("type") == "SINGLE_HOST_BEACON"
        and evidence.get("detector") == "single_host_composite_beacon"
        and evidence.get("version") == "1.5.0"
        and metrics.get("detection_scope") == "HOST"
        and metrics.get("internal_host") == episode.host
        and metrics.get("service_port") == episode.service_port
        and episode.domain is None
    )


def unambiguous_support(
    case: EvaluationCase, episode: Episode, start: datetime, end: datetime
) -> bool:
    observed = []
    for row in case.job.flow_records:
        if row.sensor_id != episode.sensor_id or not start <= row.timestamp <= end:
            continue
        addresses = {row.source_ip, row.destination_ip}
        if addresses != {episode.host, episode.peer}:
            continue
        observed.append(row)
    if not observed or not all(observation_matches(row, episode) for row in observed):
        return False
    # Missing/different domains on a shared endpoint cannot establish tenant identity.
    if len({row.domain for row in observed}) > 1:
        return False
    return all(
        row.timestamp + timedelta(seconds=row.duration_seconds) < episode.end for row in observed
    )


def matched_evidence(
    case: EvaluationCase, episode: Episode, candidates: list[dict[str, Any]]
) -> list[str]:
    refs = []
    for candidate in candidates:
        if (
            candidate["candidate_ip"] != episode.peer
            or candidate.get("candidate_kind", "C2") != "C2"
        ):
            continue
        for index, evidence in enumerate(candidate["evidence"]):
            if evidence_matches(case, episode, evidence):
                refs.append(f"{episode.peer}/evidence/{index}")
    return refs


def exclusive_evidence(
    case: EvaluationCase, candidates: list[dict[str, Any]]
) -> dict[str, list[str]]:
    matches = {
        episode.episode_id: matched_evidence(case, episode, candidates) for episode in case.episodes
    }
    counts = Counter(ref for refs in matches.values() for ref in refs)
    return {key: [ref for ref in refs if counts[ref] == 1] for key, refs in matches.items()}


# Only primary producers whose sample_count and interval cover the linked rows.
# In particular, transport quality and command context are not episode witnesses.
_LINKED = {
    ("PERIODIC_BEACON", "periodic_beacon", "1.3.0"),
    ("SINGLE_HOST_BEACON", "single_host_composite_beacon", "1.5.0"),
    ("NON_WELL_KNOWN_PORT", "non_well_known_port", "1.2.0"),
}
Credit = dict[str, dict[str, str]]


def _identity(flow: Flow) -> tuple[str, str, str, str, int | None, str | None] | None:
    if flow.direction == "OUTBOUND":
        host, peer, port = flow.source_ip, flow.destination_ip, flow.destination_port
    elif flow.direction == "INBOUND":
        host, peer, port = flow.destination_ip, flow.source_ip, flow.source_port
    else:
        return None
    return flow.sensor_id, host, peer, flow.protocol, port, flow.domain


def _complete(item: Evidence, flows: tuple[Flow, ...]) -> bool:
    return (
        (item.type, item.detector, item.version) in _LINKED
        and item.contribution > 0
        and bool(flows)
        and len(flows) == item.metrics.get("sample_count")
        and min(row.timestamp for row in flows) == item.first_seen
        and max(row.timestamp for row in flows) == item.last_seen
    )


class EpisodeLinks:
    """Reduce invocation-owned support to exclusive owners before links expire."""

    def __init__(self, case: EvaluationCase) -> None:
        self.case = case
        self.owners: dict[int, tuple[Evidence, str]] = {}

    def observe(self, item: Evidence, flows: tuple[Flow, ...]) -> None:
        if not _complete(item, flows) or item.first_seen is None:
            return
        key = _identity(flows[0])
        if key is None or any(_identity(row) != key for row in flows):
            return
        sensor, host, peer, protocol, port, _ = key
        if peer != item.candidate_ip or item.hosts != (host,) or item.sensors != (sensor,):
            return
        if port is None or protocol not in {"TCP", "UDP"}:
            return
        end = max(row.timestamp + timedelta(seconds=row.duration_seconds) for row in flows)
        self._bind(item, key, item.first_seen, end)

    def _bind(
        self,
        item: Evidence,
        key: tuple[str, str, str, str, int | None, str | None],
        start: datetime,
        end: datetime,
    ) -> None:
        owners = [
            e.episode_id
            for e in self.case.episodes
            if (e.sensor_id, e.host, e.peer, e.protocol, e.service_port) == key[:5]
            and (e.domain is None or e.domain == key[5])
            and e.start <= start <= end < e.end
        ]
        if len(owners) == 1:
            self.owners[id(item)] = item, owners[0]

    def match(self, groups: Iterable[tuple[str, Iterable[Evidence]]]) -> Credit:
        if self.case.job.analysis.c2_policy_version == "legacy":
            return self._legacy(groups)
        result: Credit = {e.episode_id: {} for e in self.case.episodes}
        for peer, items in groups:
            for index, item in enumerate(items):
                owner = self.owners.get(id(item))
                if owner and owner[0] is item and item.candidate_ip == peer:
                    result[owner[1]][f"{peer}/evidence/{index}"] = item.detector
        return result

    def _legacy(self, groups: Iterable[tuple[str, Iterable[Evidence]]]) -> Credit:
        candidates = [
            {"candidate_ip": peer, "evidence": [asdict(item) for item in items]}
            for peer, items in groups
        ]
        return {
            key: dict.fromkeys(refs, "single_host_composite_beacon")
            for key, refs in exclusive_evidence(self.case, candidates).items()
        }

    def candidates(self, rows: list[Candidate]) -> Credit:
        return self.match((r.candidate_ip, r.evidence) for r in rows if r.candidate_kind == "C2")


def _evidence_projection(item: Any) -> tuple[bool, Any]:
    # Zero-size samples can yield +inf. Tag it outside the evidence so no JSON
    # metric (including the string "Infinity") can impersonate the native float.
    key = "size_coefficient_of_variation"
    if not isinstance(item, dict) or not isinstance(item.get("metrics"), dict):
        return False, item
    metrics = item["metrics"]
    value = metrics.get(key)
    if type(value) is float and value == math.inf:
        remaining = {k: v for k, v in metrics.items() if k != key}
        return True, {**item, "metrics": remaining}
    return False, item


def _projection(row: dict[str, Any], stored: bool) -> str:
    fields: tuple[str, ...] = ("candidate_ip", "candidate_kind", "score", "evidence")
    if stored:
        fields = (*fields, "id")
    projection = {k: row.get(k) for k in fields}
    evidence = projection["evidence"]
    if isinstance(evidence, list | tuple):
        projection["evidence"] = [_evidence_projection(item) for item in evidence]
    return json.dumps(projection, sort_keys=True, default=str, allow_nan=False)


def verified_pool(
    case: EvaluationCase,
    native: list[Candidate],
    selected: list[dict[str, Any]],
    selection: dict[str, Any],
) -> list[Candidate]:
    """Prove the production prefix before attributing any loss to its cap."""
    policy = case.job.analysis
    floor = policy.minimum_candidate_score
    expected, summary = select_scored_candidates(native, floor, policy.max_candidates)
    pool, full = select_scored_candidates(native, floor, MAX_CANDIDATES_LIMIT)
    if full["truncated"] or selection != summary or len(selected) != len(expected):
        raise ValueError("selection drift")
    for candidate, row in zip(expected, selected, strict=True):
        if _projection(asdict(candidate), False) != _projection(row, False):
            raise ValueError("selection drift")
    return pool


def retained_credit(
    case: EvaluationCase,
    credit: Credit,
    source: list[dict[str, Any]],
    retained: list[dict[str, Any]],
    *,
    stored: bool = False,
) -> Credit:
    # A separate calculate/readback may not inherit links by peer or index alone.
    original = {row["candidate_ip"]: row for row in source}
    counts = Counter(row["candidate_ip"] for row in retained)
    verified = {
        peer
        for row in retained
        if (peer := row["candidate_ip"]) in original
        and counts[peer] == 1
        and _projection(row, stored) == _projection(original[peer], stored)
    }
    return {e.episode_id: credit[e.episode_id] if e.peer in verified else {} for e in case.episodes}
