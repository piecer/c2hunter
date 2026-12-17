"""Conservative episode attribution for IP-grouped production evidence.

This does not recover absent flow references: ambiguous services/time support are
unresolved, never inferred from labels or the candidate IP alone.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta
from typing import Any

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
