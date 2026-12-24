from __future__ import annotations

import os
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from c2hunter_analysis.c2_input import (
    build_context,
    normalize_flows,
    scoring_options,
    select_target_records,
)
from c2hunter_analysis.c2_policy import policy_instant, service_scores
from c2hunter_analysis.candidate_selection import candidate_limit, select_scored_candidates
from c2hunter_analysis.custom import (
    DetectorRegistryCache,
    normalize_custom_detector_directory,
)
from c2hunter_analysis.detectors import DEFAULT_DETECTORS, run_detectors
from c2hunter_analysis.domain import AllowlistEntry, Evidence, Flow
from c2hunter_analysis.policy_trace import build_policy_trace, peer_key, policy_coverage
from c2hunter_analysis.scoring import score_candidates

from .observation_publication import publish_inline_observations
from .schemas import AnalysisJobCreate, FlowRecord


class JobState(StrEnum):
    CREATED = "CREATED"
    WAITING_FOR_SENSOR = "WAITING_FOR_SENSOR"
    CAPTURING = "CAPTURING"
    UPLOADING = "UPLOADING"
    INGESTING = "INGESTING"
    ANALYZING = "ANALYZING"
    COMPLETED = "COMPLETED"
    PARTIALLY_COMPLETED = "PARTIALLY_COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


TERMINAL = {JobState.COMPLETED, JobState.PARTIALLY_COMPLETED, JobState.FAILED, JobState.CANCELLED}


_DETECTOR_REGISTRY = DetectorRegistryCache(DEFAULT_DETECTORS)


def summarize_job_traffic(
    records: Sequence[Mapping[str, Any]], parameters: Mapping[str, Any], candidate_ips: set[str]
) -> dict[str, dict[str, Any]]:
    selected = select_target_records(records, parameters)
    if parameters.get("c2_policy_version") != "service-v1":
        return summarize_candidate_traffic(selected, candidate_ips)
    # Only selected peers need an index. Never project or rewrite the retained dataset.
    aliases = {peer_key(ip): ip for ip in candidate_ips if ":" in ip}
    return summarize_candidate_traffic(selected, candidate_ips, aliases=aliases)


def _traffic_ip(value: Any, aliases: dict[str, str] | None) -> str | None:
    if not isinstance(value, str):
        return None
    if aliases and ":" in value:
        try:
            return aliases.get(peer_key(value))
        except ValueError:
            return None
    return value


def _traffic_groups(
    records: Sequence[Mapping[str, Any]],
    candidate_ips: set[str],
    aliases: dict[str, str] | None,
) -> dict[str, list[Mapping[str, Any]]]:
    grouped: dict[str, list[Mapping[str, Any]]] = {candidate: [] for candidate in candidate_ips}
    for record in records:
        endpoints = {record.get("source_ip"), record.get("destination_ip")}
        if aliases:
            endpoints = {_traffic_ip(ip, aliases) for ip in endpoints}
        for address in endpoints & candidate_ips:
            grouped[str(address)].append(record)
    return grouped


def summarize_candidate_traffic(
    records: Sequence[Mapping[str, Any]],
    candidate_ips: set[str],
    *,
    aliases: dict[str, str] | None = None,
) -> dict[str, dict[str, Any]]:
    if not candidate_ips:
        return {}
    grouped = _traffic_groups(records, candidate_ips, aliases)
    result: dict[str, dict[str, Any]] = {}
    for candidate_ip, matched in grouped.items():
        timestamped: list[tuple[datetime, Mapping[str, Any]]] = []
        for record in matched:
            raw_timestamp = record.get("timestamp")
            try:
                timestamp = (
                    raw_timestamp
                    if isinstance(raw_timestamp, datetime)
                    else datetime.fromisoformat(str(raw_timestamp))
                )
            except (TypeError, ValueError):
                continue
            timestamped.append((timestamp, record))
        timestamped.sort(key=lambda item: item[0])

        buckets: list[dict[str, Any]] = []
        if timestamped:
            first, last = timestamped[0][0], timestamped[-1][0]
            span_seconds = max(0.0, (last - first).total_seconds())
            bucket_count = 1 if span_seconds == 0 else min(24, len(timestamped))
            bucket_width = max(1.0, span_seconds / bucket_count)
            aggregate: dict[int, dict[str, int]] = {}
            for timestamp, record in timestamped:
                index = min(
                    bucket_count - 1,
                    int((timestamp - first).total_seconds() / bucket_width),
                )
                bucket = aggregate.setdefault(index, {"packets": 0, "bytes": 0, "flows": 0})
                bucket["packets"] += int(record.get("packet_count", 1) or 0)
                bucket["bytes"] += int(record.get("total_bytes", 0) or 0)
                bucket["flows"] += 1
            buckets = [
                {
                    "start": (first + timedelta(seconds=index * bucket_width)).isoformat(),
                    **aggregate[index],
                }
                for index in sorted(aggregate)
            ]

        ports: set[int] = set()
        for record in matched:
            raw_port = (
                record.get("destination_port")
                if _traffic_ip(record.get("destination_ip"), aliases) == candidate_ip
                else record.get("source_port")
            )
            if isinstance(raw_port, int) and not isinstance(raw_port, bool):
                ports.add(raw_port)
        result[candidate_ip] = {
            "protocols": sorted(
                {str(record["protocol"]).upper() for record in matched if record.get("protocol")}
            ),
            "ports": sorted(ports),
            "domains": sorted(
                {str(record["domain"]) for record in matched if record.get("domain")}
            ),
            "related_attack_targets": sorted(
                {
                    str(record["attack_target_ip"])
                    for record in matched
                    if record.get("attack_target_ip")
                }
            ),
            "flow_count": len(matched),
            "packet_count": sum(int(record.get("packet_count", 1) or 0) for record in matched),
            "byte_count": sum(int(record.get("total_bytes", 0) or 0) for record in matched),
            "traffic_buckets": buckets,
            "traffic_series": [bucket["packets"] for bucket in buckets],
        }
    return result


class StateMachine:
    transitions: dict[JobState, set[JobState]] = {
        JobState.CREATED: {JobState.WAITING_FOR_SENSOR, JobState.FAILED, JobState.CANCELLED},
        JobState.WAITING_FOR_SENSOR: {JobState.CAPTURING, JobState.FAILED, JobState.CANCELLED},
        JobState.CAPTURING: {JobState.UPLOADING, JobState.FAILED, JobState.CANCELLED},
        JobState.UPLOADING: {JobState.INGESTING, JobState.FAILED, JobState.CANCELLED},
        JobState.INGESTING: {JobState.ANALYZING, JobState.FAILED, JobState.CANCELLED},
        JobState.ANALYZING: {
            JobState.COMPLETED,
            JobState.PARTIALLY_COMPLETED,
            JobState.FAILED,
            JobState.CANCELLED,
        },
        JobState.COMPLETED: set(),
        JobState.PARTIALLY_COMPLETED: set(),
        JobState.FAILED: set(),
        JobState.CANCELLED: set(),
    }

    def validate(self, current: JobState, target: JobState) -> None:
        if target not in self.transitions[current]:
            raise ValueError(f"invalid job transition: {current} -> {target}")

    def transition(self, job: dict[str, Any], target: JobState, reason: str) -> None:
        current = JobState(job["status"])
        self.validate(current, target)
        occurred = datetime.now(UTC).isoformat()
        job["status"] = target.value
        job["transitions"].append(
            {
                "from_status": current.value,
                "to_status": target.value,
                "occurred_at": occurred,
                "reason": reason,
            }
        )
        job["updated_at"] = occurred
        if target in TERMINAL:
            job["completed_at"] = occurred


def _sanitize_flow(f: FlowRecord) -> dict[str, Any]:
    exclude = {"raw_packet_hex", "payload_sample_hex"}
    return {k: v for k, v in f.model_dump(mode="json").items() if k not in exclude or v is not None}


def build_job(
    payload: AnalysisJobCreate, *, parent_job_id: str | None = None, dataset_id: str | None = None
) -> dict[str, Any]:
    now = datetime.now(UTC).isoformat()
    job_id = str(uuid.uuid4())
    return {
        "id": job_id,
        "dataset_id": dataset_id or str(uuid.uuid4()),
        "parent_job_id": parent_job_id,
        "name": payload.name,
        "description": "",
        "idempotency_key": payload.idempotency_key,
        "mode": payload.mode,
        "source_type": "PCAP_UPLOAD" if payload.mode == "PCAP_UPLOAD" else "SENSOR_CAPTURE",
        "status": JobState.CREATED.value,
        "sensor_ids": payload.sensor_ids,
        "start_time": payload.start_time.isoformat(),
        "end_time": payload.end_time.isoformat(),
        "capture": payload.capture.model_dump(mode="json"),
        "analysis": payload.analysis.model_dump(mode="json"),
        "internal_networks": payload.internal_networks,
        "flow_records": [_sanitize_flow(item) for item in payload.flow_records],
        "created_at": now,
        "updated_at": now,
        "completed_at": None,
        "packet_count": sum(item.packet_count for item in payload.flow_records),
        "flow_count": len(payload.flow_records),
        "candidate_count": 0,
        "transitions": [
            {
                "from_status": None,
                "to_status": "CREATED",
                "occurred_at": now,
                "reason": "analysis requested",
            }
        ],
    }


def _ignore_evaluation_stage(stage: str, value: Any) -> None:
    """Default observer preserves existing callers without retaining trace data."""


def _entries(allowlist: list[dict[str, Any]] | None) -> list[AllowlistEntry]:
    return [AllowlistEntry.from_mapping(stored) for stored in allowlist or []]


def evaluate_candidates(
    job: dict[str, Any],
    allowlist: list[dict[str, Any]] | None = None,
    *,
    observe: Callable[[str, Any], None] = _ignore_evaluation_stage,
    observe_support: Callable[[Evidence, tuple[Flow, ...]], None] | None = None,
) -> list[Any]:
    instant = policy_instant(job)
    flows = normalize_flows(
        job["flow_records"],
        require_timestamp=True,
        parse_timestamp=datetime.fromisoformat,
        service_v1=instant is not None,
    )
    parameters = dict(job["analysis"])
    parameters["payload_signatures"] = list(job.get("payload_signatures", ()))
    entries = _entries(allowlist)
    context = build_context(
        dataset_id=job["dataset_id"],
        start=datetime.fromisoformat(job["start_time"]),
        end=datetime.fromisoformat(job["end_time"]),
        flows=flows,
        selected_sensors=tuple(job["sensor_ids"]),
        internal_cidrs=tuple(job["internal_networks"]),
        parameters=parameters,
        allowlist=entries,
        now=instant or datetime.now(UTC),
    )
    parameters = context.parameters
    configured_directory = os.getenv("C2HUNTER_CUSTOM_DETECTORS_DIR")
    detector_directory = normalize_custom_detector_directory(configured_directory)
    observe("CONTEXT", context)
    if instant is not None:
        evidence, scored, warnings = service_scores(
            context,
            lambda: run_detectors(context, detectors=_DETECTOR_REGISTRY.get(detector_directory)),
            entries,
            instant,
            int(job["analysis"]["periodicity_min_samples"]),
            observe_support=observe_support,
        )
        observe("POST_DETECTOR_GATE", evidence)
        observe("SCORED", scored)
        observe("POLICY_WARNINGS", warnings)
        return scored
    evidence = run_detectors(context, detectors=_DETECTOR_REGISTRY.get(detector_directory))
    observe("POST_DETECTOR_GATE", evidence)
    scored = score_candidates(
        evidence,
        allowlist=entries,
        now=instant,
        minimum_samples=int(job["analysis"]["periodicity_min_samples"]),
        traffic_profiles=context.candidate_traffic_profiles(),
        **scoring_options(parameters),
    )
    observe("SCORED", scored)
    return scored


def _select_for_publication(
    job: dict[str, Any], allowlist: list[dict[str, Any]] | None, limit: int
) -> list[Any]:
    stages: dict[str, Any] = {}
    service = job["analysis"].get("c2_policy_version") == "service-v1"
    if service:
        saved = job.get("allowlist", [])
        if allowlist is not None and allowlist != saved:
            raise ValueError("C2 allowlist differs from saved policy")
        scored = evaluate_candidates(job, saved, observe=stages.__setitem__)
    else:
        scored = evaluate_candidates(job, allowlist)
    minimum_score = int(job["analysis"]["minimum_candidate_score"])
    retained, selection = select_scored_candidates(scored, minimum_score, limit)
    if service:
        trace = build_policy_trace(
            job, stages["POST_DETECTOR_GATE"], scored, retained, stages["POLICY_WARNINGS"]
        )
        stages.clear()
        job.update(c2_policy_trace=trace, c2_policy_coverage=policy_coverage(trace))
    job["candidate_selection"] = selection
    return retained


def calculate(
    job: dict[str, Any], allowlist: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    retained = _select_for_publication(job, allowlist, candidate_limit(job["analysis"]))
    publish_inline_observations(job)
    traffic = summarize_job_traffic(
        job["flow_records"], job["analysis"], {candidate.candidate_ip for candidate in retained}
    )
    result: list[dict[str, Any]] = []
    for candidate in retained:
        serialized = asdict(candidate)
        serialized["id"] = str(uuid.uuid4())
        serialized.update(traffic.get(candidate.candidate_ip, {}))
        result.append(serialized)
    return result
