from __future__ import annotations

import os
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any

from c2hunter_analysis.c2_input import build_context, normalize_flows, scoring_options
from c2hunter_analysis.c2_policy import policy_instant, service_scores
from c2hunter_analysis.candidate_selection import (
    candidate_limit,
    select_scored_candidates,
)
from c2hunter_analysis.custom import (
    DetectorRegistryCache,
    normalize_custom_detector_directory,
)
from c2hunter_analysis.detectors import DEFAULT_DETECTORS, run_detectors
from c2hunter_analysis.domain import AllowlistEntry, Flow
from c2hunter_analysis.policy_trace import build_policy_trace
from c2hunter_analysis.scoring import score_candidates


_DETECTOR_REGISTRY = DetectorRegistryCache(DEFAULT_DETECTORS)


def _observation_fields(flows: list[Flow]) -> dict[str, Any]:
    if not any(getattr(flow, "c2_observation", None) is not None for flow in flows):
        return {}
    from c2hunter_analysis.protocol_observations import summarize_observations

    summary = summarize_observations(flows)
    if summary is None:
        raise ValueError("missing C2 observation summary")
    return {"c2_observations": summary}


def execute_analysis(payload: dict[str, Any]) -> dict[str, Any]:
    instant = policy_instant(payload)
    module = payload.get("analysis", {}).get("module", "c2")
    if module == "network_anomaly":
        from c2hunter_analysis.network_coverage import analyze_network_job

        return {
            "candidates": [],
            "network_anomaly": analyze_network_job(payload),
        }
    if module == "ddos_attack":
        from c2hunter_analysis.ddos_job import analyze_ddos_job

        return analyze_ddos_job(payload)
    if module != "c2":
        raise ValueError(f"unsupported analysis module: {module}")
    return _execute_c2(payload, instant)


def _execute_c2(payload: dict[str, Any], instant: datetime | None) -> dict[str, Any]:
    limit = candidate_limit(payload.get("analysis", {}))
    flows = normalize_flows(
        payload.get("flow_records", []),
        require_timestamp=False,
        parse_timestamp=datetime.fromisoformat,
        service_v1=instant is not None,
    )
    # The detector context can be target-filtered; observations describe the
    # entire immutable dataset, independently of controller-supplied metadata.
    observations = _observation_fields(flows)

    analysis = dict(payload.get("analysis", {}))
    analysis["payload_signatures"] = list(payload.get("payload_signatures", ()))
    allowlist = [
        AllowlistEntry.from_mapping(stored) for stored in payload.get("allowlist", [])
    ]
    context = build_context(
        dataset_id=str(payload["dataset_id"]),
        start=datetime.fromisoformat(str(payload["start_time"])),
        end=datetime.fromisoformat(str(payload["end_time"])),
        flows=flows,
        selected_sensors=tuple(payload.get("sensor_ids", ())),
        internal_cidrs=tuple(payload.get("internal_networks", ())),
        parameters=analysis,
        allowlist=allowlist,
        now=instant or datetime.now(UTC),
    )
    analysis = context.parameters
    configured_directory = os.getenv("C2HUNTER_CUSTOM_DETECTORS_DIR")
    detector_directory = normalize_custom_detector_directory(configured_directory)
    detectors = _DETECTOR_REGISTRY.get(detector_directory)
    if instant is not None:
        evidence, candidates, warnings = service_scores(
            context,
            lambda: run_detectors(context, detectors=detectors),
            allowlist,
            instant,
            int(analysis.get("periodicity_min_samples", 1)),
        )
    else:
        evidence = run_detectors(context, detectors=detectors)
        candidates = score_candidates(
            evidence,
            allowlist=allowlist,
            now=instant,
            minimum_samples=int(analysis.get("periodicity_min_samples", 1)),
            traffic_profiles=context.candidate_traffic_profiles(),
            **scoring_options(analysis),
        )
    minimum_score = int(analysis.get("minimum_candidate_score", 0))
    selected, selection = select_scored_candidates(candidates, minimum_score, limit)
    if instant is not None:
        observations["c2_policy_trace"] = build_policy_trace(
            payload, evidence, candidates, selected, warnings
        )
    return {
        "candidates": [_json_value(asdict(candidate)) for candidate in selected],
        "candidate_selection": selection,
        **observations,
    }


def _json_value(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {key: _json_value(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_json_value(item) for item in value]
    return value
