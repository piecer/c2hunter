"""Offline production-path baseline and miss ledger; no TI, model or service I/O."""

from __future__ import annotations

import os
from copy import deepcopy
from dataclasses import asdict
from typing import Any

from . import jobs
from .ai_analysis import _shadow_candidate_selection
from .c2_evaluation_manifest import Episode, EvaluationCase, EvaluationManifest, canonical_digest
from .c2_evaluation_matching import episode_observations, exclusive_evidence
from .c2_evaluation_publication import replay_publication

ACCEPTANCE_POLICY = {
    "version": "c2-recall-policy-v1",
    "relative_fn_reduction_min": 0.20,
    "precision_min": 0.90,
    "fp_per_100_host_days_max": "BASELINE",
    "recall_delta_95ci_lower_bound": "STRICTLY_POSITIVE",
    "p95_runtime_increase_max": 0.20,
    "peak_rss_increase_max": 0.20,
    "preserve_existing_true_positives": True,
    "matched_data_candidate_and_review_budgets": True,
}


def fraction(numerator: int, denominator: int) -> dict[str, int | float | None]:
    return {
        "numerator": numerator,
        "denominator": denominator,
        "value": numerator / denominator if denominator else None,
    }


def analyze_case(case: EvaluationCase, ai_limit: int, local_publication: bool) -> dict[str, Any]:
    job = case.job.detector_input()
    job["id"] = case.case_id
    original = canonical_digest(job)
    raw = [asdict(candidate) for candidate in jobs.evaluate_candidates(deepcopy(job))]
    trace: dict[str, Any] = {}
    scored = [
        asdict(candidate)
        for candidate in jobs.evaluate_candidates(
            deepcopy(job), job["allowlist"], observe=trace.__setitem__
        )
    ]
    scoped = trace["CONTEXT"].scoped_flows()
    eligible_keys = {flow_scope_identity(row) for row in scoped}
    selected = jobs.calculate(job, job["allowlist"])
    publication = publish_case(job, selected, local_publication)
    ai_input = publication["candidates"] if local_publication else selected
    ai_selected, inventory, summary = _shadow_candidate_selection(job, ai_input, ai_limit)
    ai_peers = {candidate["candidate_ip"] for candidate in ai_selected}
    matches = tuple(exclusive_evidence(case, rows) for rows in (raw, scored, selected))
    ledger = [
        episode_result(case, episode, raw, scored, matches, ai_peers, eligible_keys)
        for episode in case.episodes
    ]
    bind_detector_credit(case, ledger, trace["POST_DETECTOR_GATE"])
    bind_publication_credit(case, ledger, publication, local_publication)
    publication.pop("candidates")
    return {
        "case_id": case.case_id,
        "source_sha256": case.source_sha256,
        "effective_input_sha256": original,
        "configuration_sha256": canonical_digest(job["analysis"]),
        "selected_peers": [row["candidate_ip"] for row in selected],
        "candidate_selection": job["candidate_selection"],
        "publication": publication,
        "stage_trace": {
            "input_record_count": len(case.job.flow_records),
            "scoped_record_count": len(scoped),
            "post_detector_gate_evidence_count": len(trace["POST_DETECTOR_GATE"]),
            "scored_candidate_count": len(trace["SCORED"]),
            "selected_candidate_count": len(selected),
        },
        "shadow_selection": summary,
        "shadow_selected_peers": sorted(ai_peers),
        "shadow_pool_peers": sorted({row["external_ip"] for row in inventory}),
        "miss_ledger": ledger,
        "unattributed_candidate_count": sum(
            not any(row["peer"] == candidate["candidate_ip"] and row["selected"] for row in ledger)
            for candidate in selected
        ),
    }


def bind_detector_credit(
    case: EvaluationCase, ledger: list[dict[str, Any]], evidence: list[Any]
) -> None:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in evidence:
        grouped.setdefault(item.candidate_ip, []).append(asdict(item))
    candidates = [{"candidate_ip": peer, "evidence": rows} for peer, rows in grouped.items()]
    matches = exclusive_evidence(case, candidates)
    for row in ledger:
        row["post_detector_gate_evidence"] = bool(matches[row["episode_id"]])


def publish_case(
    job: dict[str, Any], selected: list[dict[str, Any]], enabled: bool
) -> dict[str, Any]:
    if not enabled:
        return {"status": "NOT_EXECUTED", "candidates": []}
    return replay_publication(job, _selection_result(job, selected))


def _selection_result(job: dict[str, Any], selected: list[dict[str, Any]]) -> dict[str, Any]:
    result = {"candidates": selected, "candidate_selection": job["candidate_selection"]}
    if "c2_policy_trace" in job:
        result["c2_policy_trace"] = job["c2_policy_trace"]
    return result


def bind_publication_credit(
    case: EvaluationCase,
    ledger: list[dict[str, Any]],
    publication: dict[str, Any],
    enabled: bool,
) -> None:
    verified = (
        publication["status"] == "COMPLETED"
        and publication.get("acknowledged") is True
        and publication.get("readback_verified") is True
    )
    matches = exclusive_evidence(case, publication["candidates"] if verified else [])
    for row in ledger:
        row["locally_published"] = bool(matches[row["episode_id"]]) if enabled else None


def flow_scope_identity(row: Any) -> tuple[Any, ...]:
    # The production scope filters use these fields; no label enters admission.
    return row.sensor_id, row.timestamp, row.source_ip, row.destination_ip


def episode_result(
    case: EvaluationCase,
    episode: Episode,
    raw: list[dict[str, Any]],
    scored: list[dict[str, Any]],
    matches: tuple[dict[str, list[str]], ...],
    ai_peers: set[str],
    eligible_keys: set[tuple[Any, ...]],
) -> dict[str, Any]:
    observations = episode_observations(case, episode)
    eligible = sum(flow_scope_identity(row) in eligible_keys for row in observations)
    raw_refs, scored_refs, selected_refs = (stage[episode.episode_id] for stage in matches)
    reason = miss_reason(
        case, episode, bool(observations), raw_refs, scored_refs, selected_refs, raw, scored
    )
    if observations and not eligible:
        reason = "INPUT_FILTERED"
    return {
        "case_id": case.case_id,
        "episode_id": episode.episode_id,
        "peer": episode.peer,
        "label": episode.label,
        "observed": bool(observations),
        "observed_record_count": len(observations),
        "input_eligible_record_count": eligible,
        "without_allowlist_evidence": bool(raw_refs),
        "policy_scored_evidence": bool(scored_refs),
        "selected": bool(selected_refs),
        "evidence_refs": selected_refs,
        "ai_selected": bool(selected_refs) and episode.peer in ai_peers,
        "reason": reason,
        "ai_reason": "NOT_EXECUTED"
        if not selected_refs
        else ("SELECTED_NO_MODEL_CALL" if episode.peer in ai_peers else "AI_BUDGET"),
    }


def miss_reason(
    case: EvaluationCase,
    episode: Episode,
    observed: bool,
    raw_refs: list[str],
    scored_refs: list[str],
    selected_refs: list[str],
    raw: list[dict[str, Any]],
    scored: list[dict[str, Any]],
) -> str:
    if not observed:
        return "NOT_OBSERVED"
    if selected_refs:
        return "SELECTED"
    if not raw_refs:
        return (
            "ATTRIBUTION_UNRESOLVED"
            if any(row["candidate_ip"] == episode.peer for row in raw)
            else "NO_C2_EVIDENCE"
        )
    if not scored_refs:
        return "POLICY_CONTEXT_EFFECT"
    candidate = next(row for row in scored if row["candidate_ip"] == episode.peer)
    if candidate["score"] < case.job.analysis.minimum_candidate_score:
        return "BELOW_THRESHOLD"
    return "CANDIDATE_LIMIT"


def summarize(ledger: list[dict[str, Any]]) -> dict[str, Any]:
    positive = [row for row in ledger if row["label"] == "CONFIRMED_C2"]
    tp = sum(row["selected"] for row in positive)
    fp = sum(row["selected"] for row in ledger if row["label"] == "CONFIRMED_BENIGN")
    observed = sum(row["observed"] for row in positive)
    return {
        "candidate_recall": fraction(tp, len(positive)),
        "observation_conditional_recall": fraction(tp, observed),
        "post_detector_gate_episode_recall": fraction(
            sum(row["post_detector_gate_evidence"] for row in positive), len(positive)
        ),
        "without_allowlist_evidence_recall": fraction(
            sum(row["without_allowlist_evidence"] for row in positive), len(positive)
        ),
        "policy_scored_evidence_recall": fraction(
            sum(row["policy_scored_evidence"] for row in positive), len(positive)
        ),
        "ai_rule_supported_episode_recall": fraction(
            sum(row["ai_selected"] for row in positive), len(positive)
        ),
        "episode_precision": fraction(tp, tp + fp),
        "true_positive_episodes": tp,
        "false_positive_episodes": fp,
        "false_negative_episodes": len(positive) - tp,
        "fp_per_100_host_days": None,
        "final_verdict_recall": None,
    }


def validate_run_arguments(split: str, ai_limit: int, local_publication: bool) -> None:
    if split == "FINAL_HOLDOUT":
        raise ValueError("final holdout is locked; this development evaluator cannot open it")
    if split not in {"DEVELOPMENT", "CALIBRATION", "VALIDATION"}:
        raise ValueError("invalid development split")
    if type(ai_limit) is not int or not 1 <= ai_limit <= 5:
        raise ValueError("ai_limit must be an integer from 1 to 5")
    if type(local_publication) is not bool:
        raise ValueError("local_publication must be boolean")
    if os.environ.get("C2HUNTER_CUSTOM_DETECTORS_DIR"):
        raise ValueError("custom detector replay requires a separate pinned evaluator")


def evaluate_manifest(
    manifest: EvaluationManifest,
    *,
    split: str,
    ai_limit: int,
    local_publication: bool = False,
    arm_id: str | None = None,
) -> dict[str, Any]:
    validate_run_arguments(split, ai_limit, local_publication)
    comparison = manifest.experiment.validate_cases(manifest.cases)
    binding = manifest.experiment.validate_runtime(
        arm_id=manifest.experiment.arm_id if arm_id is None else arm_id,
        ai_limit=ai_limit,
        local_publication=local_publication,
        acceptance_policy=ACCEPTANCE_POLICY,
    )
    cases = [
        analyze_case(case, ai_limit, local_publication)
        for case in manifest.cases
        if case.split == split
    ]
    if not cases:
        raise ValueError("requested split has no cases")
    ledger = [row for case in cases for row in case.pop("miss_ledger")]
    metrics = summarize(ledger)
    metrics["auxiliary_ip_selection_recall"] = ip_recall(manifest, split, cases)
    positive = [row for row in ledger if row["label"] == "CONFIRMED_C2"]
    metrics["local_publication_episode_recall"] = (
        fraction(sum(row["locally_published"] for row in positive), len(positive))
        if local_publication
        else None
    )
    return {
        "schema_version": "c2-evaluation-report-v1",
        "corpus_id": manifest.corpus_id,
        "provenance": manifest.provenance,
        "manifest_sha256": canonical_digest(manifest.model_dump(mode="json")),
        "experiment": manifest.experiment.model_dump(mode="json"),
        "comparison": comparison,
        "runtime": binding["runtime"],
        "runtime_binding": binding,
        "split": split,
        "ai_limit": ai_limit,
        "model_calls": 0,
        "operational_effectiveness_verified": False,
        "publication_status": "LOCAL_SQLITE_REPLAY" if local_publication else "NOT_EXECUTED",
        "acceptance_policy": dict(ACCEPTANCE_POLICY),
        "metrics": metrics,
        "cases": cases,
        "miss_ledger": ledger,
        "unknown_episode_count": sum(row["label"] == "UNKNOWN" for row in ledger),
        "limitations": [
            "OFFLINE_NOT_LIVE_CAPTURE_OR_PUBLICATION",
            "HOST_EPOCH_MANIFEST_ASSERTED",
            "ATTRIBUTION_REQUIRES_SINGLE_SERVICE_FULL_EVIDENCE_WINDOW",
            "ONLY_HOST_SCOPED_SINGLE_HOST_BEACON_1_5_0_ATTRIBUTABLE",
            "DOMAIN_EPISODES_AND_DISCOVERY_ONLY_EPISODES_UNRESOLVED",
            "WITHOUT_ALLOWLIST_IS_COUNTERFACTUAL_NOT_PRE_FILTER_TRACE",
            "MODEL_VERDICTS_AND_HISTORICAL_BASELINE_NOT_EXECUTED",
            "HOST_DAY_EXPOSURE_AND_CONFIDENCE_INTERVALS_NOT_MEASURED",
            "UNASSIGNED_CANDIDATES_ARE_NOT_BENIGN",
        ],
    }


def ip_recall(
    manifest: EvaluationManifest, split: str, cases: list[dict[str, Any]]
) -> dict[str, int | float | None]:
    truth = {
        (case.case_id, episode.peer)
        for case in manifest.cases
        if case.split == split
        for episode in case.episodes
        if episode.label == "CONFIRMED_C2"
    }
    selected = {(case["case_id"], peer) for case in cases for peer in case["selected_peers"]}
    return fraction(len(truth & selected), len(truth))
