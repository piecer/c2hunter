"""Offline production-path baseline and miss ledger; no TI, model or service I/O."""

from __future__ import annotations

import os
from collections import Counter
from copy import deepcopy
from dataclasses import asdict
from typing import Any

from c2hunter_analysis.domain import Candidate, Evidence
from c2hunter_analysis.scoring import OPERATIONAL_EVIDENCE_TYPES

from . import jobs
from .ai_analysis import _shadow_candidate_selection
from .c2_evaluation_manifest import Episode, EvaluationCase, EvaluationManifest, canonical_digest
from .c2_evaluation_matching import (
    Credit,
    EpisodeLinks,
    episode_observations,
    exclusive_evidence,
    retained_credit,
    verified_pool,
)
from .c2_evaluation_publication import replay_publication
from .c2_evaluation_review import (
    Priority,
    benign_controls,
    bind_review,
    compare_review,
    review_effect,
    review_priorities,
)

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


def _c2_peers(candidates: list[Candidate]) -> set[str]:
    return {c.candidate_ip for c in candidates if c.candidate_kind == "C2"}


def _gate_c2_peers(evidence: list[Evidence]) -> set[str]:
    return {
        item.candidate_ip
        for item in evidence
        if item.type not in OPERATIONAL_EVIDENCE_TYPES and item.contribution > 0
    }


def _without_allowlist(case: EvaluationCase, job: dict[str, Any]) -> tuple[Credit, set[str]]:
    counterfactual = EpisodeLinks(case)
    raw = jobs.evaluate_candidates(deepcopy(job), observe_support=counterfactual.observe)
    return counterfactual.candidates(raw), _c2_peers(raw)


def analyze_case(case: EvaluationCase, ai_limit: int, local_publication: bool) -> dict[str, Any]:
    job = case.job.detector_input()
    job["id"] = case.case_id
    original = canonical_digest(job)
    raw_credit, raw_peers = _without_allowlist(case, job)
    trace: dict[str, Any] = {}
    links = EpisodeLinks(case)
    native = jobs.evaluate_candidates(
        deepcopy(job), job["allowlist"], observe=trace.__setitem__, observe_support=links.observe
    )
    scored_peers = _c2_peers(native)
    scored_credit = links.candidates(native)
    scored = [asdict(candidate) for candidate in native]
    scoped = trace["CONTEXT"].scoped_flows()
    eligible_keys = {flow_scope_identity(row) for row in scoped}
    selected = jobs.calculate(job, job["allowlist"])
    pool = verified_pool(case, native, selected, job["candidate_selection"])
    ranks = {c.candidate_ip: i for i, c in enumerate(pool, 1)}
    priorities = review_priorities(
        pool,
        scoped,
        trace["CONTEXT"],
        trace["POST_DETECTOR_GATE"],
        trace.get("POLICY_WARNINGS", set()),
    )
    comparison = compare_review(pool, priorities, case.job.analysis.max_candidates, ai_limit)
    publication = publish_case(job, selected, local_publication)
    ai_input = publication["candidates"] if local_publication else selected
    ai_selected, inventory, summary = _shadow_candidate_selection(job, ai_input, ai_limit)
    ai_peers = {candidate["candidate_ip"] for candidate in ai_selected}
    selected_credit = retained_credit(case, scored_credit, scored, selected)
    matches = raw_credit, scored_credit, selected_credit
    # Policy filtering can restore a signal without establishing an episode owner.
    c2_peers = raw_peers | scored_peers | _gate_c2_peers(trace["POST_DETECTOR_GATE"])
    ledger = [
        episode_result(case, episode, c2_peers, scored, matches, ai_peers, eligible_keys)
        for episode in case.episodes
    ]
    bind_detector_credit(links, ledger, trace["POST_DETECTOR_GATE"], selected, ranks, scored_peers)
    _bind_context(ledger, priorities)
    bind_review(ledger, comparison)
    bind_publication_credit(case, ledger, publication, local_publication, selected, selected_credit)
    publication.pop("candidates")
    return {
        "case_id": case.case_id,
        "source_sha256": case.source_sha256,
        "effective_input_sha256": original,
        "configuration_sha256": canonical_digest(job["analysis"]),
        "selected_peers": [row["candidate_ip"] for row in selected],
        "candidate_selection": job["candidate_selection"],
        "policy_warnings": sorted(trace.get("POLICY_WARNINGS", ())),
        "publication": publication,
        "stage_trace": {
            "input_record_count": len(case.job.flow_records),
            "scoped_record_count": len(scoped),
            "post_detector_gate_evidence_count": len(trace["POST_DETECTOR_GATE"]),
            "scored_candidate_count": len(trace["SCORED"]),
            "selected_candidate_count": len(selected),
        },
        "shadow_selection": summary,
        "review_comparison": comparison,
        "shadow_selected_peers": sorted(ai_peers),
        "shadow_pool_peers": sorted({row["external_ip"] for row in inventory}),
        "miss_ledger": ledger,
        "unattributed_candidate_count": sum(
            not any(row["peer"] == candidate["candidate_ip"] and row["selected"] for row in ledger)
            for candidate in selected
        ),
    }


def _bind_context(ledger: list[dict[str, Any]], priorities: dict[str, Priority]) -> None:
    for row in ledger:
        profile = priorities.get(row["peer"]) if row["policy_scored_evidence"] else None
        row["review_context"] = profile.report() if profile else None


def bind_detector_credit(
    links: EpisodeLinks,
    ledger: list[dict[str, Any]],
    evidence: list[Any],
    selected: list[dict[str, Any]],
    ranks: dict[str, int],
    scored_peers: set[str],
) -> None:
    grouped: dict[str, list[Any]] = {}
    for item in evidence:
        grouped.setdefault(item.candidate_ip, []).append(item)
    matches = links.match(grouped.items())
    previous = exclusive_evidence(links.case, selected)
    for row in ledger:
        key = row["episode_id"]
        row["eligible_peer_rank"] = ranks.get(row["peer"])
        row["post_detector_gate_evidence"] = bool(matches[key])
        row["gate_detectors"] = sorted(set(matches[key].values()))
        row["legacy_match_selected"] = bool(previous[key])
        row["reason"] = _gate_reason(row, scored_peers)


def _gate_reason(row: dict[str, Any], scored_peers: set[str]) -> str:
    if row["post_detector_gate_evidence"] and row["reason"] in {
        "ATTRIBUTION_UNRESOLVED",
        "NO_C2_EVIDENCE",
    }:
        return "SERVICE_NOT_RETAINED" if row["peer"] in scored_peers else "GATED_NOT_SCORED"
    return str(row["reason"])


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
    selected: list[dict[str, Any]],
    selected_credit: Credit,
) -> None:
    verified = (
        publication["status"] == "COMPLETED"
        and publication.get("acknowledged") is True
        and publication.get("readback_verified") is True
    )
    matches = retained_credit(
        case, selected_credit, selected, publication["candidates"] if verified else [], stored=True
    )
    for row in ledger:
        _publication_result(row, matches, enabled)


def _publication_result(row: dict[str, Any], matches: Credit, enabled: bool) -> None:
    row["locally_published"] = bool(matches[row["episode_id"]]) if enabled else None
    if enabled and row["selected"] and not row["locally_published"]:
        # A discovery or stale readback for the same IP cannot give rule credit.
        row.update(ai_selected=False, ai_reason="PUBLICATION_UNVERIFIED")


def flow_scope_identity(row: Any) -> tuple[Any, ...]:
    # The production scope filters use these fields; no label enters admission.
    return row.sensor_id, row.timestamp, row.source_ip, row.destination_ip


def episode_result(
    case: EvaluationCase,
    episode: Episode,
    c2_peers: set[str],
    scored: list[dict[str, Any]],
    matches: tuple[Credit, Credit, Credit],
    ai_peers: set[str],
    eligible_keys: set[tuple[Any, ...]],
) -> dict[str, Any]:
    observations = episode_observations(case, episode)
    eligible = sum(flow_scope_identity(row) in eligible_keys for row in observations)
    raw_refs, scored_refs, selected_refs = (stage[episode.episode_id] for stage in matches)
    reason = miss_reason(
        case, episode, bool(observations), raw_refs, scored_refs, selected_refs, c2_peers, scored
    )
    if observations and not eligible:
        reason = "INPUT_FILTERED"
    return {
        "case_id": case.case_id,
        "episode_id": episode.episode_id,
        "peer": episode.peer,
        "label": episode.label,
        "control_group": episode.control_group,
        "observed": bool(observations),
        "observed_record_count": len(observations),
        "input_eligible_record_count": eligible,
        "without_allowlist_evidence": bool(raw_refs),
        "policy_scored_evidence": bool(scored_refs),
        "selected": bool(selected_refs),
        "evidence_refs": list(selected_refs),
        "without_allowlist_detectors": sorted(set(raw_refs.values())),
        "scored_detectors": sorted(set(scored_refs.values())),
        "selected_detectors": sorted(set(selected_refs.values())),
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
    raw_refs: dict[str, str],
    scored_refs: dict[str, str],
    selected_refs: dict[str, str],
    c2_peers: set[str],
    scored: list[dict[str, Any]],
) -> str:
    if not observed:
        return "NOT_OBSERVED"
    if selected_refs:
        return "SELECTED"
    if not scored_refs:
        if raw_refs:
            return "POLICY_CONTEXT_EFFECT"
        return "ATTRIBUTION_UNRESOLVED" if episode.peer in c2_peers else "NO_C2_EVIDENCE"
    candidate = next(row for row in scored if row["candidate_ip"] == episode.peer)
    if candidate["score"] < case.job.analysis.minimum_candidate_score:
        return "BELOW_THRESHOLD"
    return "CANDIDATE_LIMIT"


def _matcher_delta(rows: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "previous": sum(r["legacy_match_selected"] for r in rows),
        "current": sum(r["selected"] for r in rows),
        "gained": sum(r["selected"] and not r["legacy_match_selected"] for r in rows),
        "lost": sum(r["legacy_match_selected"] and not r["selected"] for r in rows),
    }


def _detector_episodes(positive: list[dict[str, Any]]) -> dict[str, Any]:
    # A detector can support an episode at several stages, but only once per stage.
    stages = ("gate", "without_allowlist", "scored", "selected")
    counts: dict[str, Counter[str]] = {}
    reasons: dict[str, Counter[str]] = {}
    for row in positive:
        touched = set()
        if row["legacy_match_selected"]:
            # Only this detector was attributable under the previous matcher.
            name = "single_host_composite_beacon"
            counts.setdefault(name, Counter())["previous_selected"] += 1
            touched.add(name)
        for stage in stages:
            for name in row[f"{stage}_detectors"]:
                counts.setdefault(name, Counter())[stage] += 1
                touched.add(name)
        for name in touched:
            if not row["selected"]:
                reasons.setdefault(name, Counter())[row["reason"]] += 1
    return {
        name: {
            **{stage: counts[name][stage] for stage in stages},
            "previous_selected": counts[name]["previous_selected"],
            "matcher_delta": counts[name]["selected"] - counts[name]["previous_selected"],
            "miss_reasons": dict(reasons.get(name, {})),
        }
        for name in sorted(counts)
    }


def _breakdown(ledger: list[dict[str, Any]], positive: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "confirmed_c2_miss_reasons": dict(
            Counter(r["reason"] for r in positive if not r["selected"])
        ),
        "detector_episodes": _detector_episodes(positive),
        "benign_controls": benign_controls(ledger),
        "matcher_delta": {
            label: _matcher_delta([row for row in ledger if row["label"] == label])
            for label in ("CONFIRMED_C2", "CONFIRMED_BENIGN", "UNKNOWN")
        },
    }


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
        **_breakdown(ledger, positive),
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
    metrics["review_effect"] = review_effect(cases, ledger)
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
            "LEGACY_ONLY_HOST_SCOPED_SINGLE_HOST_BEACON_1_5_0_ATTRIBUTABLE",
            "SERVICE_V1_REQUIRES_EXCLUSIVE_LINKED_BEACON_OR_PORT_EVIDENCE",
            "DISCOVERY_ONLY_EPISODES_UNRESOLVED",
            "REVIEW_COMPARISON_IS_RULE_ONLY_COUNTERFACTUAL_NOT_PUBLICATION",
            "CADENCE_ONLY_IS_NOT_A_BENIGN_VERDICT",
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
