from __future__ import annotations

from collections import defaultdict
from copy import deepcopy
from dataclasses import asdict
from typing import Any

from c2hunter_analysis.c2_input import normalize_target_ip
from c2hunter_analysis.domain import service_address
from c2hunter_analysis.scoring import (
    CAPS,
    MAX_DETECTOR_WEIGHT,
    is_payload_only,
    scoring_contributions,
)

from .flow_review import filter_flows
from .jobs import evaluate_candidates
from .policy_publication import actual_publication

_WEIGHT_STEPS = (1.25, 1.5, 1.75, 2.0)


def _review_flow(job: dict[str, Any], requested_flow_id: str) -> dict[str, Any]:
    selected = next(
        (item for item in filter_flows(job) if item["flow_id"] == requested_flow_id),
        None,
    )
    if selected is None:
        raise LookupError("FLOW_NOT_FOUND")
    if not selected.get("external_ip"):
        raise ValueError("EXTERNAL_ENDPOINT_UNAVAILABLE")
    return selected


def _scoring_address(job: dict[str, Any], literal: str) -> str:
    if job["analysis"].get("c2_policy_version") == "service-v1":
        return service_address(literal)
    return literal


def _rescore(
    job: dict[str, Any], candidate_ip: str, allowlist: list[dict[str, Any]] | None
) -> tuple[Any, bool, bool]:
    if job["analysis"].get("module", "c2") != "c2":
        return None, False, False
    policy = _candidate(evaluate_candidates(job, allowlist), candidate_ip)
    raw = _candidate(evaluate_candidates(job), candidate_ip)
    suppressed = policy is None and raw is not None and bool(allowlist)
    return policy or raw, policy is not None, suppressed


def _rescore_detail(
    candidate: Any, job: dict[str, Any]
) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]]]:
    if candidate is None:
        # Preserve the legacy numeric fields; rescore_candidate_present distinguishes zero.
        return 0, [], []
    return (
        int(candidate.score),
        _condition_breakdown(candidate, job),
        [asdict(item) for item in candidate.adjustments],
    )


def _publication_policy(job: dict[str, Any], saved: dict[str, Any]) -> dict[str, Any] | None:
    # Only a validated original selection carries its cap. Never borrow current settings.
    if saved["status"] == "UNKNOWN":
        return None
    policy = job["analysis"]
    minimum = policy.get("minimum_candidate_score")
    single = policy.get("single_host_detection_enabled")
    if type(minimum) is not int or not 0 <= minimum <= 100:
        return None
    if single is not None and type(single) is not bool:
        return None
    return {
        "version": policy.get("c2_policy_version", "legacy"),
        "minimum_candidate_score": minimum,
        "limit": job["candidate_selection"]["limit"],
        "single_host_detection_enabled": single,
        "target_ip": normalize_target_ip(policy.get("target_ip")),
    }


def build_detection_guidance(
    job: dict[str, Any],
    requested_flow_id: str,
    *,
    allowlist: list[dict[str, Any]] | None = None,
    retained_candidates: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Separate saved IP publication from an analyst-confirmed flow's counterfactual."""
    selected = _review_flow(job, requested_flow_id)
    candidate_ip = str(selected["external_ip"])
    saved = actual_publication(job, retained_candidates, candidate_ip)
    # Do not carry a private trace into rescores or copy it for every proposed weight.
    job = {key: value for key, value in job.items() if key != "c2_policy_trace"}
    scoring_ip = _scoring_address(job, candidate_ip)
    candidate, survives, suppressed_by_policy = _rescore(job, scoring_ip, allowlist)
    minimum_score = int(job["analysis"]["minimum_candidate_score"])
    current_score, conditions, adjustments = _rescore_detail(candidate, job)
    recommendations: list[dict[str, Any]] = []
    recommended_weights = {
        str(name): float(weight)
        for name, weight in dict(job["analysis"].get("detector_weights", {})).items()
    }

    if suppressed_by_policy:
        recommendations.append(
            {
                "kind": "POLICY_REVIEW",
                "risk": "HIGH",
                "projected_score": current_score,
                "score_gain": 0,
                "rationale": (
                    "탐지 근거는 생성됐지만 allowlist 또는 신뢰 인프라 정책이 "
                    "후보를 억제했습니다. 정책 범위를 먼저 검토해야 합니다."
                ),
                "risk_note": "정책 변경은 신뢰 인프라 전체의 후보 억제를 해제할 수 있습니다.",
            }
        )
    elif candidate is not None and current_score < minimum_score:
        weight_recommendations = _weight_recommendations(
            job,
            scoring_ip,
            candidate,
            minimum_score,
            allowlist or [],
        )
        recommendations.extend(weight_recommendations)
        if weight_recommendations:
            best = min(
                weight_recommendations,
                key=lambda item: (
                    float(item["recommended_value"]) - float(item["current_value"]),
                    -int(item["projected_score"]),
                ),
            )
            recommended_weights[str(best["detector"])] = float(best["recommended_value"])
        elif current_score > 0:
            recommendations.append(
                {
                    "kind": "MINIMUM_SCORE",
                    "risk": "HIGH",
                    "current_value": minimum_score,
                    "recommended_value": current_score,
                    "projected_score": current_score,
                    "score_gain": 0,
                    "rationale": (
                        "가중치 상한 내에서 기준 점수에 도달하지 못합니다. 최소 후보 "
                        "점수를 낮추면 점수 기준은 충족하지만 전체 후보와 오탐이 늘 수 있습니다."
                    ),
                    "risk_note": "모든 탐지기의 낮은 점수 후보가 함께 증가합니다.",
                }
            )
    elif candidate is None and job["analysis"].get("module", "c2") == "c2":
        recommendations.append(
            {
                "kind": (
                    "PAYLOAD_SIGNATURE"
                    if selected.get("payload_hash")
                    else "NEW_DETECTOR_CONDITION"
                ),
                "risk": "MEDIUM",
                "projected_score": 0,
                "score_gain": 0,
                "rationale": (
                    "현재 탐지 조건에서는 이 외부 IP에 대한 근거가 생성되지 않았습니다. "
                    "확인한 페이로드 서명으로 후속 분석을 보강하세요."
                    if selected.get("payload_hash")
                    else (
                        "현재 탐지 조건에서는 근거가 생성되지 않았습니다. 흐름 특성을 "
                        "반영한 새 탐지 조건이 필요합니다."
                    )
                ),
                "risk_note": "새 서명이나 조건은 별도 정상 데이터로 오탐 여부를 검증해야 합니다.",
            }
        )

    recommended_minimum = minimum_score
    minimum_recommendation = next(
        (item for item in recommendations if item["kind"] == "MINIMUM_SCORE"), None
    )
    if minimum_recommendation is not None:
        recommended_minimum = int(minimum_recommendation["recommended_value"])

    return {
        "flow_id": requested_flow_id,
        "candidate_ip": candidate_ip,
        "actual_publication": saved,
        "publication_policy": _publication_policy(job, saved),
        "initially_detected_basis": "COUNTERFACTUAL_SCORE_THRESHOLD",
        "recommendations_basis": "COUNTERFACTUAL_RESCORING",
        "suppressed_by_policy_basis": "COUNTERFACTUAL_RESCORING",
        "rescore_candidate_present": candidate is not None,
        "initially_detected": survives and current_score >= minimum_score,
        "suppressed_by_policy": suppressed_by_policy,
        "current_score": current_score,
        "minimum_candidate_score": minimum_score,
        "score_gap": max(0, minimum_score - current_score),
        "conditions": conditions,
        "adjustments": adjustments,
        "recommendations": recommendations,
        "recommended_reanalysis": {
            "minimum_candidate_score": recommended_minimum,
            "detector_weights": recommended_weights,
        },
        "warnings": [
            "실제 게시는 IP 단위이며 이 Flow나 서비스의 C2 탐지 여부를 뜻하지 않습니다.",
            "반사실 점수 기준 충족은 상위 후보 제한이나 통신 상태를 반영한 게시 결과가 아닙니다.",
            (
                "추천 점수는 동일 데이터셋의 반사실 재평가 결과이며 미래 트래픽의 "
                "탐지율을 보장하지 않습니다."
            ),
            "가중치 또는 최소 점수 변경 전 정상 트래픽 데이터셋으로 오탐 증가를 비교해야 합니다.",
        ],
    }


def _weight_recommendations(
    job: dict[str, Any],
    candidate_ip: str,
    candidate: Any,
    minimum_score: int,
    allowlist: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    weights = {
        str(name): float(weight)
        for name, weight in dict(job["analysis"].get("detector_weights", {})).items()
    }
    recommendations: list[dict[str, Any]] = []
    for detector in sorted({item.detector for item in candidate.evidence}):
        current = float(weights.get(detector, 1.0))
        for proposed in _WEIGHT_STEPS:
            if proposed <= current:
                continue
            simulated = deepcopy(job)
            simulated_weights = dict(weights)
            simulated_weights[detector] = proposed
            simulated["analysis"] = {**simulated["analysis"], "detector_weights": simulated_weights}
            projected = _candidate(evaluate_candidates(simulated, allowlist), candidate_ip)
            projected_score = int(projected.score) if projected is not None else 0
            if projected_score < minimum_score:
                continue
            recommendations.append(
                {
                    "kind": "DETECTOR_WEIGHT",
                    "risk": "MEDIUM" if proposed <= 1.5 else "HIGH",
                    "detector": detector,
                    "current_value": current,
                    "recommended_value": proposed,
                    "projected_score": projected_score,
                    "score_gain": projected_score - int(candidate.score),
                    "rationale": (
                        f"{detector} 가중치를 {proposed:g}배로 적용하면 동일 데이터셋에서 "
                        f"기준 점수 {minimum_score}에 도달합니다."
                    ),
                    "risk_note": "같은 탐지 조건을 만족하는 정상 통신 점수도 함께 증가합니다.",
                }
            )
            break
    return recommendations


def _candidate(candidates: list[Any], candidate_ip: str) -> Any | None:
    return next((item for item in candidates if item.candidate_ip == candidate_ip), None)


def _display_credits(credits: list[tuple[Any, float]]) -> list[tuple[Any, float]]:
    """Spread shared credit across registrations for display, never for admission."""
    weak = [(item, points) for item, points in credits if is_payload_only(item)]
    if len(weak) < 2:
        return credits
    total = sum(points for _, points in weak)
    raw = sum(max(0, item.contribution) for item, _ in weak)
    if not raw:
        return credits
    return [
        (item, total * max(0, item.contribution) / raw if is_payload_only(item) else points)
        for item, points in credits
    ]


def _condition_breakdown(candidate: Any, job: dict[str, Any]) -> list[dict[str, Any]]:
    """Allocate each capped evidence-type score proportionally across its evidence."""
    weights = {
        str(name): float(weight)
        for name, weight in dict(job["analysis"].get("detector_weights", {})).items()
    }
    by_type: dict[str, list[Any]] = defaultdict(list)
    for item in candidate.evidence:
        by_type[item.type].append(item)

    applied_by_item: dict[int, float] = {}
    for evidence_type, evidence_items in by_type.items():
        credits = list(scoring_contributions(evidence_items))
        total = sum(points for _, points in credits)
        if not total:
            continue
        baseline = min(CAPS.get(evidence_type, 0), total)
        weighted_total = sum(
            points * max(0.0, min(MAX_DETECTOR_WEIGHT, weights.get(item.detector, 1.0)))
            for item, points in credits
        )
        weighted_type_score = min(
            CAPS.get(evidence_type, 0) * MAX_DETECTOR_WEIGHT,
            baseline * weighted_total / total,
        )
        for item, points in _display_credits(credits):
            applied_by_item[id(item)] = weighted_type_score * points / total

    return [
        {
            "evidence_type": item.type,
            "detector": item.detector,
            "description": item.description,
            "raw_score": item.raw_score,
            "contribution": item.contribution,
            "current_weight": weights.get(item.detector, 1.0),
            "weighted_contribution": round(applied_by_item.get(id(item), 0.0), 2),
            "metrics": dict(item.metrics),
        }
        for item in candidate.evidence
    ]
