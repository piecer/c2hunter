"""Production-path evaluation, not a replacement detector or a live-capture test."""

from copy import deepcopy
from typing import Any

import pytest
from test_c2_evaluation_manifest import declare_experiment, encode, manifest_data, refresh_digest


def test_runs_real_pipeline_and_counts_one_episode_once() -> None:
    from c2hunter_controller.c2_evaluation import evaluate_manifest
    from c2hunter_controller.c2_evaluation_manifest import load_manifest
    from c2hunter_controller.jobs import calculate

    data = manifest_data()
    manifest = load_manifest(encode(data))
    before = deepcopy(data)
    report = evaluate_manifest(manifest, split="VALIDATION", ai_limit=1)
    expected = calculate(manifest.cases[0].job.detector_input())
    assert report["cases"][0]["selected_peers"] == [row["candidate_ip"] for row in expected]
    assert report["metrics"]["candidate_recall"] == {"numerator": 1, "denominator": 1, "value": 1.0}
    assert report["miss_ledger"][0]["reason"] == "SELECTED"
    assert report["model_calls"] == 0
    assert report["operational_effectiveness_verified"] is False
    assert data == before


@pytest.mark.parametrize(
    "reason", ["BELOW_THRESHOLD", "CANDIDATE_LIMIT", "POLICY_CONTEXT_EFFECT", "NOT_OBSERVED"]
)
def test_separates_actual_miss_stages(reason: str) -> None:
    from c2hunter_controller.c2_evaluation import evaluate_manifest
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    job = case["job"]
    if reason == "BELOW_THRESHOLD":
        job["analysis"]["minimum_candidate_score"] = 100
    elif reason == "CANDIDATE_LIMIT":
        other = deepcopy(job["flow_records"])
        for row in other:
            side = "destination_ip" if row["direction"] == "OUTBOUND" else "source_ip"
            row[side] = "203.0.113.1"
        job["flow_records"].extend(other)
        job["analysis"]["max_candidates"] = 1
    elif reason == "POLICY_CONTEXT_EFFECT":
        job["allowlist"] = [
            {"type": "IP", "value": case["episodes"][0]["peer"], "description": "test"}
        ]
    else:
        job["flow_records"] = []
    refresh_digest(case)
    declare_experiment(data)
    report = evaluate_manifest(load_manifest(encode(data)), split="VALIDATION", ai_limit=1)
    assert report["miss_ledger"][0]["reason"] == reason
    assert report["metrics"]["candidate_recall"]["value"] == 0.0


def test_shared_ip_does_not_credit_another_service_or_time() -> None:
    from c2hunter_controller.c2_evaluation import evaluate_manifest
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    for index, port in enumerate((8443, 53)):
        episode = deepcopy(case["episodes"][0])
        episode.update(episode_id=f"other-{index}", service_port=port)
        case["episodes"].append(episode)
    late = deepcopy(case["episodes"][0])
    late.update(episode_id="later", start="2026-07-20T00:04:00Z")
    case["episodes"].append(late)
    declare_experiment(data)
    report = evaluate_manifest(load_manifest(encode(data)), split="VALIDATION", ai_limit=1)
    assert report["metrics"]["candidate_recall"] == {
        "numerator": 1,
        "denominator": 4,
        "value": 0.25,
    }
    assert [row["reason"] for row in report["miss_ledger"]] == [
        "SELECTED",
        "NOT_OBSERVED",
        "NOT_OBSERVED",
        "NOT_OBSERVED",
    ]


def test_unknown_labels_are_not_benign_and_zero_denominator_is_null() -> None:
    from c2hunter_controller.c2_evaluation import evaluate_manifest
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    data["cases"][0]["episodes"][0].update(label="UNKNOWN", oracle="UNREVIEWED")
    declare_experiment(data)
    report = evaluate_manifest(load_manifest(encode(data)), split="VALIDATION", ai_limit=1)
    assert report["metrics"]["candidate_recall"] == {
        "numerator": 0,
        "denominator": 0,
        "value": None,
    }
    assert report["metrics"]["episode_precision"]["value"] is None
    assert report["unknown_episode_count"] == 1


def test_final_holdout_is_refused_before_any_detector_call(monkeypatch: pytest.MonkeyPatch) -> None:
    from c2hunter_controller import jobs
    from c2hunter_controller.c2_evaluation import evaluate_manifest
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    def forbidden(*args: Any, **kwargs: Any) -> None:
        pytest.fail("holdout must not execute production detection")

    monkeypatch.setattr(jobs, "evaluate_candidates", forbidden)
    data = manifest_data()
    data["cases"][0]["split"] = "FINAL_HOLDOUT"
    with pytest.raises(ValueError, match="holdout"):
        evaluate_manifest(load_manifest(encode(data)), split="FINAL_HOLDOUT", ai_limit=1)


def test_overlapping_labels_cannot_reuse_one_evidence_reference() -> None:
    from c2hunter_controller.c2_evaluation import evaluate_manifest
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    duplicate = deepcopy(case["episodes"][0])
    duplicate.update(episode_id="overlap", end="2026-07-20T00:06:00Z")
    case["episodes"].append(duplicate)
    declare_experiment(data)
    report = evaluate_manifest(load_manifest(encode(data)), split="VALIDATION", ai_limit=1)
    assert report["metrics"]["candidate_recall"]["numerator"] == 0
    assert {row["reason"] for row in report["miss_ledger"]} == {"ATTRIBUTION_UNRESOLVED"}


def test_legacy_ip_only_evidence_is_not_service_attribution() -> None:
    from c2hunter_controller.c2_evaluation import evaluate_manifest
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    case["job"]["analysis"]["single_host_detection_enabled"] = False
    refresh_digest(case)
    declare_experiment(data)
    report = evaluate_manifest(load_manifest(encode(data)), split="VALIDATION", ai_limit=1)
    assert report["cases"][0]["selected_peers"]
    assert report["miss_ledger"][0]["reason"] == "ATTRIBUTION_UNRESOLVED"
    assert report["metrics"]["candidate_recall"]["numerator"] == 0


def test_report_distinguishes_selection_from_publication_and_pins_policy() -> None:
    from c2hunter_controller.c2_evaluation import evaluate_manifest
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    report = evaluate_manifest(
        load_manifest(encode(manifest_data())), split="VALIDATION", ai_limit=1
    )
    assert report["publication_status"] == "NOT_EXECUTED"
    assert report["acceptance_policy"]["relative_fn_reduction_min"] == 0.20
    assert report["acceptance_policy"]["precision_min"] == 0.90
    assert report["acceptance_policy"]["p95_runtime_increase_max"] == 0.20
    assert report["metrics"]["auxiliary_ip_selection_recall"]["value"] == 1.0
    assert "ai_rule_supported_episode_recall" in report["metrics"]
