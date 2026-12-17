"""Opt-in observer retains the production evaluation's actual stage boundaries."""

from dataclasses import asdict

from test_c2_evaluation_manifest import declare_experiment, encode, manifest_data, refresh_digest

from c2hunter_controller.c2_evaluation import evaluate_manifest
from c2hunter_controller.c2_evaluation_manifest import load_manifest
from c2hunter_controller.jobs import evaluate_candidates


def test_observer_sees_actual_scoped_input_evidence_and_scored_results() -> None:
    case = load_manifest(encode(manifest_data())).cases[0]
    job = case.job.detector_input()
    seen = []
    result = evaluate_candidates(job, observe=lambda stage, value: seen.append((stage, value)))
    assert [stage for stage, _ in seen] == ["CONTEXT", "POST_DETECTOR_GATE", "SCORED"]
    assert len(seen[0][1].scoped_flows()) == len(job["flow_records"])
    assert any(row.type == "SINGLE_HOST_BEACON" for row in seen[1][1])
    assert [asdict(row) for row in result] == [asdict(row) for row in seen[2][1]]
    assert result == evaluate_candidates(job)


def test_observer_exposes_target_filter_before_detector_execution() -> None:
    case = load_manifest(encode(manifest_data())).cases[0]
    job = case.job.detector_input()
    job["analysis"]["target_ip"] = "10.0.0.99"
    seen = []
    assert evaluate_candidates(job, observe=lambda stage, value: seen.append((stage, value))) == []
    assert seen[0][1].scoped_flows() == []
    assert [len(value) for _, value in seen[1:]] == [0, 0]


def test_miss_ledger_distinguishes_observed_but_input_filtered_episode() -> None:
    data = manifest_data()
    case = data["cases"][0]
    case["job"]["analysis"]["target_ip"] = "10.0.0.99"
    refresh_digest(case)
    declare_experiment(data)
    report = evaluate_manifest(load_manifest(encode(data)), split="VALIDATION", ai_limit=1)
    ledger = report["miss_ledger"][0]
    assert ledger["observed"] is True
    assert ledger["input_eligible_record_count"] == 0
    assert ledger["reason"] == "INPUT_FILTERED"
    trace = report["cases"][0]["stage_trace"]
    assert trace["input_record_count"] == len(case["job"]["flow_records"])
    assert trace["scoped_record_count"] == 0
    assert trace["post_detector_gate_evidence_count"] == 0
    assert trace["scored_candidate_count"] == 0


def test_trace_binds_episode_to_actual_post_gate_detector_output() -> None:
    report = evaluate_manifest(
        load_manifest(encode(manifest_data())), split="VALIDATION", ai_limit=1
    )
    assert report["miss_ledger"][0]["post_detector_gate_evidence"] is True
    assert report["metrics"]["post_detector_gate_episode_recall"]["value"] == 1.0
    assert report["cases"][0]["stage_trace"]["post_detector_gate_evidence_count"] > 0
