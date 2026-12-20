"""Synthetic validation only. Never turn IP-level selection into episode credit."""

import json

import pytest
from test_c2_evaluation_manifest import manifest_data, prepared_manifest

from c2hunter_controller.c2_evaluation import evaluate_manifest
from c2hunter_controller.c2_evaluation_experiment import RuntimeBinding, current_runtime_binding
from c2hunter_controller.c2_evaluation_manifest import canonical_digest


def arm(service):
    data = manifest_data()
    case = data["cases"][0]
    job = case["job"]
    if service:
        job["analysis"]["c2_policy_version"] = "service-v1"
    case["source_sha256"] = canonical_digest(job)
    return prepared_manifest(data, local_publication=True)


def test_replay_uses_explicit_observation_anchor_only_for_nonexpiring_offline_policy():
    legacy = arm(False).cases[0].job.detector_input()
    service = arm(True).cases[0].job.detector_input()
    assert "created_at" not in legacy
    assert service["created_at"] == service["start_time"]
    assert service["allowlist"] == []


def test_paired_validation_is_bound_to_each_policy_and_uses_real_publication():
    reports = [
        evaluate_manifest(arm(enabled), split="VALIDATION", ai_limit=1, local_publication=True)
        for enabled in (False, True)
    ]
    a, b = [report["comparison"] for report in reports]
    assert a["data_sha256"] == b["data_sha256"]
    assert a["budget_sha256"] == b["budget_sha256"]
    assert a["configuration_sha256"] != b["configuration_sha256"]
    for report in reports:
        assert report["operational_effectiveness_verified"] is False
        assert report["model_calls"] == 0
        publication = report["cases"][0]["publication"]
        assert publication["status"] == "COMPLETED"
        assert publication["acknowledged"] and publication["readback_verified"]
        assert "c2_policy_trace" not in json.dumps(report)


def test_private_policy_implementation_is_in_the_executable_inventory():
    runtime = current_runtime_binding()
    assert {
        "c2hunter_analysis.c2_policy",
        "c2hunter_analysis.command_episodes",
        "c2hunter_analysis.domain_suffix",
        "c2hunter_analysis.policy_trace",
        "c2hunter_analysis.service_scoring",
        "c2hunter_controller.policy_publication",
    } <= runtime.sources.keys()
    body = runtime.model_dump(mode="json")
    del body["sources"]["c2hunter_analysis.c2_policy"]
    with pytest.raises(ValueError, match="source inventory"):
        RuntimeBinding.model_validate(body)


def test_rejected_offline_run_does_not_inherit_an_inline_success():
    from c2hunter_controller.c2_evaluation_publication import replay_publication
    from c2hunter_controller.jobs import calculate

    job = arm(True).cases[0].job.detector_input()
    job["id"] = "invalid-replay"
    rows = calculate(job, job["allowlist"])
    result = {"candidates": rows, "candidate_selection": job["candidate_selection"]}
    rejected = replay_publication(job, result)
    assert rejected["status"] == "FAILED" and rejected["acknowledged"]
    assert rejected["candidate_selection"] is None
    assert rejected["candidates"] == []
    result["c2_policy_trace"] = job["c2_policy_trace"]
    assert replay_publication(job, result)["status"] == "COMPLETED"
