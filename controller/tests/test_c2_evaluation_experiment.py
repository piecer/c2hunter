"""Closed experiment declarations bind source bytes, not git or effectiveness claims."""

from __future__ import annotations

from importlib import import_module
from importlib.util import find_spec
from typing import Any

import pytest


def test_loader_requires_predeclared_experiment() -> None:
    from test_c2_evaluation_manifest import encode, manifest_data

    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    data.pop("experiment", None)
    with pytest.raises(ValueError):
        load_manifest(encode(data))


def test_public_evaluator_rejects_source_drift_before_detector(monkeypatch) -> None:
    from test_c2_evaluation_manifest import encode, manifest_data

    from c2hunter_controller import jobs
    from c2hunter_controller.c2_evaluation import evaluate_manifest
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    data["experiment"]["runtime"]["sources"]["c2hunter_analysis.detectors"] = "0" * 64
    manifest = load_manifest(encode(data))

    def forbidden(*args, **kwargs):
        pytest.fail("runtime drift reached the detector")

    monkeypatch.setattr(jobs, "evaluate_candidates", forbidden)
    with pytest.raises(ValueError, match="runtime binding drift"):
        evaluate_manifest(manifest, split="VALIDATION", ai_limit=1)


def declaration() -> dict[str, Any]:
    from c2hunter_controller.c2_evaluation import ACCEPTANCE_POLICY
    from c2hunter_controller.c2_evaluation_experiment import current_runtime_binding

    return {
        "schema_version": "c2-experiment-v1",
        "arm_id": "rules-a",
        "comparison_id": "synthetic-comparison",
        "budget_id": "fixed-budget-a",
        "runtime": current_runtime_binding().model_dump(mode="json"),
        "claimed_git_revision": "NOT_ASSERTED",
        "feed_revision": "NOT_USED",
        "model_revision": "NOT_USED",
        "historical_baseline_revision": "NOT_USED",
        "max_candidates": 100,
        "ai_limit": 1,
        "local_publication": False,
        "review_scope": "SHADOW_SELECTION_ONLY_NO_REVIEW_EXECUTION",
        "acceptance_policy": dict(ACCEPTANCE_POLICY),
        "cases": [
            {
                "case_id": "case-a",
                "source_sha256": "0" * 64,
                "data_sha256": "0" * 64,
                "configuration_sha256": "0" * 64,
            }
        ],
    }


def test_closed_declaration_requires_explicit_policy_and_unused_revisions() -> None:
    from c2hunter_controller import c2_evaluation_experiment as module

    assert hasattr(module, "ExperimentContract"), "closed declaration is missing"
    contract = module.ExperimentContract.model_validate(declaration())
    assert contract.arm_id == "rules-a"
    assert contract.feed_revision == contract.model_revision == "NOT_USED"
    assert contract.historical_baseline_revision == "NOT_USED"
    assert contract.acceptance_policy["version"] == "c2-recall-policy-v1"


@pytest.mark.parametrize(
    "path,value",
    [
        (("feed_revision",), "revision"),
        (("model_revision",), "revision"),
        (("historical_baseline_revision",), "revision"),
        (("effectiveness_verified",), True),
        (("acceptance_policy", "precision_min"), 0.1),
        (("max_candidates",), True),
        (("ai_limit",), 0),
        (("local_publication",), 1),
        (("runtime", "sources", "caller.untracked.backup"), "0" * 64),
        (("arm_id",), ""),
        (("claimed_git_revision",), "dirty-HEAD-is-exact"),
        (("review_scope",), "HUMAN_REVIEW_EXECUTED"),
    ],
)
def test_rejects_invalid_declaration(path: tuple[str, ...], value: Any) -> None:
    from c2hunter_controller.c2_evaluation_experiment import ExperimentContract

    data = declaration()
    target = data
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    with pytest.raises(ValueError):
        ExperimentContract.model_validate(data)


@pytest.mark.parametrize("fault", ["missing", "duplicate_case"])
def test_declaration_requires_budget_identity_and_unique_cases(fault: str) -> None:
    from c2hunter_controller.c2_evaluation_experiment import ExperimentContract

    data = declaration()
    if fault == "missing":
        del data["budget_id"]
    else:
        data["cases"].append(dict(data["cases"][0]))
    with pytest.raises(ValueError):
        ExperimentContract.model_validate(data)


def test_runtime_inventory_is_explicit_and_includes_its_own_contract() -> None:
    name = "c2hunter_controller.c2_evaluation_experiment"
    assert find_spec(name) is not None, "experiment runtime binding is missing"
    module = import_module(name)
    binding = module.current_runtime_binding()
    assert binding.source_scope == "FINITE_OFFLINE_REPLAY_CORE_V1"
    assert set(binding.sources) == set(module.SOURCE_MODULES)
    assert name in binding.sources
    assert "c2hunter_analysis.detectors" in binding.sources
    assert "c2hunter_controller.result_publication" in binding.sources
    assert {
        "c2hunter_controller.sqlite_repository",
        "c2hunter_controller._sqlite_structural_index",
        "c2hunter_controller._capture_policy",
        "c2hunter_controller.pcap_attack_guidance_schema",
        "c2hunter_controller._baseline_storage",
        "c2hunter_controller.historical_ai_sql",
    } <= binding.sources.keys()
    assert binding == module.current_runtime_binding()


def runtime_args() -> dict[str, Any]:
    from c2hunter_controller.c2_evaluation import ACCEPTANCE_POLICY

    return {
        "arm_id": "rules-a",
        "ai_limit": 1,
        "local_publication": False,
        "acceptance_policy": dict(ACCEPTANCE_POLICY),
    }


def test_runtime_verifies_bytes_and_reports_asserted_git_separately() -> None:
    from c2hunter_controller import c2_evaluation_experiment as module

    data = declaration()
    data["claimed_git_revision"] = "a" * 40
    contract = module.ExperimentContract.model_validate(data)
    assert hasattr(contract, "validate_runtime"), "runtime enforcement is missing"
    report = contract.validate_runtime(**runtime_args())
    assert report["runtime"] == module.current_runtime_binding().model_dump(mode="json")
    assert len(report["code_sha256"]) == len(report["detector_sources_sha256"]) == 64
    assert report["git_revision_status"] == "MANIFEST_ASSERTED_NOT_VERIFIED"
    assert report["claimed_git_revision"] == "a" * 40
    assert report["scope_exclusions"] == list(module.SCOPE_EXCLUSIONS)


@pytest.mark.parametrize(
    "fault",
    [
        "arm_id",
        "ai_limit",
        "local_publication",
        "policy",
        "source",
        "python",
        "pydantic",
        "custom",
        "ai_bool",
    ],
)
def test_runtime_drift_fails_before_caller_can_execute_detector(
    fault: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from c2hunter_controller import c2_evaluation_experiment as module
    from c2hunter_controller import jobs

    data = declaration()
    args = runtime_args()
    if fault == "source":
        data["runtime"]["sources"]["c2hunter_analysis.detectors"] = "0" * 64
    elif fault in {"python", "pydantic"}:
        data["runtime"][fault + "_version"] = "0.0.0"
    elif fault == "custom":
        monkeypatch.setenv("C2HUNTER_CUSTOM_DETECTORS_DIR", "/must-not-open")
    elif fault == "policy":
        args["acceptance_policy"]["p95_runtime_increase_max"] = 0.9
    else:
        key, value = {
            "arm_id": ("arm_id", "other-arm"),
            "ai_limit": ("ai_limit", 2),
            "local_publication": ("local_publication", True),
            "ai_bool": ("ai_limit", True),
        }[fault]
        args[key] = value
    contract = module.ExperimentContract.model_validate(data)
    assert hasattr(contract, "validate_runtime"), "runtime enforcement is missing"
    calls: list[object] = []
    monkeypatch.setattr(jobs, "evaluate_candidates", lambda *a, **k: calls.append(a))
    with pytest.raises(ValueError):
        contract.validate_runtime(**args)
        jobs.evaluate_candidates({})
    assert calls == []


def test_runtime_reads_only_inventory_and_detects_changed_source_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pathlib import Path

    from c2hunter_controller import c2_evaluation_experiment as module

    contract = module.ExperimentContract.model_validate(declaration())
    assert hasattr(contract, "validate_runtime"), "runtime enforcement is missing"
    original = Path.read_bytes
    read_paths: list[str] = []

    def changed(path: Path) -> bytes:
        read_paths.append(path.name)
        content = original(path)
        return content + b"\n# source drift\n" if path.name == "detectors.py" else content

    monkeypatch.setattr(Path, "read_bytes", changed)
    with pytest.raises(ValueError, match="runtime binding"):
        contract.validate_runtime(**runtime_args())
    assert len(read_paths) == len(module.SOURCE_MODULES)
    assert all("BACKUP" not in path for path in read_paths)


def loaded_cases() -> list[Any]:
    from test_c2_evaluation_manifest import encode, manifest_data

    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    return list(load_manifest(encode(manifest_data())).cases)


def test_case_pins_bind_actual_data_configuration_and_fixed_budget() -> None:
    from c2hunter_controller import c2_evaluation_experiment as module

    assert hasattr(module, "case_binding"), "case identity derivation is missing"
    cases = loaded_cases()
    data = declaration()
    data["cases"] = [module.case_binding(case).model_dump(mode="json") for case in cases]
    contract = module.ExperimentContract.model_validate(data)
    report = contract.validate_cases(cases)
    assert report["comparison_id"] == data["comparison_id"]
    assert report["budget_id"] == data["budget_id"]
    assert report["comparison_equivalence"] == "NOT_ESTABLISHED"
    assert all(
        len(report[key]) == 64
        for key in ("data_sha256", "configuration_sha256", "budget_sha256", "experiment_sha256")
    )
    assert contract.cases[0].source_sha256 == cases[0].source_sha256


@pytest.mark.parametrize(
    "fault", ["source", "configuration", "data", "budget", "case_set", "duplicate", "holdout"]
)
def test_case_drift_is_rejected(fault: str) -> None:
    from c2hunter_controller import c2_evaluation_experiment as module

    assert hasattr(module, "case_binding"), "case identity derivation is missing"
    cases = loaded_cases()
    data = declaration()
    data["cases"] = [module.case_binding(case).model_dump(mode="json") for case in cases]
    if fault in {"source", "configuration", "data"}:
        data["cases"][0][fault + "_sha256"] = "0" * 64
    elif fault == "budget":
        data["max_candidates"] = 99
    elif fault == "case_set":
        cases = []
    elif fault == "duplicate":
        cases += cases
    else:
        cases[0].split = "FINAL_HOLDOUT"
    contract = module.ExperimentContract.model_validate(data)
    with pytest.raises(ValueError):
        contract.validate_cases(cases)


def test_shared_comparison_label_does_not_establish_matched_configuration_or_budget() -> None:
    from c2hunter_controller import c2_evaluation_experiment as module

    assert hasattr(module, "case_binding"), "case identity derivation is missing"
    cases = loaded_cases()
    data = declaration()
    data["cases"] = [module.case_binding(case).model_dump(mode="json") for case in cases]
    first = module.ExperimentContract.model_validate(data).validate_cases(cases)
    cases[0].job.analysis.minimum_candidate_score = 99
    data["arm_id"] = "rules-b"
    data["ai_limit"] = 2
    data["cases"] = [module.case_binding(case).model_dump(mode="json") for case in cases]
    second = module.ExperimentContract.model_validate(data).validate_cases(cases)
    assert first["comparison_id"] == second["comparison_id"]
    assert first["budget_id"] == second["budget_id"]
    assert first["data_sha256"] == second["data_sha256"]
    assert first["configuration_sha256"] != second["configuration_sha256"]
    assert first["budget_sha256"] != second["budget_sha256"]
    assert second["comparison_equivalence"] == "NOT_ESTABLISHED"


@pytest.mark.parametrize("part", ["analysis", "observation", "allowlist", "network"])
def test_actual_case_changes_invalidate_predeclared_pins(part: str) -> None:
    from c2hunter_controller.c2_evaluation_experiment import ExperimentContract, case_binding
    from c2hunter_controller.c2_evaluation_manifest import EvaluationAllowlist

    cases = loaded_cases()
    data = declaration()
    data["cases"] = [case_binding(case).model_dump(mode="json") for case in cases]
    contract = ExperimentContract.model_validate(data)
    job = cases[0].job
    if part == "analysis":
        job.analysis.minimum_candidate_score = 99
    elif part == "observation":
        job.flow_records[0].total_bytes += 1
    elif part == "allowlist":
        job.allowlist.append(
            EvaluationAllowlist(type="IP", value="203.0.113.99", description="test")
        )
    else:
        job.internal_networks.append("192.168.0.0/16")
    with pytest.raises(ValueError, match="identity drift"):
        contract.validate_cases(cases)


def test_cli_import_does_not_change_runtime_inventory() -> None:
    from c2hunter_controller.c2_evaluation_experiment import current_runtime_binding

    before = current_runtime_binding()
    import_module("c2hunter_controller.c2_evaluation_cli")
    assert current_runtime_binding() == before


@pytest.mark.parametrize("publication", [False, True])
def test_validated_contract_can_precede_real_offline_replay(publication: bool) -> None:
    from test_c2_evaluation_manifest import encode, manifest_data

    from c2hunter_controller.c2_evaluation import evaluate_manifest
    from c2hunter_controller.c2_evaluation_experiment import ExperimentContract, case_binding
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    manifest = load_manifest(encode(manifest_data()))
    data = declaration()
    data["local_publication"] = publication
    data["cases"] = [case_binding(case).model_dump(mode="json") for case in manifest.cases]
    contract = ExperimentContract.model_validate(data)
    args = runtime_args()
    args["local_publication"] = publication
    contract.validate_cases(manifest.cases)
    contract.validate_runtime(**args)
    manifest.experiment = contract
    report = evaluate_manifest(
        manifest, split="VALIDATION", ai_limit=1, local_publication=publication
    )
    assert report["model_calls"] == 0
    assert report["operational_effectiveness_verified"] is False
    assert report["metrics"]["true_positive_episodes"] == 1
    if publication:
        assert report["cases"][0]["publication"]["readback_verified"] is True
