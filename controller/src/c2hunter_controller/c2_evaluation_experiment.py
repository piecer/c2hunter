"""Predeclared offline replay identity; not a whole-build or effectiveness attestation.

Hash only the finite source inventory below, including this contract. No directory
walk, git claim, manifest-selected path, detector execution or service I/O occurs.
Call validation immediately before replay in a fresh process with stable source
files. Loaded bytecode, monkeypatches and concurrent source replacement are outside
this source-bytes contract. Adding replay dependencies requires inventory review.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import c2hunter_analysis
import pydantic
from pydantic import BaseModel, ConfigDict, Field, model_validator

_PRE_SERVICE_MODULES = tuple(
    f"c2hunter_analysis.{name}"
    for name in (
        "__init__",
        "_detector_common",
        "ai_candidates",
        "behavior_discovery",
        "c2_input",
        "candidate_selection",
        "custom",
        "detector_beacons",
        "detectors",
        "domain",
        "payload_features",
        "scoring",
        "tcp_sessions",
        "traffic_suppression",
    )
) + tuple(
    f"c2hunter_controller.{name}"
    for name in (
        "__init__",
        "ai_analysis",
        "ai_discovery",
        "c2_evaluation",
        "c2_evaluation_cli",
        "c2_evaluation_experiment",
        "c2_evaluation_manifest",
        "c2_evaluation_matching",
        "c2_evaluation_publication",
        "c2_result_admission",
        "config",
        "jobs",
        "schemas",
        "queueing",
        "result_publication",
        "repositories",
        "repository_backend",
        "memory_repository",
        "_candidate_result_storage",
        "_sqlite_objects",
        "sqlite_repository",
        "_sqlite_structural_index",
        "_capture_policy",
        "pcap_attack_guidance_schema",
        "_baseline_storage",
        "historical_ai_sql",
    )
)
_SERVICE_MODULES = _PRE_SERVICE_MODULES + (
    "c2hunter_analysis.c2_policy",
    "c2hunter_analysis.command_episodes",
    "c2hunter_analysis.domain_suffix",
    "c2hunter_analysis.policy_trace",
    "c2hunter_analysis.service_scoring",
    "c2hunter_controller.observation_publication",
    "c2hunter_controller.policy_publication",
)
SOURCE_MODULES = _SERVICE_MODULES + (
    "c2hunter_controller.c2_evaluation_review",
    "c2hunter_controller._discovery_selection",
    "c2hunter_analysis.evidence_fusion",
)
SCOPE_EXCLUSIONS = (
    "NON_INVENTORIED_TRANSITIVE_MODULES_AND_OTHER_REPOSITORY_FILES",
    "TESTS_FIXTURES_CALLER_BACKUPS_AND_CUSTOM_DETECTORS",
    "THIRD_PARTY_AND_STDLIB_SOURCE_NATIVE_LIBRARIES_OS_HARDWARE",
    "LOADED_BYTECODE_MONKEYPATCHES_AND_CONCURRENT_SOURCE_REPLACEMENT",
    "LIVE_CAPTURE_EXTERNAL_PUBLICATION_ENRICHMENT_TI_MODELS_HISTORICAL_BASELINE",
)
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Identifier = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")]
GitRevision = Annotated[str, Field(pattern=r"^[a-f0-9]{40}$")]
PINNED_POLICY = {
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


def _digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


class ClosedModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, allow_inf_nan=False)


class RuntimeBinding(ClosedModel):
    source_scope: Literal["FINITE_OFFLINE_REPLAY_CORE_V1"]
    python_implementation: Identifier
    python_version: Identifier
    pydantic_version: Identifier
    sources: Annotated[dict[str, Digest], Field(max_length=len(SOURCE_MODULES))]

    @model_validator(mode="after")
    def closed_inventory(self) -> Self:
        _check_inventory(self.sources)
        return self


def _check_inventory(sources: dict[str, str]) -> None:
    if set(sources) == set(SOURCE_MODULES):
        return
    # Previous declarations remain readable, never executable under this runtime.
    previous = {
        "b51ceb8366f0d7f84a25a337ab23a1a8bc086e083b7fd76beafc17787fce03b9": _PRE_SERVICE_MODULES,
        "466ef8450adb4b08df8f21355ec23671f8fba5db215dab29d6df82436f36aa4d": _SERVICE_MODULES,
    }
    digest = sources.get("c2hunter_controller.c2_evaluation_experiment", "")
    if digest in previous and set(sources) == set(previous[digest]):
        return
    raise ValueError("runtime source inventory mismatch")


class CaseBinding(ClosedModel):
    case_id: Identifier
    source_sha256: Digest
    data_sha256: Digest
    configuration_sha256: Digest


class ExperimentContract(ClosedModel):
    schema_version: Literal["c2-experiment-v1"]
    arm_id: Identifier
    comparison_id: Identifier
    budget_id: Identifier
    runtime: RuntimeBinding
    claimed_git_revision: GitRevision | Literal["NOT_ASSERTED"]
    feed_revision: Literal["NOT_USED"]
    model_revision: Literal["NOT_USED"]
    historical_baseline_revision: Literal["NOT_USED"]
    max_candidates: Annotated[int, Field(ge=1, le=10000)]
    ai_limit: Annotated[int, Field(ge=1, le=5)]
    local_publication: bool
    review_scope: Literal["SHADOW_SELECTION_ONLY_NO_REVIEW_EXECUTION"]
    acceptance_policy: dict[str, Any]
    cases: Annotated[list[CaseBinding], Field(min_length=1, max_length=16)]

    @model_validator(mode="after")
    def closed_declaration(self) -> Self:
        if _digest(self.acceptance_policy) != _digest(PINNED_POLICY):
            raise ValueError("acceptance policy must equal c2-recall-policy-v1")
        if len({case.case_id for case in self.cases}) != len(self.cases):
            raise ValueError("duplicate experiment case")
        return self

    def validate_cases(self, cases: Sequence[BaseModel]) -> dict[str, Any]:
        """Validate ALL admitted manifest cases before selecting the requested split.

        The manifest loader must first bind each raw job to source_sha256 and
        validate observations/oracles. This layer consumes normalized case models;
        it neither opens raw paths nor admits a replacement manifest schema.
        """
        ExperimentContract.model_validate(self.model_dump(mode="json"))
        actual = {}
        for case in cases:
            body = case.model_dump(mode="json")
            if body["split"] == "FINAL_HOLDOUT":
                raise ValueError("final holdout remains locked")
            if body["job"]["analysis"]["max_candidates"] != self.max_candidates:
                raise ValueError("case candidate budget differs from experiment declaration")
            binding = case_binding(case)
            if binding.case_id in actual:
                raise ValueError("duplicate runtime case")
            actual[binding.case_id] = binding
        if actual != {case.case_id: case for case in self.cases}:
            raise ValueError("case data, configuration or source identity drift")
        return {
            "comparison_id": self.comparison_id,
            "budget_id": self.budget_id,
            "data_sha256": _digest({key: value.data_sha256 for key, value in actual.items()}),
            "configuration_sha256": _digest(
                {key: value.configuration_sha256 for key, value in actual.items()}
            ),
            "budget_sha256": _digest(
                {
                    "max_candidates": self.max_candidates,
                    "ai_limit": self.ai_limit,
                    "local_publication": self.local_publication,
                    "review_scope": self.review_scope,
                }
            ),
            "experiment_sha256": _digest(self.model_dump(mode="json")),
            "comparison_equivalence": "NOT_ESTABLISHED",
        }

    def validate_runtime(
        self,
        *,
        arm_id: str,
        ai_limit: int,
        local_publication: bool,
        acceptance_policy: dict[str, Any],
    ) -> dict[str, Any]:
        """Fail before the caller invokes any detector; never silently refresh pins."""
        # Nested containers remain mutable even in frozen Pydantic models.
        ExperimentContract.model_validate(self.model_dump(mode="json"))
        if type(ai_limit) is not int or type(local_publication) is not bool:
            raise ValueError("run budget arguments require exact types")
        if (arm_id, ai_limit, local_publication) != (
            self.arm_id,
            self.ai_limit,
            self.local_publication,
        ):
            raise ValueError("run arm or budget differs from experiment declaration")
        if os.environ.get("C2HUNTER_CUSTOM_DETECTORS_DIR"):
            raise ValueError("custom detectors are outside replay inventory")
        if _digest(acceptance_policy) != _digest(PINNED_POLICY):
            raise ValueError("runtime acceptance policy drift")
        actual = current_runtime_binding()
        if actual != self.runtime:
            raise ValueError("runtime binding drift")
        return {
            "arm_id": self.arm_id,
            "runtime": actual.model_dump(mode="json"),
            "code_sha256": _digest(actual.model_dump(mode="json")),
            "detector_sources_sha256": _digest(
                {
                    name: digest
                    for name, digest in actual.sources.items()
                    if name.startswith("c2hunter_analysis.")
                }
            ),
            "claimed_git_revision": self.claimed_git_revision,
            "git_revision_status": "MANIFEST_ASSERTED_NOT_VERIFIED",
            "scope_exclusions": list(SCOPE_EXCLUSIONS),
        }


def case_binding(case: BaseModel) -> CaseBinding:
    """Derive pins during declaration, never automatically replace them at replay.

    Data binds normalized observations, scope, labels and case/group identities.
    Configuration binds full analysis defaults, allowlist and internal networks.
    Exact raw job identity remains separately enforced by the manifest loader.
    """
    body = case.model_dump(mode="json")
    source = body.pop("source_sha256")
    configuration = {
        name: body["job"].pop(name) for name in ("analysis", "allowlist", "internal_networks")
    }
    return CaseBinding(
        case_id=body["case_id"],
        source_sha256=source,
        data_sha256=_digest(body),
        configuration_sha256=_digest(configuration),
    )


def current_runtime_binding() -> RuntimeBinding:
    """Fingerprint explicit repository files, independent of CLI/pytest imports."""
    root = Path(__file__).resolve().parents[3]
    expected = root / "analysis/src/c2hunter_analysis/__init__.py"
    if Path(c2hunter_analysis.__file__).resolve() != expected:
        raise ValueError("analysis package origin outside replay source tree")
    sources = {}
    for module in SOURCE_MODULES:
        project = "analysis" if module.startswith("c2hunter_analysis.") else "controller"
        path = root / project / "src" / (module.replace(".", "/") + ".py")
        if path.resolve() != path:
            raise ValueError("replay inventory source must not be a symlink")
        sources[module] = hashlib.sha256(path.read_bytes()).hexdigest()
    return RuntimeBinding(
        source_scope="FINITE_OFFLINE_REPLAY_CORE_V1",
        python_implementation=platform.python_implementation(),
        python_version=platform.python_version(),
        pydantic_version=pydantic.__version__,
        sources=sources,
    )
