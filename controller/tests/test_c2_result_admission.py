"""Pure C2 admission contract, independent of HTTP, publication and app boot."""

from __future__ import annotations

import importlib
import importlib.util
import subprocess
import sys
import uuid
from collections.abc import Callable
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

MODULE = "c2hunter_controller.c2_result_admission"
Admission = Callable[
    [dict[str, Any], dict[str, Any], str], tuple[list[dict[str, Any]], dict[str, Any]]
]


@pytest.fixture
def admit() -> Admission:
    return importlib.import_module(MODULE).admit_c2_result


def selection(limit: int, eligible: int, selected: int) -> dict[str, Any]:
    return {
        "limit": limit,
        "eligible_count": eligible,
        "selected_count": selected,
        "omitted_count": eligible - selected,
        "truncated": eligible > selected,
    }


def test_admission_import_does_not_initialize_runtime() -> None:
    assert importlib.util.find_spec(MODULE) is not None, "pure C2 admission seam is missing"
    root = Path(__file__).resolve().parents[2]
    script = f"""
import importlib.abc
import sys
sys.path[:0] = {[str(root / "controller/src"), str(root / "analysis/src")]!r}
class DenyRuntime(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in {{'c2hunter_controller.app', 'c2hunter_controller.repositories',
                         'c2hunter_controller.production', 'c2hunter_controller.queueing',
                         'fastapi'}}:
            raise AssertionError('admission imported runtime: ' + fullname)
sys.meta_path.insert(0, DenyRuntime())
import {MODULE}
"""
    subprocess.run([sys.executable, "-c", script], check=True, capture_output=True, text=True)


def test_legacy_cap_string_ip_order_and_shallow_copy(admit: Admission) -> None:
    nested = {"evidence": ["preserved"]}
    parameters = {"max_candidates": 2, "minimum_candidate_score": 50}
    worker_result = {
        "candidates": [
            {"candidate_ip": "203.0.113.2", "score": 90},
            {"candidate_ip": "203.0.113.10", "score": 90, "nested": nested},
            {"candidate_ip": "203.0.113.1", "score": 49},
            {"candidate_ip": "203.0.113.3", "score": 0, "candidate_kind": "COMMUNICATION_STATUS"},
        ]
    }
    before = deepcopy((parameters, worker_result))
    candidates, metadata = admit(parameters, worker_result, "job")
    assert (candidates, metadata) == (
        [
            {
                "candidate_ip": "203.0.113.10",
                "score": 90,
                "nested": nested,
                "id": "36903674-7995-597a-920b-c2be9aa1018c",
            },
            {
                "candidate_ip": "203.0.113.2",
                "score": 90,
                "id": "c6324186-729c-59b9-88d9-fe3eb8be11f0",
            },
        ],
        selection(2, 3, 2),
    )
    assert (parameters, worker_result) == before
    assert candidates[0] is not worker_result["candidates"][1]
    assert candidates[0]["nested"] is nested
    candidates[0]["score"] = 1
    assert worker_result["candidates"][1]["score"] == 90


def test_operational_candidate_is_eligible_below_threshold(admit: Admission) -> None:
    row = {"candidate_ip": "203.0.113.1", "score": 0, "candidate_kind": "COMMUNICATION_STATUS"}
    assert admit({"minimum_candidate_score": 100}, {"candidates": [row]}, "job") == (
        [{**row, "id": "36903674-7995-597a-920b-c2be9aa1018c"}],
        selection(100, 1, 1),
    )


def test_ids_preserve_setdefault_and_exact_uuid5_calls(
    admit: Admission, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[uuid.UUID, str]] = []
    actual = uuid.uuid5

    def observed(namespace: uuid.UUID, name: str) -> uuid.UUID:
        calls.append((namespace, name))
        return actual(namespace, name)

    monkeypatch.setattr(uuid, "uuid5", observed)
    rows = [
        {"candidate_ip": "a", "score": 3, "id": "existing"},
        {"candidate_ip": "b", "score": 2, "id": None},
        {"candidate_ip": "c", "score": 1},
    ]
    before = deepcopy(rows)
    assert admit({}, {"candidates": rows}, "job")[0] == [
        rows[0],
        rows[1],
        {**rows[2], "id": "d0764551-0733-5640-af42-340a85dad562"},
    ]
    assert calls == [(uuid.NAMESPACE_URL, f"c2hunter:job:candidate:{index}") for index in range(3)]
    assert rows == before


@pytest.mark.parametrize("worker_limit", [2, 4])
def test_worker_omission_metadata_survives_saved_cap(admit: Admission, worker_limit: int) -> None:
    rows = [{"candidate_ip": str(index), "score": 90} for index in range(worker_limit, 0, -1)]
    result = {"candidates": rows, "candidate_selection": selection(worker_limit, 9, worker_limit)}
    before = deepcopy(result)
    assert admit({"max_candidates": 2}, result, "job") == (
        [
            {"candidate_ip": "1", "score": 90, "id": "36903674-7995-597a-920b-c2be9aa1018c"},
            {"candidate_ip": "2", "score": 90, "id": "c6324186-729c-59b9-88d9-fe3eb8be11f0"},
        ],
        selection(2, 9, 2),
    )
    assert result == before


@pytest.mark.parametrize(
    "parameters,limit", [({}, 100), ({"max_candidates": 1}, 1), ({"max_candidates": 10000}, 10000)]
)
def test_default_and_saved_cap_boundaries(
    admit: Admission, parameters: dict[str, Any], limit: int
) -> None:
    rows = [{"candidate_ip": str(index), "score": 90} for index in range(101)]
    selected, metadata = admit(parameters, {"candidates": rows}, "job")
    assert len(selected) == min(limit, 101)
    assert metadata == selection(limit, 101, min(limit, 101))


@pytest.mark.parametrize("limit", [True, False, "2", 2.0, 0, 10001, None])
def test_invalid_saved_cap_refuses_without_mutation(admit: Admission, limit: Any) -> None:
    parameters = {"max_candidates": limit}
    result = {"candidates": [{"candidate_ip": "a", "score": 80}]}
    before = deepcopy((parameters, result))
    with pytest.raises(ValueError):
        admit(parameters, result, "job")
    assert (parameters, result) == before


@pytest.mark.parametrize("rows", [None, {}, (), [None], [1], [{}, "invalid"]])
def test_malformed_candidate_container(admit: Admission, rows: Any) -> None:
    with pytest.raises(ValueError, match="invalid C2 candidates"):
        admit({}, {"candidates": rows}, "job")


@pytest.mark.parametrize(
    "metadata",
    [
        None,
        [],
        {},
        {**selection(2, 9, 2), "extra": 0},
        {key: value for key, value in selection(2, 9, 2).items() if key != "truncated"},
    ],
)
def test_worker_metadata_requires_exact_fields(admit: Admission, metadata: Any) -> None:
    with pytest.raises(ValueError, match="invalid candidate selection fields"):
        admit(
            {"max_candidates": 2},
            {"candidates": [{"score": 90}, {"score": 90}], "candidate_selection": metadata},
            "job",
        )


@pytest.mark.parametrize("field", ["limit", "eligible_count", "selected_count", "omitted_count"])
@pytest.mark.parametrize("value", [True, False, -1, "2", 2.0, None])
def test_worker_count_types_reject_bools_and_coercions(
    admit: Admission, field: str, value: Any
) -> None:
    metadata = {**selection(2, 9, 2), field: value}
    result = {"candidates": [{"score": 90}, {"score": 90}], "candidate_selection": metadata}
    before = deepcopy(result)
    with pytest.raises(ValueError, match="invalid candidate selection count"):
        admit({"max_candidates": 2}, result, "job")
    assert result == before


@pytest.mark.parametrize(
    "change",
    [
        {"selected_count": 1},
        {"eligible_count": 1},
        {"omitted_count": 0},
        {"truncated": 1},
        {"truncated": False},
        {"limit": 4},
    ],
)
def test_inconsistent_worker_metadata_refuses(admit: Admission, change: dict[str, Any]) -> None:
    result = {
        "candidates": [{"score": 90}, {"score": 90}],
        "candidate_selection": {**selection(2, 9, 2), **change},
    }
    with pytest.raises(ValueError, match="inconsistent candidate selection metadata"):
        admit({"max_candidates": 2}, result, "job")


def test_worker_cannot_underfill_saved_limit_or_include_ineligible_rows(admit: Admission) -> None:
    result = {"candidates": [{"score": 90}], "candidate_selection": selection(1, 9, 1)}
    with pytest.raises(ValueError, match="inconsistent candidate selection metadata"):
        admit({"max_candidates": 2}, result, "job")
    result = {
        "candidates": [{"score": 90}, {"score": 1}],
        "candidate_selection": selection(2, 2, 2),
    }
    with pytest.raises(ValueError, match="inconsistent candidate selection metadata"):
        admit({"max_candidates": 2, "minimum_candidate_score": 50}, result, "job")


def test_empty_legacy_and_worker_results(admit: Admission) -> None:
    assert admit({}, {}, "job") == ([], selection(100, 0, 0))
    assert admit({}, {"candidate_selection": selection(100, 0, 0)}, "job") == (
        [],
        selection(100, 0, 0),
    )
