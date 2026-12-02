"""Candidate-cap enforcement at the authoritative durable publication boundary."""

from __future__ import annotations

import sqlite3
import uuid
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from publication_fixtures import publication_adapter  # noqa: F401
from test_result_publication import Delivery, seed

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import SQLiteRepository


def selection(limit: int, eligible: int, selected: int) -> dict[str, Any]:
    return {
        "limit": limit,
        "eligible_count": eligible,
        "selected_count": selected,
        "omitted_count": eligible - selected,
        "truncated": eligible > selected,
    }


def capped_delivery(repository: Any) -> tuple[dict[str, Any], Delivery]:
    original = seed(repository)
    original["analysis"].update(max_candidates=2, minimum_candidate_score=50)
    repository.save_job(original)
    delivery = Delivery()
    delivery.result["result"] = {
        "candidates": [
            {"candidate_ip": "203.0.113.9", "score": 1, "candidate_kind": "COMMUNICATION_STATUS"},
            {"candidate_ip": "203.0.113.3", "score": 80},
            {"candidate_ip": "203.0.113.1", "score": 20},
            {"candidate_ip": "203.0.113.2", "score": 80},
        ]
    }
    return original, delivery


def test_legacy_worker_is_capped_before_ids_persistence_and_enrichment(
    adapter: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    original, delivery = capped_delivery(adapter)
    ids: list[str] = []
    uuid5 = uuid.uuid5

    def observe_id(namespace: uuid.UUID, name: str) -> uuid.UUID:
        ids.append(name)
        return uuid5(namespace, name)

    monkeypatch.setattr(uuid, "uuid5", observe_id)
    calls: list[str] = []

    class Intel:
        def lookup_ip(self, ip_address: str) -> dict[str, Any]:
            calls.append(ip_address)
            return {}

    app = create_app(
        Settings(environment="test"), adapter, queue=delivery, threat_intel_service=Intel()
    )
    assert app.state.process_results_once()
    app.state.wait_for_candidate_enrichment()
    saved = adapter.get_job("job")
    assert saved["candidate_count"] == 2
    assert saved["candidate_selection"] == selection(2, 3, 2)
    client = TestClient(app)
    detail = client.get("/api/v1/analysis-jobs/job")
    listing = client.get("/api/v1/analysis-jobs")
    assert detail.status_code == listing.status_code == 200
    assert detail.json()["candidate_selection"] == selection(2, 3, 2)
    assert listing.json()["items"][0]["candidate_selection"] == selection(2, 3, 2)
    candidates = adapter.get_candidates("job")
    assert [row["candidate_ip"] for row in candidates] == ["203.0.113.2", "203.0.113.3"]
    assert ids == ["c2hunter:job:candidate:0", "c2hunter:job:candidate:1"]
    assert sorted(calls) == ["203.0.113.2", "203.0.113.3"]
    assert saved["flow_records"] == original["flow_records"]
    adapter.update_candidate(candidates[0]["id"], {"score": 7, "excluded": True})
    edited = adapter.get_candidates("job")
    assert app.state.process_results_once()
    assert adapter.get_candidates("job") == edited
    assert adapter.get_job("job")["candidate_selection"] == selection(2, 3, 2)
    assert len(ids) == 2
    assert len(calls) == 2
    assert delivery.acked == ["delivery-1", "delivery-1"]


@pytest.mark.parametrize("worker_limit", [2, 4])
def test_worker_metadata_preserves_original_eligible_count(adapter: Any, worker_limit: int) -> None:
    _, delivery = capped_delivery(adapter)
    delivery.result["result"] = {
        "candidates": [
            {"candidate_ip": f"203.0.113.{index}", "score": 90}
            for index in range(worker_limit, 0, -1)
        ],
        "candidate_selection": selection(worker_limit, 9, worker_limit),
    }
    app = create_app(Settings(environment="test"), adapter, queue=delivery)
    assert app.state.process_results_once()
    app.state.wait_for_candidate_enrichment()
    saved = adapter.get_job("job")
    assert saved["status"] == "COMPLETED"
    assert saved["candidate_count"] == 2
    assert saved["candidate_selection"] == selection(2, 9, 2)


@pytest.mark.parametrize(
    "metadata",
    [
        None,
        {**selection(2, 9, 2), "eligible_count": -1},
        {**selection(2, 9, 2), "selected_count": True},
        {**selection(2, 9, 2), "omitted_count": -1},
        {**selection(2, 9, 2), "truncated": 1},
        {**selection(2, 9, 2), "limit": True},
        {**selection(2, 9, 2), "limit": "2"},
        {**selection(2, 9, 2), "selected_count": 1},
        {**selection(2, 9, 2), "omitted_count": 0},
        {**selection(2, 9, 2), "truncated": False},
        {**selection(2, 9, 2), "extra": "forged"},
        selection(4, 9, 2),
    ],
)
def test_invalid_selection_fails_terminally_without_publishing(adapter: Any, metadata: Any) -> None:
    _, delivery = capped_delivery(adapter)
    delivery.result["result"] = {
        "candidates": [
            {"candidate_ip": "203.0.113.2", "score": 90},
            {"candidate_ip": "203.0.113.3", "score": 90},
        ],
        "candidate_selection": metadata,
    }
    app = create_app(Settings(environment="test"), adapter, queue=delivery)
    assert app.state.process_results_once()
    saved = adapter.get_job("job")
    assert saved["status"] == "FAILED"
    assert saved["error_code"] == "INVALID_C2_RESULT"
    assert "candidate_selection" not in saved
    assert adapter.get_candidates("job")[0]["id"] == "old"
    assert delivery.acked == ["delivery-1"]
    assert app.state.process_results_once()
    assert adapter.get_job("job") == saved


def test_candidate_selection_and_rows_roll_back_together(tmp_path: Path) -> None:
    path = tmp_path / "cap.db"
    repository = SQLiteRepository(path)
    original, delivery = capped_delivery(repository)
    app = create_app(Settings(environment="test"), repository, queue=delivery)
    repository.connection.execute(
        "CREATE TEMP TRIGGER fail_cap AFTER INSERT ON candidate_records "
        "BEGIN SELECT RAISE(ABORT, 'cap publication fault'); END"
    )
    with pytest.raises(sqlite3.IntegrityError, match="cap publication fault"):
        app.state.process_results_once()
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as reader:
        assert reader.execute(
            "SELECT json_extract(data,'$.candidate_selection'), "
            "json_extract(data,'$.candidate_count'), json_extract(data,'$.status') "
            "FROM objects WHERE kind='job' AND id='job'"
        ).fetchone() == (None, original["candidate_count"], "ANALYZING")
        assert reader.execute("SELECT candidate_id FROM candidate_records").fetchall() == [("old",)]
    assert delivery.acked == []
    repository.connection.execute("DROP TRIGGER fail_cap")
    assert app.state.process_results_once()
    app.state.wait_for_candidate_enrichment()
    summary = repository.get_job_summary("job")
    assert summary is not None
    assert summary["candidate_selection"] == selection(2, 3, 2)
    assert repository.get_job_summaries(["job"])["job"]["candidate_selection"] == selection(2, 3, 2)
    assert repository.list_jobs()[0]["candidate_selection"] == selection(2, 3, 2)
    repository.close()


def test_cap_cas_loser_cannot_publish_metadata_or_enrich(
    adapter: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    original, delivery = capped_delivery(adapter)
    complete = adapter.complete_job_with_candidates
    offered: list[dict[str, Any]] = []

    def cancel_then_complete(job: dict[str, Any], candidates: list[dict[str, Any]]) -> bool:
        assert job["candidate_selection"] == selection(2, 3, 2)
        offered.extend(candidates)
        assert adapter.transition_job_terminal({**original, "status": "CANCELLED"})
        return complete(job, candidates)

    class Intel:
        def lookup_ip(self, ip_address: str) -> dict[str, Any]:
            pytest.fail("losing result must not enrich")

    monkeypatch.setattr(adapter, "complete_job_with_candidates", cancel_then_complete)
    app = create_app(
        Settings(environment="test"), adapter, queue=delivery, threat_intel_service=Intel()
    )
    assert app.state.process_results_once()
    app.state.wait_for_candidate_enrichment()
    saved = adapter.get_job("job")
    assert len(offered) == 2
    assert saved["status"] == "CANCELLED"
    assert "candidate_selection" not in saved
    assert saved["candidate_count"] == original["candidate_count"]
    assert adapter.get_candidates("job")[0]["id"] == "old"
    assert delivery.acked == ["delivery-1"]


@pytest.mark.parametrize("options", [{}, {"max_candidates": 1}, {"max_candidates": 10000}])
def test_legacy_publication_default_and_limit_boundaries(
    adapter: Any, options: dict[str, Any]
) -> None:
    original = seed(adapter)
    original["analysis"].update(options)
    adapter.save_job(original)
    delivery = Delivery()
    delivery.result["result"] = {
        "candidates": [{"candidate_ip": f"203.0.113.{index}", "score": 90} for index in range(101)]
    }
    app = create_app(Settings(environment="test"), adapter, queue=delivery)
    assert app.state.process_results_once()
    app.state.wait_for_candidate_enrichment()
    limit = options.get("max_candidates", 100)
    assert adapter.get_job("job")["candidate_selection"] == selection(limit, 101, min(limit, 101))


@pytest.mark.parametrize("limit", [True, "2", 2.0, 0, 10001])
def test_invalid_saved_limit_is_failed_and_acked(adapter: Any, limit: Any) -> None:
    original, delivery = capped_delivery(adapter)
    original["analysis"]["max_candidates"] = limit
    adapter.save_job(original)
    app = create_app(Settings(environment="test"), adapter, queue=delivery)
    assert app.state.process_results_once()
    assert adapter.get_job("job")["status"] == "FAILED"
    assert adapter.get_job("job")["error_code"] == "INVALID_C2_RESULT"
    assert adapter.get_candidates("job")[0]["id"] == "old"
    assert delivery.acked == ["delivery-1"]
