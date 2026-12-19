"""C2 observations must match the controller's immutable input, never just the worker."""

from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_result_publication import Delivery, seed

from c2hunter_controller.app import _public_job, create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.job_publication import bind_publication
from c2hunter_controller.jobs import StateMachine
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.result_publication import bind_results

VERSION = "c2-observation-v1"
SUMMARY = {
    "version": VERSION,
    "rows": 1,
    "legacy": 0,
    "packet": 0,
    "aggregate": 1,
    "complete": 1,
    "sampled": 0,
    "unsupported": 0,
    "limited": 0,
    "payload_packets": 1,
    "retained_packets": 1,
    "bursts": 1,
    "headers": 1,
    "incomplete": 0,
    "opaque": 0,
    "dns_queries": 1,
    "dns_responses": 0,
    "http_requests": 0,
    "http_responses": 0,
    "tls_clients": 0,
    "tls_servers": 0,
}


def admitted_job(repo: MemoryRepository) -> dict[str, Any]:
    job = seed(repo)
    job.update(
        flow_count=1,
        packet_count=1,
        c2_observation_version=VERSION,
        expected_c2_observations=SUMMARY.copy(),
    )
    return repo.save_job(job)


def test_forged_worker_summary_fails_before_candidate_publication() -> None:
    repo = MemoryRepository()
    admitted_job(repo)
    delivery = Delivery()
    # Internally consistent, but for different evidence than the admitted input.
    delivery.result["result"]["c2_observations"] = {**SUMMARY, "dns_queries": 0, "dns_responses": 1}
    app = create_app(Settings(environment="test"), repo, queue=delivery)
    assert app.state.process_results_once()
    saved = repo.get_job_summary("job")
    assert saved is not None and saved["status"] == "FAILED"
    assert saved["error_code"] == "INVALID_C2_RESULT"
    assert "c2_observations" not in saved and "candidate_selection" not in saved
    assert repo.get_candidates("job")[0]["id"] == "old"
    assert delivery.acked == ["delivery-1"]


@pytest.mark.parametrize(
    ("saved_fields", "worker_fields"),
    [
        ({}, {}),
        ({}, {"c2_observations": None}),
        ({}, {"c2_observations": []}),
        ({}, {"c2_observations": {**SUMMARY, "opaque": False}}),
        ({}, {"c2_observations": {**SUMMARY, "rows": 1.0}}),
        ({}, {"c2_observations": {**SUMMARY, "version": "unknown"}}),
        ({}, {"c2_observations": {**SUMMARY, "raw": "not approved"}}),
        ({}, {"c2_observations": {k: v for k, v in SUMMARY.items() if k != "limited"}}),
        ({"flow_count": 2}, {"c2_observations": SUMMARY}),
        (
            {"flow_count": 2, "expected_c2_observations": {**SUMMARY, "rows": 2, "legacy": 1}},
            {"c2_observations": {**SUMMARY, "rows": 2, "legacy": 1}},
        ),  # The job's one packet cannot account for two flow rows.
        ({"flow_count": True}, {"c2_observations": SUMMARY}),
        ({"packet_count": 0}, {"c2_observations": SUMMARY}),
        ({"packet_count": 1.0}, {"c2_observations": SUMMARY}),
        ({}, {"c2_observations": SUMMARY, "candidate_selection": None}),
        ({"c2_observation_version": "unknown"}, {"c2_observations": SUMMARY}),
        ({"analysis": {"module": "network_anomaly"}}, {"c2_observations": SUMMARY}),
        ({"expected_c2_observations": None}, {"c2_observations": None}),
    ],
)
def test_invalid_observation_result_is_terminal_and_acknowledged(
    saved_fields: dict[str, Any], worker_fields: dict[str, Any]
) -> None:
    repo = MemoryRepository()
    repo.save_job({**admitted_job(repo), **saved_fields})
    delivery = Delivery()
    delivery.result["result"].update(network_anomaly={}, **worker_fields)
    publication = bind_publication(repo, None)
    processing = bind_results(
        repo,
        delivery,
        Settings(environment="test"),
        StateMachine(),
        publication.finish,
        publication.complete,
        lambda *_: pytest.fail("unexpected enrichment"),
        publication.terminal,
        lambda _: pytest.fail("unexpected dispatch"),
        lambda: False,
        clock=lambda: datetime.now(UTC),
        iso_parser=lambda: datetime.fromisoformat,
    )
    assert processing.process_once()
    saved = repo.get_job_summary("job")
    assert saved is not None and saved["status"] == "FAILED"
    assert saved["error_code"] == "INVALID_C2_RESULT"
    assert "c2_observations" not in saved and "candidate_selection" not in saved
    assert repo.get_candidates("job")[0]["id"] == "old"
    assert delivery.acked == ["delivery-1"]


@pytest.mark.parametrize("value", [None, SUMMARY])
def test_legacy_job_rejects_unexpected_observation_result(value: object) -> None:
    repo = MemoryRepository()
    seed(repo)
    delivery = Delivery()
    delivery.result["result"]["c2_observations"] = value
    app = create_app(Settings(environment="test"), repo, queue=delivery)
    assert app.state.process_results_once()
    saved = repo.get_job_summary("job")
    assert saved is not None and saved["error_code"] == "INVALID_C2_RESULT"
    assert delivery.acked == ["delivery-1"]


@pytest.mark.parametrize("status,module", [("FAILED", "c2"), ("COMPLETED", "network_anomaly")])
def test_public_projection_hides_misplaced_observation_fields(status: str, module: str) -> None:
    job = admitted_job(MemoryRepository())
    job.update(status=status, analysis={"module": module}, c2_observations=SUMMARY)
    private = {"expected_c2_observations", "c2_observation_version", "c2_observations"}
    assert not private & _public_job(job).keys()
    assert private <= job.keys()


def test_malformed_non_c2_result_keeps_its_own_error_code() -> None:
    repo = MemoryRepository()
    repo.save_job({**seed(repo), "analysis": {"module": "ddos_attack"}})
    delivery = Delivery()
    delivery.result["result"] = None
    app = create_app(Settings(environment="test"), repo, queue=delivery)
    assert app.state.process_results_once()
    saved = repo.get_job_summary("job")
    assert saved and saved["error_code"] == "INVALID_DDOS_RESULT"
    assert delivery.acked == ["delivery-1"]


def test_only_completed_detail_publishes_the_admitted_observations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = MemoryRepository()
    admitted_job(repo)
    delivery = Delivery()
    delivery.result["result"]["c2_observations"] = SUMMARY.copy()
    app = create_app(Settings(environment="test"), repo, queue=delivery)
    client = TestClient(app)
    jobs = "/api/v1/analysis-jobs"
    private = {"expected_c2_observations", "c2_observation_version"}
    assert not (private | {"c2_observations"}) & client.get(jobs + "/job").json().keys()
    with monkeypatch.context() as patch:
        patch.setattr(repo, "get_job", lambda *_: pytest.fail("unexpected flow hydration"))
        assert app.state.process_results_once()
    app.state.wait_for_candidate_enrichment()
    delivery.result["result"]["c2_observations"]["rows"] = 100
    assert app.state.process_results_once()
    detail = client.get(jobs + "/job").json()
    assert detail["status"] == "COMPLETED" and detail["c2_observations"] == SUMMARY
    assert not private & detail.keys()
    for view in ("default", "history"):
        (listed,) = client.get(jobs, params={"view": view}).json()["items"]
        assert not (private | {"c2_observations"}) & listed.keys()
    assert repo.get_candidates("job")[0]["id"] == "new"
    assert delivery.acked == ["delivery-1", "delivery-1"]
