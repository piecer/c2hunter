"""Single-IP policy runs identically in the controller and actual worker."""

from copy import deepcopy
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_https_beacon_pipeline import PEER, both_paths, request

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.jobs import build_job
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import SQLiteRepository
from c2hunter_controller.schemas import AnalysisJobCreate


@pytest.fixture
def worker(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "sensor/worker/src"))
    from c2hunter_worker.analysis import execute_analysis

    return execute_analysis


def scoped_payload(port=443, target="10.0.0.1"):
    payload = request(port, single_host_detection_enabled=True, minimum_candidate_score=50)
    # A second host contacts both the same peer and a distinct beacon peer.
    other = request(port, peers=(PEER, "203.0.113.45"))
    for row in other["flow_records"]:
        for key in ("source_ip", "destination_ip"):
            if row[key] == "10.0.0.1":
                row[key] = "10.0.0.2"
    payload["flow_records"].extend(other["flow_records"])
    payload["analysis"]["target_ip"] = target
    return payload


@pytest.mark.parametrize("port", [22, 53, 80, 123, 443, 993, 8443])
def test_only_selected_host_contributes_candidates_on_standard_and_high_ports(worker, port):
    payload = scoped_payload(port)
    before = deepcopy(payload["flow_records"])
    rows, result = both_paths(payload, worker)
    assert [row["candidate_ip"] for row in rows] == [PEER]
    assert rows[0]["score"] >= 50
    for item in rows[0]["evidence"]:
        assert item["hosts"] == ("10.0.0.1",)
    assert result["candidate_selection"]["eligible_count"] == 1
    assert payload["flow_records"] == before


def test_external_target_selects_only_that_peer_and_clear_restores_retained_candidates(worker):
    payload = scoped_payload(target="203.0.113.45")
    scoped, _ = both_paths(payload, worker)
    assert [row["candidate_ip"] for row in scoped] == ["203.0.113.45"]
    payload["analysis"]["target_ip"] = None
    restored, _ = both_paths(payload, worker)
    assert {row["candidate_ip"] for row in restored} == {PEER, "203.0.113.45"}


def test_unobserved_target_cannot_fall_back_to_all_traffic(worker):
    payload = scoped_payload(target="10.0.0.99")
    rows, remote = both_paths(payload, worker)
    assert rows == []
    assert remote["candidate_selection"]["eligible_count"] == 0


def test_target_survives_queued_worker_publication_and_reanalysis_clear(worker, tmp_path):
    repository = SQLiteRepository(tmp_path / "target.db")
    fixture = scoped_payload()
    for record in fixture["flow_records"]:
        record.pop("attack_target_ip")
        record["tcp_syn_count"] = record["tcp_syn_only_count"] + record["tcp_syn_ack_count"]
    source = build_job(
        AnalysisJobCreate.model_validate(
            {
                **{key: value for key, value in fixture.items() if key not in {"id", "dataset_id"}},
                "name": "single-IP retained source",
                "idempotency_key": "target-source",
                "mode": "HISTORICAL",
                "capture": {"max_packets": 10000, "directions": ["INBOUND", "OUTBOUND"]},
            }
        )
    )
    source["status"] = "COMPLETED"
    source["capture_incomplete"] = True
    source["capture_limit"] = {"discarded_packets": 17}
    repository.save_job(source)
    original = deepcopy(repository.get_job(source["id"]))
    assert original is not None
    queue = MemoryControllerQueue()
    application = create_app(
        Settings(environment="test", inline_flow_records_enabled=False), repository, queue=queue
    )
    try:
        with TestClient(application) as client:
            for key, override, expected in [
                ("inherit", {}, {PEER}),
                ("replace", {"target_ip": "203.0.113.45"}, {"203.0.113.45"}),
                ("clear", {"target_ip": None}, {PEER, "203.0.113.45"}),
            ]:
                response = client.post(
                    f"/api/v1/analysis-jobs/{source['id']}/reanalyze",
                    json={"idempotency_key": key, **override},
                )
                assert response.status_code == 201, response.text
                child = response.json()
                queued = queue.jobs.pop(0)
                payload = queued["payload"]
                assert payload["flow_records"] == original["flow_records"]
                result = worker(payload)
                assert {row["candidate_ip"] for row in result["candidates"]} == expected
                queue.results.append(
                    {
                        "receipt": f"target-{key}",
                        "job_id": child["id"],
                        "status": "COMPLETED",
                        "result": result,
                    }
                )
                assert application.state.process_results_once()
                application.state.wait_for_candidate_enrichment()
                detail = client.get(f"/api/v1/analysis-jobs/{child['id']}").json()
                assert detail["status"] == "COMPLETED"
                assert detail["flow_count"] == len(original["flow_records"])
                assert detail["capture_incomplete"] is True
                assert detail["capture_limit"] == source["capture_limit"]
                candidates = client.get(f"/api/v1/analysis-jobs/{child['id']}/candidates").json()[
                    "items"
                ]
                assert {row["candidate_ip"] for row in candidates} == expected
                assert repository.get_job(source["id"]) == original
    finally:
        repository.close()
