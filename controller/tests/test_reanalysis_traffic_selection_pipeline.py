"""HTTP-selected raw inputs through SQLite, real worker and publication."""

from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_https_beacon_pipeline import PEER, START, both_paths, request

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.jobs import build_job
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import SQLiteRepository
from c2hunter_controller.schemas import AnalysisJobCreate


@pytest.fixture
def worker(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "sensor/worker/src"))
    from c2hunter_worker.analysis import execute_analysis

    return execute_analysis


def test_selected_raw_snapshot_exceeds_page_and_survives_real_worker_publication(
    worker: Any, tmp_path: Path
) -> None:
    path = tmp_path / "selected-input.db"
    repository = SQLiteRepository(path)
    fixture = request(
        peers=(PEER, "203.0.113.45"),
        times=tuple(index * 30 for index in range(30)),
        single_host_detection_enabled=True,
        minimum_candidate_score=50,
    )
    fixture["end_time"] = (START + timedelta(minutes=20)).isoformat()
    # Analysis Flow adds a derived target, which is not part of ingestion FlowRecord.
    for record in fixture["flow_records"]:
        assert record.pop("attack_target_ip") is None
        # Admission totals include the SYN bit on the synthetic SYN+ACK response.
        record["tcp_syn_count"] = record["tcp_syn_only_count"] + record["tcp_syn_ack_count"]
    source = build_job(
        AnalysisJobCreate.model_validate(
            {
                **{key: value for key, value in fixture.items() if key not in {"id", "dataset_id"}},
                "name": "synthetic completed source",
                "idempotency_key": "filter-pipeline-source",
                "mode": "HISTORICAL",
                "capture": {
                    "max_packets": 10000,
                    "directions": ["INBOUND", "OUTBOUND"],
                    "protocols": ["TCP"],
                },
            }
        )
    )
    source["status"] = "COMPLETED"
    source["completed_at"] = source["end_time"]
    source["capture_incomplete"] = True
    source["capture_limit"] = {"discarded_packets": 17}
    repository.save_job(source)
    original = deepcopy(repository.get_job(source["id"]))
    assert original is not None
    expected = [
        row for row in original["flow_records"] if PEER in (row["source_ip"], row["destination_ip"])
    ]
    assert len(expected) > 50
    queue = MemoryControllerQueue()
    application = create_app(
        Settings(environment="test", inline_flow_records_enabled=False),
        repository,
        queue=queue,
    )
    client = TestClient(application)
    response = client.post(
        f"/api/v1/analysis-jobs/{source['id']}/reanalyze",
        json={
            "idempotency_key": "filter-pipeline-child",
            "traffic_selection": {
                "include_filters": [{"candidate_ip": PEER, "protocol": "TCP", "port": 443}],
                "exclude_filters": [],
            },
        },
    )
    assert response.status_code == 201, response.text
    child = response.json()
    assert child["status"] == "ANALYZING"
    assert child["dataset_id"] == source["dataset_id"]
    assert child["parent_job_id"] == source["id"]
    assert child["flow_count"] == len(expected)
    assert child["packet_count"] == sum(row["packet_count"] for row in expected)
    assert child["traffic_selection"]["source_flow_count"] == len(original["flow_records"])
    assert child["traffic_selection"]["selected_flow_count"] == len(expected)
    assert child["capture_incomplete"] is True
    assert child["capture_limit"] == source["capture_limit"]
    assert child["capture"] == source["capture"]
    assert "reanalysis_request_binding" not in child
    assert len(queue.jobs) == 1
    assert queue.jobs[0]["payload"]["flow_records"] == expected

    selected = repository.get_job(child["id"])
    assert selected is not None
    assert selected["flow_records"] == expected
    assert {row["direction"] for row in selected["flow_records"]} == {"INBOUND", "OUTBOUND"}
    rows, result = both_paths(selected, worker)
    assert [row["candidate_ip"] for row in rows] == [PEER]
    queue.results.append(
        {
            "receipt": "filtered-real-worker-result",
            "job_id": child["id"],
            "status": "COMPLETED",
            "result": result,
        }
    )
    assert application.state.process_results_once()
    application.state.wait_for_candidate_enrichment()
    detail = client.get(f"/api/v1/analysis-jobs/{child['id']}").json()
    assert detail["status"] == "COMPLETED"
    assert detail["traffic_selection"] == child["traffic_selection"]
    candidates = client.get(f"/api/v1/analysis-jobs/{child['id']}/candidates").json()
    assert [row["candidate_ip"] for row in candidates["items"]] == [PEER]
    assert client.get(f"/api/v1/analysis-jobs/{child['id']}/flows").json()["total"] == len(expected)
    assert repository.get_job(source["id"]) == original
    repository.close()

    reopened = SQLiteRepository(path)
    try:
        reopened_child = reopened.get_job(child["id"])
        assert reopened_child is not None
        assert reopened_child["flow_records"] == expected
        assert reopened.get_job(source["id"]) == original
        assert reopened_child["traffic_selection"] == child["traffic_selection"]
    finally:
        reopened.close()
