"""Exercise host-local policy with the real controller and sensor worker."""

from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_https_beacon_pipeline import PEER, both_paths, request
from test_result_publication import Delivery, seed

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import SQLiteRepository


@pytest.fixture
def worker(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "sensor/worker/src"))
    from c2hunter_worker.analysis import execute_analysis

    return execute_analysis


def test_opt_in_recovers_one_sided_https_beacon_at_default_live_threshold(worker: Any) -> None:
    payload = request(minimum_candidate_score=50)
    payload["flow_records"] = [
        row for row in payload["flow_records"] if row["direction"] == "OUTBOUND"
    ]
    baseline, _ = both_paths(payload, worker)
    assert baseline == []
    payload["analysis"]["single_host_detection_enabled"] = True
    rows, _ = both_paths(payload, worker)
    assert len(rows) == 1
    assert rows[0]["candidate_ip"] == PEER
    assert rows[0]["score"] == 55
    assert not any(item["kind"] == "SINGLE_HOST" for item in rows[0]["adjustments"])
    assert any(item["kind"] == "SINGLE_HOST_HUNTING_MODE" for item in rows[0]["adjustments"])


def test_shared_https_peer_keeps_exact_host_local_support_in_both_paths(worker: Any) -> None:
    payload = request(minimum_candidate_score=50)
    other = request(times=(0, 1, 8, 50, 120, 240))
    for row in other["flow_records"]:
        side = "source_ip" if row["direction"] == "OUTBOUND" else "destination_ip"
        row[side] = "10.0.0.2"
    payload["flow_records"].extend(other["flow_records"])
    baseline, _ = both_paths(payload, worker)
    assert baseline == []
    payload["analysis"]["single_host_detection_enabled"] = True
    rows, _ = both_paths(payload, worker)
    assert len(rows) == 1
    composite = next(item for item in rows[0]["evidence"] if item["type"] == "SINGLE_HOST_BEACON")
    assert composite["hosts"] == ("10.0.0.1",)
    assert composite["metrics"]["sample_count"] == 6
    assert composite["metrics"]["service_port"] == 443
    assert rows[0]["score"] >= 50


@pytest.mark.parametrize("times", [(0, 1, 8, 50, 120, 240), (0, 30, 60, 90)])
def test_host_option_does_not_turn_irregular_or_short_https_into_candidates(
    worker: Any, times: tuple[int, ...]
) -> None:
    payload = request(times=times)
    payload["analysis"]["single_host_detection_enabled"] = True
    rows, result = both_paths(payload, worker)
    assert rows == []
    assert result["candidate_selection"]["eligible_count"] == 0


def test_host_mode_preserves_allowlist_threshold_cap_weights_and_high_volume_policy(
    worker: Any,
) -> None:
    payload = request(peers=(PEER, "203.0.113.45"), minimum_candidate_score=50, max_candidates=1)
    payload["analysis"]["single_host_detection_enabled"] = True
    rows, result = both_paths(payload, worker)
    assert len(rows) == 1
    assert result["candidate_selection"]["eligible_count"] == 2
    assert result["candidate_selection"]["omitted_count"] == 1
    score = rows[0]["score"]
    above = deepcopy(payload)
    above["analysis"]["minimum_candidate_score"] = score + 1
    assert both_paths(above, worker)[0] == []
    trusted = deepcopy(payload)
    trusted["allowlist"] = [
        {"type": "CIDR", "value": "203.0.113.0/24", "description": "operator exemption"}
    ]
    assert both_paths(trusted, worker)[0] == []
    weighted = deepcopy(payload)
    weighted["analysis"]["detector_weights"]["single_host_composite_beacon"] = 0
    assert both_paths(weighted, worker)[0] == []
    capped = deepcopy(payload)
    capped["analysis"]["high_volume_tcp_session_packet_threshold"] = 1
    assert both_paths(capped, worker)[0] == []


def test_host_scoped_worker_evidence_survives_sqlite_publication_and_public_api(
    worker: Any, tmp_path: Path
) -> None:
    repository = SQLiteRepository(tmp_path / "single-host.db")
    job = seed(repository)
    job.update(request(minimum_candidate_score=50))
    job["analysis"]["single_host_detection_enabled"] = True
    job["flow_records"] = [row for row in job["flow_records"] if row["direction"] == "OUTBOUND"]
    repository.save_job(job)
    original = deepcopy(job["flow_records"])
    delivery = Delivery()
    delivery.result["result"] = worker(job)
    application = create_app(Settings(environment="test"), repository, queue=delivery)
    assert application.state.process_results_once()
    application.state.wait_for_candidate_enrichment()
    with TestClient(application) as client:
        detail = client.get("/api/v1/analysis-jobs/job")
        assert detail.status_code == 200
        assert detail.json()["analysis"]["single_host_detection_enabled"] is True
        response = client.get("/api/v1/analysis-jobs/job/candidates")
        assert response.status_code == 200
        candidates = response.json()["items"]
        assert len(candidates) == 1
        assert candidates[0]["score"] == 55
        evidence = next(
            item for item in candidates[0]["evidence"] if item["type"] == "SINGLE_HOST_BEACON"
        )
        assert evidence["metrics"]["internal_host"] == "10.0.0.1"
        assert evidence["metrics"]["detection_scope"] == "HOST"
        assert evidence["metrics"]["service_port"] == 443
        assert evidence["warnings"] == [
            "single_host_hunting_mode",
            "benign_periodic_traffic_possible",
        ]
    saved = repository.get_job("job")
    assert saved is not None
    assert saved["flow_records"] == original
    assert delivery.acked == ["delivery-1"]
