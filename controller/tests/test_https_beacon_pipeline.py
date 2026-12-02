"""Real controller/worker regression for response-obscured HTTPS beacons."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from c2hunter_analysis.domain import Flow
from fastapi.encoders import jsonable_encoder
from fastapi.testclient import TestClient
from test_result_publication import Delivery, seed

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.jobs import calculate
from c2hunter_controller.repositories import SQLiteRepository
from c2hunter_controller.schemas import AnalysisParameters

START = datetime(2026, 7, 20, tzinfo=UTC)
PEER = "203.0.113.44"


@pytest.fixture
def worker(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "sensor/worker/src"))
    from c2hunter_worker.analysis import execute_analysis

    return execute_analysis


def request(
    port: int = 443,
    *,
    peers: tuple[str, ...] = (PEER,),
    times: tuple[float, ...] = (0, 30, 60, 90, 120, 150),
    **options: Any,
) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    for peer in peers:
        for index, second in enumerate(times):
            outbound = Flow(
                "s1",
                START + timedelta(seconds=second),
                "10.0.0.1",
                peer,
                50000 + index,
                port,
                "TCP",
                "OUTBOUND",
                packet_count=3,
                total_bytes=240,
                payload_length=40,
                tcp_flags_observed=True,
                tcp_syn_count=1,
                tcp_syn_only_count=1,
                tcp_ack_count=2,
                tcp_ack_only_count=2,
            )
            inbound = Flow(
                "s1",
                outbound.timestamp + timedelta(seconds=1),
                peer,
                "10.0.0.1",
                port,
                outbound.source_port,
                "TCP",
                "INBOUND",
                packet_count=2,
                total_bytes=160,
                payload_length=40,
                tcp_flags_observed=True,
                tcp_syn_ack_count=1,
                tcp_ack_count=2,
                tcp_ack_only_count=1,
            )
            for flow in (outbound, inbound):
                records.append({**asdict(flow), "timestamp": flow.timestamp.isoformat()})
    return {
        "id": "job",
        "dataset_id": "https-beacon",
        "sensor_ids": ["s1"],
        "start_time": START.isoformat(),
        "end_time": (START + timedelta(minutes=5)).isoformat(),
        "internal_networks": ["10.0.0.0/8"],
        "analysis": AnalysisParameters(**options).model_dump(mode="json"),
        "flow_records": jsonable_encoder(records),
    }


def both_paths(payload: dict[str, Any], worker: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    original = deepcopy(payload["flow_records"])
    inline = calculate(payload, payload.get("allowlist"))
    remote = worker(payload)
    fields = ("candidate_ip", "score", "candidate_kind", "evidence", "adjustments")
    assert jsonable_encoder([{key: row[key] for key in fields} for row in inline]) == [
        {key: row[key] for key in fields} for row in remote["candidates"]
    ]
    assert payload["candidate_selection"] == remote["candidate_selection"]
    assert payload["flow_records"] == original
    return inline, remote


@pytest.mark.parametrize("port", [443, 8443])
@pytest.mark.parametrize("minimum", [0, 50])
def test_responses_preserve_beacon_score_in_controller_and_worker(
    worker: Any,
    port: int,
    minimum: int,
) -> None:
    rows, result = both_paths(request(port, minimum_candidate_score=minimum), worker)
    assert len(rows) == 1
    assert rows[0]["score"] >= 50
    evidence = {item["type"]: item for item in rows[0]["evidence"]}
    assert {"PERIODIC_BEACON", "SINGLE_HOST_BEACON", "TCP_SESSION_QUALITY"} <= evidence.keys()
    for kind in ("PERIODIC_BEACON", "SINGLE_HOST_BEACON"):
        assert evidence[kind]["metrics"]["period_seconds"] == 30
    assert ("NON_WELL_KNOWN_PORT" in evidence) is (port == 8443)
    assert result["candidate_selection"]["omitted_count"] == 0


def test_https_beacon_weights_change_real_score(worker: Any) -> None:
    ordinary, _ = both_paths(request(), worker)
    weighted, _ = both_paths(
        request(detector_weights={"periodic_beacon": 2.0, "single_host_composite_beacon": 2.0}),
        worker,
    )
    assert len(ordinary) == len(weighted) == 1
    assert 0 < ordinary[0]["score"] < weighted[0]["score"] <= 100


@pytest.mark.parametrize("short_period", [6.6, 7.0, 7.4])
def test_short_anchor_does_not_hide_existing_multihost_https_candidate(
    worker: Any,
    short_period: float,
) -> None:
    payload = request(minimum_candidate_score=50)
    records = []
    for host, period in [("10.0.0.1", short_period), ("10.0.0.2", 30), ("10.0.0.3", 30)]:
        stream = request(times=tuple(index * period for index in range(6)))
        records.extend(
            {**row, "source_ip": host}
            for row in stream["flow_records"]
            if row["direction"] == "OUTBOUND"
        )
    payload["flow_records"] = records
    rows, result = both_paths(payload, worker)
    assert len(rows) == 1
    assert rows[0]["score"] >= 50
    assert "PERIODIC_BEACON" in {item["type"] for item in rows[0]["evidence"]}
    assert result["candidate_selection"]["eligible_count"] == 1


def test_irregular_https_is_not_awarded_a_port_or_session_only_score(worker: Any) -> None:
    rows, result = both_paths(request(times=(0, 4, 49, 52, 130, 190)), worker)
    assert rows == []
    assert result["candidate_selection"]["eligible_count"] == 0


def test_https_beacons_still_obey_threshold_and_cap(worker: Any) -> None:
    peers = ("203.0.113.46", PEER, "203.0.113.45")
    payload = request(peers=peers, minimum_candidate_score=50, max_candidates=1)
    rows, result = both_paths(payload, worker)
    assert [row["candidate_ip"] for row in rows] == [PEER]
    assert result["candidate_selection"] == {
        "limit": 1,
        "eligible_count": 3,
        "selected_count": 1,
        "omitted_count": 2,
        "truncated": True,
    }
    payload["analysis"]["minimum_candidate_score"] = rows[0]["score"] + 1
    above, result = both_paths(payload, worker)
    assert above == []
    assert result["candidate_selection"]["eligible_count"] == 0
    assert result["candidate_selection"]["omitted_count"] == 0


def test_https_beacons_still_obey_explicit_allowlist(worker: Any) -> None:
    payload = request()
    payload["allowlist"] = [
        {
            "id": "trusted-peer",
            "type": "IP",
            "value": PEER,
            "description": "operator exemption",
            "enabled": True,
        }
    ]
    rows, result = both_paths(payload, worker)
    assert rows == []
    assert result["candidate_selection"]["eligible_count"] == 0


def test_https_worker_score_survives_sqlite_publication_and_api(
    worker: Any,
    tmp_path: Path,
) -> None:
    repository = SQLiteRepository(tmp_path / "https.db")
    original = seed(repository)
    original.update(request(minimum_candidate_score=50))
    repository.save_job(original)
    original_flows = deepcopy(original["flow_records"])
    delivery = Delivery()
    delivery.result["result"] = worker(original)
    application = create_app(Settings(environment="test"), repository, queue=delivery)
    assert application.state.process_results_once()
    application.state.wait_for_candidate_enrichment()
    with TestClient(application) as client:
        detail = client.get("/api/v1/analysis-jobs/job")
        assert detail.status_code == 200
        assert detail.json()["candidate_count"] == 1
        assert detail.json()["candidate_selection"]["selected_count"] == 1
        candidates = client.get("/api/v1/analysis-jobs/job/candidates")
        assert candidates.status_code == 200
        rows = candidates.json()["items"]
        assert len(rows) == 1
        assert rows[0]["candidate_ip"] == PEER
        assert rows[0]["score"] >= 50
    saved = repository.get_job("job")
    assert saved is not None
    assert saved["flow_records"] == original_flows
    assert delivery.acked == ["delivery-1"]
