from unittest.mock import patch

import pytest
from test_analysis_history_pcap_api import _pcap_for_packets, _udp_packet
from test_analysis_job_api import api, payload, synthetic_flows


def test_inline_api_persists_only_highest_ranked_candidates_and_selection_counts():
    client = api()
    flows = [
        {**flow, "destination_ip": address}
        for address in ("203.0.113.79", "203.0.113.78", "203.0.113.77")
        for flow in synthetic_flows()
    ]
    request = payload(flows=flows, key="capped-inline")
    analysis = request["analysis"]
    assert isinstance(analysis, dict)
    analysis["max_candidates"] = 2
    response = client.post("/api/v1/analysis-jobs", json=request)
    assert response.status_code == 201, response.text
    job = response.json()
    assert job["analysis"]["max_candidates"] == 2
    assert job["candidate_count"] == 2
    assert job["candidate_selection"] == {
        "limit": 2,
        "eligible_count": 3,
        "selected_count": 2,
        "omitted_count": 1,
        "truncated": True,
    }
    candidates = client.get(f"/api/v1/analysis-jobs/{job['id']}/candidates").json()
    assert candidates["total"] == 2
    assert {row["candidate_ip"] for row in candidates["items"]} == {
        "203.0.113.77",
        "203.0.113.78",
    }
    stored = client.get(f"/api/v1/analysis-jobs/{job['id']}").json()
    assert stored["candidate_selection"] == job["candidate_selection"]


@pytest.mark.parametrize("value", [0, -1, 10001, True, 1.5, "2", None])
def test_invalid_candidate_limit_is_rejected_before_job_allocation(value):
    client = api()
    request = payload(key="invalid-cap")
    analysis = request["analysis"]
    assert isinstance(analysis, dict)
    analysis["max_candidates"] = value
    with patch("c2hunter_controller.app.build_job") as allocate:
        response = client.post("/api/v1/analysis-jobs", json=request)
    assert response.status_code == 422
    allocate.assert_not_called()


def test_reanalysis_inherits_or_overrides_limit_and_recomputes_selection():
    client = api()
    flows = [
        {**flow, "destination_ip": address}
        for address in ("203.0.113.79", "203.0.113.78", "203.0.113.77")
        for flow in synthetic_flows()
    ]
    request = payload(flows=flows, key="cap-parent")
    analysis = request["analysis"]
    assert isinstance(analysis, dict)
    analysis["max_candidates"] = 2
    source = client.post("/api/v1/analysis-jobs", json=request).json()
    url = f"/api/v1/analysis-jobs/{source['id']}/reanalyze"
    inherited = client.post(url, json={"idempotency_key": "cap-inherited"})
    assert inherited.status_code == 201
    assert inherited.json()["analysis"]["max_candidates"] == 2
    assert inherited.json()["candidate_selection"] == source["candidate_selection"]
    changed = client.post(url, json={"idempotency_key": "cap-changed", "max_candidates": 1})
    assert changed.status_code == 201, changed.text
    child = changed.json()
    assert child["dataset_id"] == source["dataset_id"]
    assert child["candidate_count"] == 1
    assert child["analysis"]["max_candidates"] == 1
    assert child["candidate_selection"]["eligible_count"] == 3
    assert child["candidate_selection"]["omitted_count"] == 2
    assert client.get(f"/api/v1/analysis-jobs/{source['id']}/candidates").json()["total"] == 2


def test_single_request_pcap_upload_applies_query_candidate_limit():
    client = api()
    capture = _pcap_for_packets(
        [
            _udp_packet(f"10.0.0.{host}", address, 50000 + host, host)
            for address in ("203.0.113.79", "203.0.113.78", "203.0.113.77")
            for host in range(1, 4)
        ]
    )
    response = client.post(
        "/api/v1/pcap-analysis-jobs",
        params={"name": "limited-pcap", "filename": "capture.pcap", "max_candidates": 1},
        content=capture,
        headers={"content-type": "application/vnd.tcpdump.pcap"},
    )
    assert response.status_code == 201, response.text
    job = response.json()
    assert job["analysis"]["max_candidates"] == 1
    assert job["candidate_count"] == 1
    assert job["candidate_selection"]["eligible_count"] == 3
    assert job["candidate_selection"]["omitted_count"] == 2


def test_two_stage_pcap_upload_snapshots_candidate_limit():
    client = api()
    response = client.post(
        "/api/v1/pcap-analysis-jobs/initiate",
        json={
            "name": "limited-staged-pcap",
            "filename": "capture.pcap",
            "idempotency_key": "limited-staged-pcap",
            "analysis_module": "c2",
            "internal_networks": ["10.0.0.0/8"],
            "analysis": {"module": "c2", "max_candidates": 3},
        },
    )
    assert response.status_code == 201, response.text
    job = response.json()
    assert job["analysis"]["max_candidates"] == 3
    stored = client.get(f"/api/v1/analysis-jobs/{job['id']}").json()
    assert stored["analysis"]["max_candidates"] == 3
