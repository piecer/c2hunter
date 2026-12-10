"""Candidate drilldown can opt into analysis scope without narrowing raw browsing."""

from copy import deepcopy

import pytest
from test_analysis_job_api import api, payload
from test_target_ip_job_investigation import PEER, source

from c2hunter_controller.repositories import MemoryRepository


@pytest.mark.parametrize("target", ["10.0.0.1", None, "192.0.2.200"])
def test_flow_drilldown_opt_in_intersects_target_and_preserves_default_raw_browse(target):
    repository = MemoryRepository()
    client = api(repository)
    raw = source(target)
    for row in raw["flow_records"]:
        row.pop("attack_target_ip", None)
        row["tcp_syn_count"] = row["tcp_syn_only_count"] + row["tcp_syn_ack_count"]
    request = payload(flows=raw["flow_records"])
    request["analysis"] = raw["analysis"]
    response = client.post("/api/v1/analysis-jobs", json=request)
    assert response.status_code == 201, response.text
    job_id = response.json()["id"]
    before = deepcopy(repository.get_job(job_id))
    url = f"/api/v1/analysis-jobs/{job_id}/flows"
    broad = client.get(url, params={"candidate_ip": PEER}).json()
    assert broad["total"] == 24
    assert client.get(url).json()["total"] == 36
    selected = client.get(url, params={"candidate_ip": PEER, "analysis_scope": "true"}).json()
    assert selected["total"] == (24 if target is None else 12 if target == "10.0.0.1" else 0)
    if selected["items"]:
        assert {row["direction"] for row in selected["items"]} == {"INBOUND", "OUTBOUND"}
        assert {row["flow_id"] for row in selected["items"]} <= {
            row["flow_id"] for row in broad["items"]
        }
    assert client.get(url, params={"candidate_ip": PEER, "analysis_scope": "false"}).json() == broad
    assert repository.get_job(job_id) == before
