"""Ownership and snapshot boundaries for C2 observations."""

from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_capture_delivery_store import live_job
from test_capture_publication import snapshot, uploading
from test_durable_pipeline import flow, job_payload
from test_observation_publication import SUMMARY, VERSION

from c2hunter_controller.app import create_app
from c2hunter_controller.capture_publication import completion_binding, publish_capture
from c2hunter_controller.config import Settings
from c2hunter_controller.jobs import build_job, calculate
from c2hunter_controller.observation_publication import freeze_observations, pin_live_observations
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import AnalysisJobCreate

JOBS = "/api/v1/analysis-jobs"
PIN = "c2_observation_version"
EXPECTED = "expected_c2_observations"
PUBLIC = "c2_observations"
DNS = (
    '{"v":1,"kind":"AGGREGATE","state":"COMPLETE","payload_packets":1,'
    '"bursts":[[0,0,1,28]],"parser":"HEADER","meta":["DNS_QUERY",1,0]}'
)


def observed() -> dict[str, Any]:
    return {**flow(), "protocol": "UDP", "destination_port": 53, "c2_observation": DNS}


def client_for(repo: MemoryRepository, *, inline: bool, enabled: bool) -> TestClient:
    config = Settings(
        environment="test", inline_flow_records_enabled=inline, c2_observations_enabled=enabled
    )
    return TestClient(create_app(config, repo, queue=MemoryControllerQueue()))


def test_capture_version_cannot_change_between_admission_and_publication() -> None:
    repo = MemoryRepository()
    before = uploading(repo, live_job(repo))
    prepared = snapshot(before)
    assert publish_capture(repo, before, {**prepared, PIN: VERSION}, None) is None
    assert completion_binding(before) != completion_binding({**before, PIN: VERSION})
    assert repo.get_job(before["id"]) == before


def test_live_pins_once_and_only_for_enabled_sensor_c2() -> None:
    repo = MemoryRepository()
    repo.upsert_sensor({"sensor_id": "s1"})
    enabled = client_for(repo, inline=False, enabled=True)
    disabled = client_for(repo, inline=False, enabled=False)
    payload = {**job_payload(), "mode": "LIVE"}
    response = enabled.post(JOBS, json=payload)
    assert response.status_code == 201
    public = response.json()
    assert PIN not in public and public["status"] == "CAPTURING"
    original = repo.get_job_summary(public["id"])
    assert original and original[PIN] == VERSION
    assert disabled.post(JOBS, json=payload).json() == public
    assert repo.get_job_summary(public["id"]) == original
    for client, key, changes in [
        (disabled, "off", {}),
        (enabled, "other", {"analysis": {"module": "network_anomaly"}}),
        (enabled, "historical", {"mode": "HISTORICAL"}),
        (client_for(repo, inline=True, enabled=True), "inline", {"flow_records": [flow()]}),
    ]:
        body = {**payload, "idempotency_key": key, **changes}
        created = client.post(JOBS, json=body)
        assert created.status_code == 201, created.text
        saved = repo.get_job_summary(created.json()["id"])
        assert saved and PIN not in saved


@pytest.mark.parametrize("module", ["c2", "network_anomaly"])
def test_inline_observation_rejected_even_on_replay(module: str) -> None:
    repo = MemoryRepository()
    repo.upsert_sensor({"sensor_id": "s1"})
    client = client_for(repo, inline=True, enabled=True)
    body = {**job_payload(), "mode": "LIVE", "analysis": {"module": module}}
    assert client.post(JOBS, json=body).status_code == 201
    original = repo.list_jobs()
    for key in (body["idempotency_key"], "new"):
        rejected = client.post(
            JOBS, json={**body, "idempotency_key": key, "flow_records": [observed()]}
        )
        assert rejected.status_code == 422
        assert rejected.json()["error"]["code"] == "INLINE_C2_OBSERVATION_FORBIDDEN"
        assert "DNS_QUERY" not in rejected.text
    assert repo.list_jobs() == original


def source_job(repo: MemoryRepository) -> dict[str, Any]:
    request = {**job_payload(), "mode": "LIVE", "flow_records": [flow()]}
    parent = build_job(AnalysisJobCreate.model_validate(request))
    parent.update(status="COMPLETED", c2_observation_version=VERSION)
    parent["flow_records"].append({**observed(), "destination_ip": "203.0.113.2"})
    parent.update(flow_count=2, packet_count=2)
    parent[EXPECTED] = parent[PUBLIC] = {**SUMMARY, "rows": 2, "legacy": 1}
    return repo.save_job(parent)


def test_selection_without_observations_inherits_pin_not_parent_totals() -> None:
    repo = MemoryRepository()
    parent = source_job(repo)
    client = client_for(repo, inline=False, enabled=False)
    selected = client.post(
        f"{JOBS}/{parent['id']}/reanalyze",
        json={
            "idempotency_key": "exclude-observed",
            "traffic_selection": {"include_filters": [{"protocol": "TCP"}]},
        },
    )
    assert selected.status_code == 201, selected.text
    child = repo.get_job(selected.json()["id"])
    assert child is not None and child["flow_count"] == 1
    assert child[PIN] == VERSION
    assert EXPECTED not in child and PUBLIC not in child
    assert PIN not in selected.json() and EXPECTED not in selected.json()
    assert repo.get_job(parent["id"]) == parent


def test_live_publication_uses_the_post_cut_rows_not_stale_counters() -> None:
    repo = MemoryRepository()
    started = live_job(repo)
    started[PIN] = VERSION
    repo.save_job(started)
    before = uploading(repo, started)
    prepared = snapshot(before)
    prepared[EXPECTED] = prepared[PUBLIC] = SUMMARY.copy()
    saved = publish_capture(repo, before, prepared, None)
    assert saved and saved[PIN] == VERSION
    assert EXPECTED not in saved and PUBLIC not in saved
    assert repo.get_job(before["id"]) == saved


def test_reanalysis_refuses_invalid_observation_version_before_reservation() -> None:
    repo = MemoryRepository()
    root = source_job(repo)
    root[PIN] = "unknown"
    repo.save_job(root)
    client = client_for(repo, inline=False, enabled=False)
    reply = client.post(
        f"{JOBS}/{root['id']}/reanalyze",
        json={
            "idempotency_key": "bad-source",
            "traffic_selection": {"include_filters": [{"protocol": "TCP"}]},
        },
    )
    assert reply.status_code == 409
    assert reply.json()["error"]["code"] == "REANALYSIS_SOURCE_INVALID"
    assert repo.get_job_by_idempotency("bad-source") is None


def test_inline_calculation_cannot_reuse_a_summary_after_excluding_observed_rows() -> None:
    job = source_job(MemoryRepository())
    job["flow_records"].pop()
    job.update(flow_count=1, packet_count=1)
    calculate(job)
    assert PUBLIC not in job and EXPECTED not in job


def test_corrupt_retained_observation_is_not_a_server_error_or_a_replay() -> None:
    repo = MemoryRepository()
    parent = source_job(repo)
    parent["flow_records"][1]["c2_observation"] = "invalid-observation-canary"
    repo.save_job(parent)
    client = TestClient(
        create_app(Settings(environment="test"), repo, queue=MemoryControllerQueue()),
        raise_server_exceptions=False,
    )
    response = client.post(f"{JOBS}/{parent['id']}/reanalyze", json={"idempotency_key": "corrupt"})
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "REANALYSIS_SOURCE_INVALID"
    assert "invalid-observation-canary" not in response.text
    assert repo.get_job_by_idempotency("corrupt") is None


def test_unpinned_observations_and_wrong_module_cannot_be_frozen() -> None:
    job = source_job(MemoryRepository())
    del job[PIN]
    pin_live_observations(job, enabled=False)
    assert PIN not in job
    with pytest.raises(ValueError, match="pinned"):
        freeze_observations(job)
    pin_live_observations(job, enabled=True)
    assert PIN not in job  # A completed dataset cannot opt in retroactively.
    job[PIN] = VERSION
    job["analysis"]["module"] = "network_anomaly"
    with pytest.raises(ValueError, match="policy"):
        freeze_observations(job)
    del job[PIN]
    pin_live_observations(job, enabled=True)
    assert PIN not in job


def test_only_fresh_live_sensor_proposals_can_acquire_the_pin() -> None:
    job = build_job(AnalysisJobCreate.model_validate({**job_payload(), "mode": "LIVE"}))
    for change in [
        {"mode": "HISTORICAL"},
        {"source_type": "PCAP_UPLOAD"},
        {"status": "CAPTURING"},
        {"analysis": {"module": "network_anomaly"}},
        {"flow_records": [flow()]},
    ]:
        other = {**job, **change}
        pin_live_observations(other, enabled=True)
        assert PIN not in other
    pin_live_observations(job, enabled=False)
    assert PIN not in job
    pin_live_observations(job, enabled=True)
    assert job[PIN] == VERSION


@pytest.mark.parametrize("inline", [True, False])
def test_reanalysis_freezes_selected_all_rows_even_outside_analysis_target(inline: bool) -> None:
    repo = MemoryRepository()
    parent = source_job(repo)
    client = client_for(repo, inline=inline, enabled=False)
    reply = client.post(
        f"{JOBS}/{parent['id']}/reanalyze",
        json={
            "idempotency_key": "new-child",
            "target_ip": "203.0.113.1",
            "traffic_selection": {"include_filters": [{"protocol": "UDP"}]},
        },
    )
    assert reply.status_code == 201, reply.text
    detail = reply.json()
    child = repo.get_job(detail["id"])
    assert child and child[PIN] == VERSION and child[EXPECTED] == SUMMARY
    assert EXPECTED not in detail and PIN not in detail
    if inline:
        assert detail["status"] == "COMPLETED" and detail[PUBLIC] == SUMMARY
    else:
        assert detail["status"] == "ANALYZING" and PUBLIC not in child
    assert repo.get_job(parent["id"]) == parent
