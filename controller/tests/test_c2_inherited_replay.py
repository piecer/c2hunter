"""Service policy admission, including inheritance across legacy reservations."""

from contextlib import closing
from copy import deepcopy
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from test_analysis_job_api import api, payload, synthetic_flows
from test_analysis_jobs_router import JOBS
from test_c2_policy_admission import POLICY, SERVICE, WINDOW
from test_single_host_mode_api import creation_request

from c2hunter_controller import jobs, reanalysis_service, snapshot_dispatch
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository

PORTS = "non_well_known_port_exclusions"


@pytest.fixture(params=["memory", "sqlite"])
def world(request, tmp_path):
    repo = MemoryRepository() if request.param == "memory" else SQLiteRepository(tmp_path / "db")
    with closing(repo), closing(api(repo)) as client:
        try:
            yield repo, client
        finally:
            client.app.state.wait_for_candidate_enrichment()


def create(client, key, **options):
    body = payload(key=key, flows=synthetic_flows())
    body["analysis"].update(options)
    response = client.post(JOBS, json=body)
    assert response.status_code == 201 and response.json()["status"] == "COMPLETED"
    return response.json()


@pytest.mark.parametrize("targeted", [False, True])
@pytest.mark.parametrize("race", [False, True])
def test_inherited_policy_conflicts_with_unbound_legacy_winner(world, targeted, race):
    repo, client = world
    parent = create(client, "parent", **SERVICE)
    winner = create(client, "legacy", **({"target_ip": "203.0.113.77"} if targeted else {}))
    url = f"{JOBS}/{parent['id']}/reanalyze"
    client.app.state.wait_for_candidate_enrichment()
    before = deepcopy(repo.list_jobs())
    with (
        patch.object(repo, "get_job_by_idempotency", wraps=repo.get_job_by_idempotency) as lookup,
        patch.object(repo, "create_job", wraps=repo.create_job) as reserve,
        patch("c2hunter_controller.app.calculate", wraps=jobs.calculate) as execute,
        patch.object(
            snapshot_dispatch, "dispatch_saved", wraps=snapshot_dispatch.dispatch_saved
        ) as dispatch,
    ):
        if race:
            lookup.return_value = None
        response = client.post(url, json={"idempotency_key": winner["idempotency_key"]})
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "C2_POLICY_IDEMPOTENCY_CONFLICT"
    assert reserve.call_count == int(race)
    execute.assert_not_called()
    dispatch.assert_not_called()
    assert repo.list_jobs() == before


@pytest.mark.parametrize("targeted", [False, True])
def test_legacy_reanalysis_keeps_omitted_key_reuse(world, targeted):
    repo, client = world
    parent = create(client, "parent")
    winner = create(client, "legacy", **({"target_ip": "203.0.113.77"} if targeted else {}))
    before = deepcopy(repo.get_job(winner["id"]))
    url = f"{JOBS}/{parent['id']}/reanalyze"
    response = client.post(url, json={"idempotency_key": "legacy"})
    assert response.status_code == 201 and response.json()["id"] == winner["id"]
    assert POLICY not in response.json()["analysis"]
    assert repo.get_job(winner["id"]) == before


def test_bound_inheritance_replays_after_deletion_without_reading_parent(world):
    repo, client = world
    parent = create(client, "parent", **SERVICE)
    url = f"{JOBS}/{parent['id']}/reanalyze"
    request = {"idempotency_key": "child"}
    first = client.post(url, json=request)
    assert first.status_code == 201 and first.json()["status"] == "COMPLETED"
    assert first.json()["parent_job_id"] == parent["id"]
    assert first.json()["analysis"] == parent["analysis"]
    contrary = ({POLICY: "legacy"}, {WINDOW: 6}, SERVICE)
    with patch.object(repo, "get_job_by_idempotency", return_value=None):
        assert client.post(url, json=request).json() == first.json()
        for override in contrary:
            assert client.post(url, json={**request, **override}).status_code == 409
    client.app.state.wait_for_candidate_enrichment()
    assert repo.delete_job(parent["id"])
    with (
        patch.object(repo, "get_job", wraps=repo.get_job) as hydrate,
        patch.object(repo, "get_job_summary", wraps=repo.get_job_summary) as summary,
        patch.object(repo, "create_job", wraps=repo.create_job) as reserve,
    ):
        replay = client.post(url, json=request)
        assert replay.status_code == 201 and replay.json() == first.json()
        for override in contrary:
            assert client.post(url, json={**request, **override}).status_code == 409
    assert all(call.args[0] != parent["id"] for call in summary.call_args_list)
    hydrate.assert_not_called()
    reserve.assert_not_called()


def assert_rejected(world, url, body, *, code="VALIDATION_ERROR", invalid_dataset=False):
    repo, client = world
    with (
        closing(TestClient(client.app, raise_server_exceptions=False)) as http,
        patch.object(repo, "create_job", wraps=repo.create_job) as reserve,
        patch("c2hunter_controller.app.build_job", wraps=jobs.build_job) as build,
        patch("c2hunter_controller.app.calculate", wraps=jobs.calculate) as execute,
        patch.object(
            reanalysis_service,
            "prepare_reanalysis_traffic",
            wraps=reanalysis_service.prepare_reanalysis_traffic,
        ) as select,
    ):
        for _ in range(2):
            reply = http.post(url, json=body)
            assert reply.status_code == (409 if invalid_dataset else 422)
            assert reply.json()["error"]["code"] == code
    if not invalid_dataset:
        select.assert_not_called()
    build.assert_not_called()
    reserve.assert_not_called()
    execute.assert_not_called()
    assert repo.get_job_by_idempotency(body["idempotency_key"]) is None


@pytest.mark.parametrize("mode", ["HISTORICAL", "LIVE", "PCAP_UPLOAD"])
def test_service_exclusion_count_precedes_reservation(world, mode):
    _, client = world
    path, body = creation_request(mode, analysis={**SERVICE, PORTS: [443] * 65_537})
    if mode == "HISTORICAL":
        body["flow_records"] = synthetic_flows()
    assert_rejected(world, path, body)
    body["analysis"][PORTS].pop()
    first = client.post(path, json=body)
    assert first.status_code == 201
    assert first.json()["analysis"][PORTS] == [443] * 65_536
    if mode == "HISTORICAL":
        assert first.json()["status"] == "COMPLETED"
    assert client.post(path, json=body).json()["id"] == first.json()["id"]


def test_opt_in_validates_inherited_exclusions_before_selection(world):
    repo, client = world
    legacy = create(client, "large", **{PORTS: [443] * 65_537})
    assert POLICY not in legacy["analysis"] and len(legacy["analysis"][PORTS]) == 65_537
    url = f"{JOBS}/{legacy['id']}/reanalyze"
    before = deepcopy(repo.get_job(legacy["id"]))
    child = {"idempotency_key": "upgrade", **SERVICE}
    assert_rejected(world, url, child, code="INVALID_C2_REANALYSIS_PARAMETER")
    assert repo.get_job(legacy["id"]) == before
    rollback = client.post(url, json={"idempotency_key": "upgrade"})
    assert rollback.status_code == 201 and rollback.json()["analysis"] == legacy["analysis"]
    valid = create(client, "max", **{PORTS: [443] * 65_536})
    upgraded = client.post(
        f"{JOBS}/{valid['id']}/reanalyze", json={**child, "idempotency_key": "ok"}
    )
    assert upgraded.status_code == 201 and upgraded.json()["status"] == "COMPLETED"
    assert upgraded.json()["analysis"][POLICY] == "service-v1"


def test_inherited_exclusions_rejected_before_refresh(world):
    _, client = world
    path, body = creation_request("LIVE", analysis={PORTS: [443] * 65_537})
    body["flow_records"] = synthetic_flows()
    legacy = client.post(path, json=body)
    assert legacy.status_code == 201 and legacy.json()["status"] == "COMPLETED"
    child = {"idempotency_key": "refresh", "refresh_live_delivery": True, **SERVICE}
    url = f"{JOBS}/{legacy.json()['id']}/reanalyze"
    with patch.object(
        reanalysis_service, "refresh_source", wraps=reanalysis_service.refresh_source
    ) as refresh:
        assert_rejected(world, url, child, code="INVALID_C2_REANALYSIS_PARAMETER")
    refresh.assert_not_called()


@pytest.mark.parametrize(
    "field",
    [
        PORTS,
        "high_volume_bytes_threshold",
        "high_volume_packet_threshold",
        "high_volume_tcp_session_bytes_threshold",
        "high_volume_tcp_session_packet_threshold",
    ],
)
def test_service_snapshot_integer_limits(world, field):
    _, client = world
    over = 1 << 4096
    invalid = [str(-over)] if field == PORTS else over
    valid = [over - 1] if field == PORTS else over - 1
    body = payload(flows=synthetic_flows())
    body["analysis"].update({**SERVICE, field: invalid})
    assert_rejected(world, JOBS, body)
    legacy = create(client, "large", **{field: invalid})
    assert POLICY not in legacy["analysis"]
    child = {"idempotency_key": "upgrade", **SERVICE}
    url = f"{JOBS}/{legacy['id']}/reanalyze"
    assert_rejected(world, url, child, code="INVALID_C2_REANALYSIS_PARAMETER")
    supported = create(client, "max", **{**SERVICE, field: valid})
    assert supported["analysis"][field] == valid


@pytest.mark.parametrize("endpoint", ["source_ip", "destination_ip"])
@pytest.mark.parametrize("invalid", ["2001:db8::77%zone", "not-an-address"])
def test_service_flow_endpoints_are_unscoped_ip_literals(world, endpoint, invalid):
    repo, client = world
    rows = synthetic_flows()
    for row in rows:
        if endpoint == "source_ip":
            row.update(direction="INBOUND", destination_ip=row["source_ip"])
        row[endpoint] = invalid
    body = payload(flows=rows)
    body["analysis"].update(SERVICE)
    assert_rejected(world, JOBS, body)
    literal = "2001:0DB8:0:0:0:0:0:77"
    for row in body["flow_records"]:
        row[endpoint] = literal
    first = client.post(JOBS, json=body)
    assert first.status_code == 201 and first.json()["status"] == "COMPLETED"
    assert repo.get_job(first.json()["id"])["flow_records"][0][endpoint] == literal


def test_legacy_scoped_ipv6_cannot_be_promoted_to_service(world):
    repo, client = world
    records = [dict(row, destination_ip="2001:db8::77%zone") for row in synthetic_flows()]
    legacy = client.post(JOBS, json=payload(flows=records))
    assert legacy.status_code == 201 and legacy.json()["status"] == "COMPLETED"
    parent_id = legacy.json()["id"]
    before = deepcopy(repo.get_job(parent_id))
    assert_rejected(
        world,
        f"{JOBS}/{parent_id}/reanalyze",
        {"idempotency_key": "child", **SERVICE},
        code="REANALYSIS_SOURCE_INVALID",
        invalid_dataset=True,
    )
    assert repo.get_job(parent_id) == before
