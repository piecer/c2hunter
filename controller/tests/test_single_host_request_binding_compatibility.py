"""Portable HTTP upgrade controls for the pre-single-host DDoS request identity.

The four binding fixtures were captured from real creation/replay requests using
app.py + schemas.py at 9fdadd8b06703dd48a87e46a87d099437c19f0be. The
request recipes below are the exact inputs; binary uses capture(60), SHA-256
18544153850970a199c68b50c193a64e233b5539f7c3ff3040e04471eb078531.
No runtime Git lookup (and no moving HEAD baseline) is involved. Seed only the
old binding and absent analysis option, then exercise the current HTTP routes.
"""

from copy import deepcopy
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_ddos_reference_admission import capture

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.jobs import build_job
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from c2hunter_controller.schemas import AnalysisJobCreate

LEGACY_BINDINGS = {
    "ordinary": "4064e0eb7ed16d6209b4c049d65dbd1486857d903413f44db6b06deb611874b1",
    "initiate": "eeb2fc1a6681f25d23cb36067579764d9b57695b39a9c334e4e2c7905de52a73",
    "binary": "cd3880c424c81d7dc67205d33ff4964136268d90ede8a18378601c6697e33d00",
    "reanalyze": "59979d4f40f6dfa7cbf73d40fceb27eb9a39512e1c94544a9644de7900f9a370",
}
OPTION = "single_host_detection_enabled"


def ordinary_request(key) -> dict[str, Any]:
    return {
        "name": "historical",
        "idempotency_key": key,
        "sensor_ids": ["s1"],
        "mode": "HISTORICAL",
        "start_time": "2026-07-20T00:00:00+00:00",
        "end_time": "2026-07-20T00:10:00+00:00",
        "capture": {
            "max_packets": 10000,
            "directions": ["OUTBOUND"],
            "protocols": ["TCP"],
            "store_pcap": False,
        },
        "analysis": {
            "module": "ddos_attack",
            "profile": "ddos_botnet",
            "minimum_distinct_clients": 3,
            "minimum_candidate_score": 0,
            "periodicity_min_samples": 5,
        },
        "internal_networks": ["10.0.0.0/8"],
        "flow_records": [],
    }


def route_request(route) -> dict[str, Any]:
    if route == "ordinary":
        return ordinary_request("legacy-ordinary")
    if route == "reanalyze":
        return {"idempotency_key": "legacy-reanalyze"}
    request: dict[str, Any] = {
        "name": "legacy-capture",
        "filename": "capture.pcap",
        "analysis_module": "ddos_attack",
        "idempotency_key": f"legacy-{route}",
    }
    if route == "initiate":
        request.update(analysis={"module": "ddos_attack"}, internal_networks=["10.0.0.0/8"])
    return request


def send(client, route, request, content=None):
    if route == "binary":
        return client.post(
            "/api/v1/pcap-analysis-jobs",
            params=request,
            content=capture(60) if content is None else content,
            headers={"content-type": "application/octet-stream"},
        )
    url = {
        "ordinary": "/api/v1/analysis-jobs",
        "initiate": "/api/v1/pcap-analysis-jobs/initiate",
        "reanalyze": "/api/v1/analysis-jobs/legacy-parent/reanalyze",
    }[route]
    return client.post(url, json=request)


def world(tmp_path, route, *, sqlite=False, legacy=True):
    repo = SQLiteRepository(tmp_path / "db") if sqlite else MemoryRepository()
    repo.upsert_sensor({"sensor_id": "s1"})
    client = TestClient(create_app(Settings(environment="test"), repo))
    parent = None
    if route == "reanalyze":
        parent = build_job(AnalysisJobCreate.model_validate(ordinary_request("legacy-parent-key")))
        parent["id"] = "legacy-parent"
        parent["analysis"].pop(OPTION)
        repo.create_job(parent)
        parent = deepcopy(repo.get_job(parent["id"]))
        assert parent is not None
    request = route_request(route)
    first = send(client, route, request)
    assert first.status_code == 201, first.text
    saved = deepcopy(repo.get_job(first.json()["id"]))
    assert saved is not None
    if legacy:
        saved["ddos_request_binding"] = LEGACY_BINDINGS[route]
        saved["analysis"].pop(OPTION)
        repo.save_job_metadata(saved)
    stored = deepcopy(repo.get_job(saved["id"]))
    assert stored is not None
    return repo, client, request, stored, parent


def forbid_reacquisition(*args, **kwargs):
    raise AssertionError("replay/conflict reacquired mutable inputs or allocated a new job")


@pytest.mark.parametrize("route", LEGACY_BINDINGS)
@pytest.mark.parametrize("sqlite", [False, True])
def test_upgrade_replay_keeps_original_binding_id_and_source(tmp_path, monkeypatch, route, sqlite):
    repo, client, request, saved, parent = world(tmp_path, route, sqlite=sqlite)
    original_request = deepcopy(request)
    original_jobs = deepcopy(repo.list_jobs())
    original_index = deepcopy(repo.get_job_by_idempotency(request["idempotency_key"]))
    original_capture = repo.get_job_capture(saved["id"])
    # Include an actual durable reopen, not just a second in-memory app instance.
    if sqlite:
        repo.close()
        repo = SQLiteRepository(tmp_path / "db")
    client = TestClient(create_app(Settings(environment="test"), repo))
    with monkeypatch.context() as guard:
        for method in ("read_ddos_reference", "list_detector_weight_presets", "create_job"):
            guard.setattr(repo, method, forbid_reacquisition)
        guard.setattr("c2hunter_controller.app.parse_pcap", forbid_reacquisition)
        if route == "reanalyze":
            guard.setattr(repo, "get_job", forbid_reacquisition)
        replay = send(client, route, request)
    assert replay.status_code == 201, replay.text
    assert replay.json()["id"] == saved["id"]
    assert replay.json()["analysis"] == saved["analysis"]
    assert "ddos_request_binding" not in replay.json()
    assert request == original_request
    assert repo.get_job(saved["id"]) == saved
    assert repo.get_job_by_idempotency(request["idempotency_key"]) == original_index
    assert repo.get_job_capture(saved["id"]) == original_capture
    assert repo.list_jobs() == original_jobs
    if parent is not None:
        assert repo.get_job(parent["id"]) == parent
    if sqlite:
        repo.close()


@pytest.mark.parametrize("route", LEGACY_BINDINGS)
def test_new_requests_keep_the_frozen_pre_option_binding(tmp_path, route):
    repo, client, request, saved, parent = world(tmp_path, route, legacy=False)
    assert saved["ddos_request_binding"] == LEGACY_BINDINGS[route]
    # The compatibility projection must not remove the option from persisted settings.
    assert saved["analysis"][OPTION] is False
    replay = send(client, route, request)
    assert replay.status_code == 201, replay.text
    assert replay.json()["id"] == saved["id"]
    assert repo.get_job(saved["id"]) == saved
    if parent is not None:
        assert repo.get_job(parent["id"]) == parent


def with_parameter(route, request, field, value):
    changed = deepcopy(request)
    if route in {"binary", "reanalyze"}:
        changed[field] = value
    else:
        changed["analysis"][field] = value
    return changed


@pytest.mark.parametrize("route", ["ordinary", "initiate", "binary"])
def test_creation_false_is_legacy_equivalent_but_true_stays_distinct(tmp_path, route):
    repo, client, request, saved, _ = world(tmp_path, route)
    false_request = with_parameter(route, request, OPTION, False)
    false_replay = send(client, route, false_request)
    assert false_replay.status_code == 201, false_replay.text
    assert false_replay.json()["id"] == saved["id"]
    true_request = with_parameter(route, request, OPTION, True)
    conflict = send(client, route, true_request)
    assert conflict.status_code == 409, conflict.text
    assert conflict.json()["error"]["code"] == "DDOS_REQUEST_IDEMPOTENCY_CONFLICT"
    true_request["idempotency_key"] = "explicit-true"
    admitted = send(client, route, true_request)
    assert admitted.status_code == 201, admitted.text
    enabled = deepcopy(repo.get_job(admitted.json()["id"]))
    assert enabled is not None
    assert enabled["analysis"][OPTION] is True
    assert enabled["ddos_request_binding"] != saved["ddos_request_binding"]
    exact = send(client, route, true_request)
    assert exact.status_code == 201, exact.text
    assert exact.json()["id"] == enabled["id"]
    reverse = send(client, route, with_parameter(route, true_request, OPTION, False))
    assert reverse.status_code == 409, reverse.text
    assert repo.get_job(enabled["id"]) == enabled
    assert repo.get_job(saved["id"]) == saved


@pytest.mark.parametrize("route", LEGACY_BINDINGS)
def test_upgrade_keeps_threshold_capture_payload_reference_and_route_conflicts(
    tmp_path, monkeypatch, route
):
    repo, client, request, saved, parent = world(tmp_path, route)
    original_jobs = deepcopy(repo.list_jobs())
    changes = [
        with_parameter(route, request, "ddos_min_packet_count", 1001),
        with_parameter(route, request, "minimum_candidate_score", 1),
        with_parameter(
            route,
            request,
            "detector_weights",
            '{"periodic_beacon":0.5}' if route == "binary" else {"periodic_beacon": 0.5},
        ),
    ]
    if route == "reanalyze":
        changes.append({**request, "ddos_normal_reference": None})
    else:
        changes.append({**request, "name": "different payload"})
        if route == "binary":
            changes.append(
                {
                    **request,
                    "ddos_normal_reference_job_id": "normal",
                    "ddos_normal_reference_dataset_id": "other-dataset",
                }
            )
        else:
            changes.append(
                {
                    **request,
                    "ddos_normal_reference": {"job_id": "normal", "dataset_id": "other-dataset"},
                }
            )
        if route == "ordinary":
            changed_capture = deepcopy(request)
            changed_capture["capture"]["max_packets"] = 10001
            changes.append(changed_capture)
            changed_flows = deepcopy(request)
            changed_flows["flow_records"] = [
                {
                    "sensor_id": "s1",
                    "timestamp": "2026-07-20T00:00:00Z",
                    "source_ip": "10.0.0.1",
                    "destination_ip": "203.0.113.77",
                    "source_port": 50001,
                    "destination_port": 443,
                    "protocol": "TCP",
                    "direction": "OUTBOUND",
                    "packet_count": 1,
                    "total_bytes": 60,
                }
            ]
            changes.append(changed_flows)
        else:
            changes.append({**request, "filename": "different.pcap"})
    with monkeypatch.context() as guard:
        for method in ("read_ddos_reference", "list_detector_weight_presets", "create_job"):
            guard.setattr(repo, method, forbid_reacquisition)
        guard.setattr("c2hunter_controller.app.parse_pcap", forbid_reacquisition)
        if route == "reanalyze":
            guard.setattr(repo, "get_job", forbid_reacquisition)
        for changed in changes:
            response = send(client, route, changed)
            assert response.status_code == 409, (changed, response.text)
            assert response.json()["error"]["code"] in {
                "DDOS_REQUEST_IDEMPOTENCY_CONFLICT",
                "DDOS_REFERENCE_IDEMPOTENCY_CONFLICT",
            }
        if route == "binary":
            response = send(client, route, request, content=capture(61))
            assert response.status_code == 409, response.text
            assert response.json()["error"]["code"] == "DDOS_REQUEST_IDEMPOTENCY_CONFLICT"
        for other_route in LEGACY_BINDINGS.keys() - {route}:
            collision = route_request(other_route)
            collision["idempotency_key"] = request["idempotency_key"]
            response = send(client, other_route, collision)
            assert response.status_code == 409, (other_route, response.text)
            assert response.json()["error"]["code"] == "DDOS_REQUEST_IDEMPOTENCY_CONFLICT"
    assert request == route_request(route)
    assert repo.get_job(saved["id"]) == saved
    assert repo.list_jobs() == original_jobs
    if parent is not None:
        assert repo.get_job(parent["id"]) == parent


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("value", [False, True])
def test_explicit_non_c2_reanalysis_option_never_revives_an_old_request(tmp_path, legacy, value):
    repo, client, request, saved, parent = world(tmp_path, "reanalyze", legacy=legacy)
    invalid = {**request, OPTION: value}
    replay = send(client, "reanalyze", invalid)
    assert replay.status_code == 409, replay.text
    assert replay.json()["error"]["code"] == "DDOS_REQUEST_IDEMPOTENCY_CONFLICT"
    fresh = send(client, "reanalyze", {**invalid, "idempotency_key": "invalid-fresh"})
    assert fresh.status_code == 422, fresh.text
    assert fresh.json()["error"]["code"] == "INVALID_DDOS_REANALYSIS_PARAMETER"
    assert repo.get_job_by_idempotency("invalid-fresh") is None
    assert repo.get_job(saved["id"]) == saved
    assert parent is not None
    assert repo.get_job(parent["id"]) == parent


@pytest.mark.parametrize("route", ["ordinary", "initiate", "reanalyze"])
@pytest.mark.parametrize("value", [None, 0, "false"])
def test_legacy_identity_projection_does_not_admit_invalid_json_booleans(
    tmp_path, monkeypatch, route, value
):
    repo, client, request, saved, _ = world(tmp_path, route)
    invalid = with_parameter(route, request, OPTION, value)
    original_jobs = deepcopy(repo.list_jobs())
    with monkeypatch.context() as guard:
        guard.setattr(repo, "get_job_by_idempotency", forbid_reacquisition)
        response = send(client, route, invalid)
    assert response.status_code == 422, response.text
    assert repo.get_job(saved["id"]) == saved
    assert repo.list_jobs() == original_jobs


def test_reanalysis_retains_other_null_default_normalization(tmp_path):
    repo, client, request, saved, parent = world(tmp_path, "reanalyze")
    response = send(
        client, "reanalyze", {**request, "detector_weights": None, "ddos_min_packet_count": None}
    )
    assert response.status_code == 201, response.text
    assert response.json()["id"] == saved["id"]
    assert repo.get_job(saved["id"]) == saved
    assert parent is not None
    assert repo.get_job(parent["id"]) == parent
