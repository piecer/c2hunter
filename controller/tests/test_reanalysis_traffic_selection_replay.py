"""Selection-aware idempotency across every creation route and lost reservations."""

from copy import deepcopy
from unittest.mock import patch

import pytest
from test_analysis_job_api import payload
from test_ddos_reference_admission import capture
from test_reanalysis_traffic_selection_api import rerun, selected_child, selection_world


def test_explicit_selection_cannot_adopt_legacy_unbound_winner_before_source_lookup():
    repository, client, root = selection_world()
    before = deepcopy(repository.get_job(root["id"]))
    with patch.object(
        repository, "get_job", side_effect=AssertionError("collision hydrated source")
    ):
        response = rerun(client, root, key="root-key", traffic_selection={})
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT"
    assert repository.get_job(root["id"]) == before


def send_route(client, root, route, *, key="child-key"):
    if route == "ordinary":
        return client.post("/api/v1/analysis-jobs", json=payload(key=key))
    if route == "initiate":
        return client.post(
            "/api/v1/pcap-analysis-jobs/initiate",
            json={
                "idempotency_key": key,
                "name": "other",
                "filename": "capture.pcap",
                "internal_networks": ["10.0.0.0/8"],
            },
        )
    if route == "binary":
        return client.post(
            "/api/v1/pcap-analysis-jobs",
            params={"idempotency_key": key, "name": "other", "filename": "capture.pcap"},
            content=capture(),
            headers={"content-type": "application/octet-stream"},
        )
    return rerun(client, root, key=key, traffic_selection={"include_filters": [{"port": 4444}]})


@pytest.mark.parametrize("route", ["ordinary", "initiate", "binary", "reanalyze"])
@pytest.mark.parametrize("race", [False, True])
def test_bound_winner_rejects_changed_route_or_selection_even_after_reservation_race(route, race):
    repository, client, root = selection_world()
    winner = selected_child(repository, client, root)
    before = deepcopy(repository.list_jobs())
    with patch.object(
        repository,
        "get_job_by_idempotency",
        side_effect=(lambda key: None) if race else repository.get_job_by_idempotency,
    ):
        response = send_route(client, root, route)
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT"
    assert repository.list_jobs() == before
    assert repository.get_job(winner["id"]) == winner


@pytest.mark.parametrize("route", ["ordinary", "initiate", "binary"])
def test_reference_bearing_race_loser_cannot_mask_generic_route_conflict(route):
    repository, client, root = selection_world()
    winner = selected_child(repository, client, root)
    normal = client.post(
        "/api/v1/pcap-analysis-jobs",
        params={
            "idempotency_key": "normal",
            "name": "normal",
            "filename": "normal.pcap",
            "analysis_module": "ddos_attack",
        },
        content=capture(),
        headers={"content-type": "application/octet-stream"},
    )
    assert normal.status_code == 201, normal.text
    reference = {"job_id": normal.json()["id"], "dataset_id": normal.json()["dataset_id"]}
    with patch.object(repository, "get_job_by_idempotency", return_value=None):
        if route == "binary":
            response = client.post(
                "/api/v1/pcap-analysis-jobs",
                params={
                    "idempotency_key": "child-key",
                    "name": "other",
                    "filename": "capture.pcap",
                    "analysis_module": "ddos_attack",
                    "ddos_normal_reference_job_id": reference["job_id"],
                    "ddos_normal_reference_dataset_id": reference["dataset_id"],
                },
                content=capture(60),
                headers={"content-type": "application/octet-stream"},
            )
        elif route == "ordinary":
            request = payload(key="child-key")
            request["analysis"]["module"] = "ddos_attack"
            response = client.post(
                "/api/v1/analysis-jobs", json={**request, "ddos_normal_reference": reference}
            )
        else:
            response = client.post(
                "/api/v1/pcap-analysis-jobs/initiate",
                json={
                    "idempotency_key": "child-key",
                    "name": "other",
                    "filename": "capture.pcap",
                    "internal_networks": ["10.0.0.0/8"],
                    "analysis_module": "ddos_attack",
                    "analysis": {"module": "ddos_attack"},
                    "ddos_normal_reference": reference,
                },
            )
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT"
    assert repository.get_job(winner["id"]) == winner


@pytest.mark.parametrize(
    "overrides",
    [
        {"minimum_candidate_score": 99},
        {"max_candidates": 1},
        {"single_host_detection_enabled": True},
        {"detector_weights": {"periodic_beacon": 2.0}},
        {"traffic_selection": {}},
        {"traffic_selection": {"exclude_filters": [{"port": 4444}]}},
    ],
)
def test_changed_reanalysis_intent_conflicts_before_source_lookup(overrides):
    repository, client, root = selection_world()
    first = rerun(client, root)
    assert first.status_code == 201, first.text
    with patch.object(
        repository, "get_job", side_effect=AssertionError("conflict hydrated source")
    ):
        response = rerun(client, root, **overrides)
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT"


def test_normalized_request_replays_after_both_original_and_parent_are_deleted():
    repository, client, root = selection_world()
    parent = selected_child(repository, client, root)
    first = rerun(client, parent, key="inherited-winner")
    assert first.status_code == 201, first.text
    assert repository.delete_job(root["id"])
    assert repository.delete_job(parent["id"])
    with patch.object(repository, "get_job", side_effect=AssertionError("retry hydrated source")):
        replay = rerun(client, parent, key="inherited-winner")
        changed_parent = rerun(client, root, key="inherited-winner")
    assert replay.status_code == 201, replay.text
    assert replay.json() == first.json()
    assert changed_parent.status_code == 409
    assert changed_parent.json()["error"]["code"] == "REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT"


def test_active_normalized_fields_define_same_request_identity():
    repository, client, root = selection_world()
    first = rerun(
        client,
        root,
        traffic_selection={"include_filters": [{"candidate_ip": "10.0.0.1", "protocol": "tcp"}]},
    )
    assert first.status_code == 201, first.text
    with patch.object(repository, "get_job", side_effect=AssertionError("retry hydrated source")):
        replay = rerun(
            client,
            root,
            traffic_selection={
                "include_filters": [
                    {"candidate_ip": "10.0.0.1/32", "protocol": " TCP ", "port": None}
                ],
                "exclude_filters": [],
            },
        )
    assert replay.status_code == 201, replay.text
    assert replay.json() == first.json()


def test_legacy_omitted_winner_is_not_retrofitted_or_rewritten():
    repository, client, root = selection_world()
    before = deepcopy(repository.get_job(root["id"]))
    response = rerun(client, root, key="root-key")
    assert response.status_code == 201, response.text
    assert response.json()["id"] == root["id"]
    assert repository.get_job(root["id"]) == before
    assert "reanalysis_request_binding" not in before


def test_identical_reservation_loser_returns_winner_without_reexecution():
    repository, client, root = selection_world()
    winner = selected_child(repository, client, root)
    with (
        patch.object(repository, "get_job_by_idempotency", return_value=None),
        patch("c2hunter_controller.app.calculate", side_effect=AssertionError("loser executed")),
    ):
        response = rerun(
            client, root, traffic_selection={"include_filters": [{"candidate_ip": "10.0.0.1/32"}]}
        )
    assert response.status_code == 201, response.text
    assert response.json()["id"] == winner["id"]
    assert repository.get_job(winner["id"]) == winner
