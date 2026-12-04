"""Same HTTP selection/replay contract on real repository adapters."""

from copy import deepcopy
from unittest.mock import patch

from publication_fixtures import publication_adapter  # noqa: F401
from test_reanalysis_traffic_selection_api import rerun, selected_child, selection_world


def test_selected_input_inheritance_reset_and_source_free_replay_on_each_adapter(adapter):
    repository, client, root = selection_world(repository=adapter)
    original = deepcopy(repository.get_job(root["id"]))
    child = selected_child(repository, client, root)
    inherited = rerun(client, child, key="adapter-inherit")
    assert inherited.status_code == 201, inherited.text
    assert inherited.json()["traffic_selection"] == child["traffic_selection"]
    reset = rerun(client, inherited.json(), key="adapter-reset", traffic_selection={})
    assert reset.status_code == 201, reset.text
    assert repository.get_job(reset.json()["id"])["flow_records"] == original["flow_records"]
    assert repository.get_job(root["id"]) == original
    assert repository.delete_job(root["id"])
    assert repository.delete_job(child["id"])
    with patch.object(repository, "get_job", side_effect=AssertionError("retry reacquired parent")):
        replay = rerun(client, child, key="adapter-inherit")
    assert replay.status_code == 201, replay.text
    assert replay.json() == inherited.json()
    selected = repository.get_job(inherited.json()["id"])
    assert selected["reanalysis_request_binding"]
    assert "reanalysis_request_binding" not in replay.json()


def test_adapter_reservation_loser_conflicts_without_altering_winner(adapter):
    repository, client, root = selection_world(repository=adapter)
    child = selected_child(repository, client, root)
    before = deepcopy(repository.list_jobs())
    with patch.object(repository, "get_job_by_idempotency", return_value=None):
        response = rerun(client, root, traffic_selection={})
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT"
    assert repository.get_job(child["id"]) == child
    assert repository.list_jobs() == before
