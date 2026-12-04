"""HTTP admission and retained raw-input contract for C2 reanalysis selection."""

from copy import deepcopy
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from test_analysis_job_api import api, payload, synthetic_flows

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.jobs import build_job
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from c2hunter_controller.schemas import AnalysisJobCreate


def selection_world(tmp_path=None, *, module="c2", status="COMPLETED", repository=None):
    if repository is None:
        repository = SQLiteRepository(tmp_path / "selection.db") if tmp_path else MemoryRepository()
    repository.upsert_sensor({"sensor_id": "s1"})
    client = TestClient(create_app(Settings(environment="test"), repository))
    request = payload(flows=synthetic_flows(), key="root-key")
    analysis = request["analysis"]
    assert isinstance(analysis, dict)
    analysis["module"] = module
    root = build_job(AnalysisJobCreate.model_validate(request))
    root["status"] = status
    root["capture_incomplete"] = True
    root["capture_limit"] = {"discarded_packets": 19}
    root["capture_quality"] = {"dropped_packets": 7, "warnings": ["original source warning"]}
    repository.create_job(root)
    return repository, client, root


def rerun(client, source, *, key="child-key", **overrides):
    return client.post(
        f"/api/v1/analysis-jobs/{source['id']}/reanalyze",
        json={"idempotency_key": key, **overrides},
    )


def test_zero_matches_reject_before_allocation_or_reservation():
    repository, client, root = selection_world()
    before = deepcopy(repository.get_job(root["id"]))
    with (
        patch("c2hunter_controller.app.build_job", wraps=build_job) as allocate,
        patch.object(repository, "create_job", wraps=repository.create_job) as reserve,
    ):
        response = rerun(
            client, root, traffic_selection={"include_filters": [{"candidate_ip": "192.0.2.1"}]}
        )
    assert response.status_code == 422, response.text
    assert response.json()["error"]["code"] == "REANALYSIS_NO_MATCHING_TRAFFIC"
    allocate.assert_not_called()
    reserve.assert_not_called()
    assert repository.get_job(root["id"]) == before
    assert len(repository.list_jobs()) == 1


@pytest.mark.parametrize(
    ("module", "status", "code", "http_status"),
    [
        ("ddos_attack", "COMPLETED", "INVALID_REANALYSIS_TRAFFIC_SELECTION", 422),
        ("network_anomaly", "COMPLETED", "INVALID_REANALYSIS_TRAFFIC_SELECTION", 422),
        ("c2", "CAPTURING", "REANALYSIS_SELECTION_SOURCE_NOT_FINAL", 409),
        ("c2", "FAILED", "REANALYSIS_SELECTION_SOURCE_NOT_FINAL", 409),
        ("c2", "CANCELLED", "REANALYSIS_SELECTION_SOURCE_NOT_FINAL", 409),
    ],
)
def test_selection_requires_c2_final_source_before_allocation(module, status, code, http_status):
    repository, client, root = selection_world(module=module, status=status)
    before = deepcopy(repository.get_job(root["id"]))
    with patch("c2hunter_controller.app.build_job", wraps=build_job) as allocate:
        response = rerun(client, root, traffic_selection={})
    assert response.status_code == http_status, response.text
    assert response.json()["error"]["code"] == code
    allocate.assert_not_called()
    assert repository.get_job(root["id"]) == before
    assert len(repository.list_jobs()) == 1


@pytest.mark.parametrize("sqlite", [False, True])
def test_inherit_replace_and_reset_use_original_raw_source(tmp_path, sqlite):
    repository, client, root = selection_world(tmp_path if sqlite else None)
    before = deepcopy(repository.get_job(root["id"]))
    first = rerun(
        client, root, traffic_selection={"include_filters": [{"candidate_ip": "10.0.0.1"}]}
    )
    assert first.status_code == 201, first.text
    child = first.json()
    inherited = rerun(client, child, key="inherited", minimum_candidate_score=99)
    assert inherited.status_code == 201, inherited.text
    assert inherited.json()["traffic_selection"] == child["traffic_selection"]
    assert (
        repository.get_job(inherited.json()["id"])["flow_records"]
        == repository.get_job(child["id"])["flow_records"]
    )
    replaced = rerun(
        client,
        inherited.json(),
        key="replaced",
        traffic_selection={"include_filters": [{"candidate_ip": "10.0.0.2"}]},
    )
    assert replaced.status_code == 201, replaced.text
    replacement = repository.get_job(replaced.json()["id"])
    assert {row["source_ip"] for row in replacement["flow_records"]} == {"10.0.0.2"}
    assert replacement["traffic_selection"]["source_job_id"] == root["id"]
    reset = rerun(client, replaced.json(), key="reset", traffic_selection={})
    assert reset.status_code == 201, reset.text
    reset_job = repository.get_job(reset.json()["id"])
    assert reset_job["flow_records"] == before["flow_records"]
    assert reset_job["traffic_selection"]["include_filters"] == []
    assert reset_job["traffic_selection"]["source_job_id"] == root["id"]
    for job in (child, inherited.json(), replaced.json(), reset.json()):
        for field in ("capture", "capture_quality", "capture_limit", "capture_incomplete"):
            assert job[field] == root[field]
    assert repository.get_job(root["id"]) == before
    if sqlite:
        repository.close()


def selected_child(repository, client, root):
    response = rerun(
        client, root, traffic_selection={"include_filters": [{"candidate_ip": "10.0.0.1"}]}
    )
    assert response.status_code == 201, response.text
    child = repository.get_job(response.json()["id"])
    assert child is not None
    return child


@pytest.mark.parametrize(
    "corruption",
    [
        "null",
        "empty",
        "version",
        "unknown",
        "groups",
        "boolean_count",
        "float_count",
        "string_count",
        "selected_flows",
        "selected_packets",
        "source_bound",
        "dataset",
        "blank_source",
        "self_source",
        "missing_count",
    ],
)
@pytest.mark.parametrize("explicit", [False, True])
def test_corrupt_saved_selection_fails_closed_before_allocation(corruption, explicit):
    repository, client, root = selection_world()
    child = selected_child(repository, client, root)
    scope = child["traffic_selection"]
    if corruption == "null":
        child["traffic_selection"] = None
    elif corruption == "empty":
        child["traffic_selection"] = {}
    elif corruption == "version":
        scope["version"] = "unknown-v2"
    elif corruption == "unknown":
        scope["opaque"] = True
    elif corruption == "groups":
        scope["include_filters"] = [{}]
    elif corruption == "boolean_count":
        scope["source_flow_count"] = True
    elif corruption == "float_count":
        scope["source_flow_count"] = 28.0
    elif corruption == "string_count":
        scope["source_flow_count"] = "28"
    elif corruption == "selected_flows":
        scope["selected_flow_count"] += 1
    elif corruption == "selected_packets":
        scope["selected_packet_count"] += 1
    elif corruption == "source_bound":
        scope["source_flow_count"] = 0
    elif corruption == "dataset":
        scope["source_dataset_id"] = "foreign-dataset"
    elif corruption == "blank_source":
        scope["source_job_id"] = ""
    elif corruption == "self_source":
        scope["source_job_id"] = child["id"]
    elif corruption == "missing_count":
        del scope["source_packet_count"]
    repository.save_job_metadata(child)
    before = deepcopy(repository.list_jobs())
    options = {"traffic_selection": {}} if explicit else {}
    with patch("c2hunter_controller.app.build_job", wraps=build_job) as allocate:
        response = rerun(client, child, key="corrupt", **options)
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "REANALYSIS_SELECTION_SOURCE_UNAVAILABLE"
    allocate.assert_not_called()
    assert repository.list_jobs() == before


def test_deleted_original_allows_inheritance_but_not_replacement():
    repository, client, root = selection_world()
    child = selected_child(repository, client, root)
    assert repository.delete_job(root["id"])
    original_get = repository.get_job

    def only_parent(job_id):
        assert job_id != root["id"], "inheritance must not hydrate the deleted original"
        return original_get(job_id)

    with patch.object(repository, "get_job", side_effect=only_parent):
        inherited = rerun(client, child, key="deleted-inherit")
    assert inherited.status_code == 201, inherited.text
    assert inherited.json()["traffic_selection"] == child["traffic_selection"]
    for index, selection in enumerate(({}, {"include_filters": [{"port": 4444}]})):
        response = rerun(client, child, key=f"deleted-replace-{index}", traffic_selection=selection)
        assert response.status_code == 409, response.text
        assert response.json()["error"]["code"] == "REANALYSIS_SELECTION_SOURCE_UNAVAILABLE"


@pytest.mark.parametrize(
    "corruption",
    ["dataset", "module", "malformed_module", "selection", "flows", "packets", "identity"],
)
def test_replacement_rejects_foreign_or_changed_original(corruption):
    repository, client, root = selection_world()
    child = selected_child(repository, client, root)
    if corruption == "dataset":
        root["dataset_id"] = "foreign"
    elif corruption == "module":
        root["analysis"]["module"] = "ddos_attack"
    elif corruption == "malformed_module":
        root["analysis"] = None
    elif corruption == "selection":
        root["traffic_selection"] = {}
    elif corruption == "flows":
        root["flow_records"].pop()
    elif corruption == "packets":
        root["flow_records"][0]["packet_count"] += 1
    repository.save_job(root)
    original_get = repository.get_job

    def changed_identity(job_id):
        result = original_get(job_id)
        if corruption == "identity" and job_id == root["id"]:
            result["id"] = "foreign-job"
        return result

    before = deepcopy(repository.list_jobs())
    with (
        patch.object(repository, "get_job", side_effect=changed_identity),
        patch("c2hunter_controller.app.build_job", wraps=build_job) as allocate,
    ):
        response = rerun(client, child, key="foreign", traffic_selection={})
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "REANALYSIS_SELECTION_SOURCE_UNAVAILABLE"
    allocate.assert_not_called()
    assert repository.list_jobs() == before


@pytest.mark.parametrize(
    "selection", [None, {}, {"include_filters": [{"candidate_ip": "10.0.0.1", "protocol": "tcp"}]}]
)
def test_new_c2_replay_uses_private_binding_without_reacquiring_deleted_parent(selection):
    repository, client, root = selection_world()
    options = {} if selection is None else {"traffic_selection": selection}
    first = rerun(client, root, **options)
    assert first.status_code == 201, first.text
    stored = repository.get_job(first.json()["id"])
    assert stored.get("reanalysis_request_binding")
    assert "reanalysis_request_binding" not in first.json()
    assert repository.delete_job(root["id"])
    before = deepcopy(repository.list_jobs())
    with (
        patch.object(repository, "get_job", side_effect=AssertionError("replay reacquired source")),
        patch.object(repository, "create_job", side_effect=AssertionError("replay reserved job")),
    ):
        replay = rerun(client, root, **options)
    assert replay.status_code == 201, replay.text
    assert replay.json() == first.json()
    assert repository.list_jobs() == before


def test_inheritance_from_selected_nonfinal_parent_rejects_before_allocation():
    repository, client, root = selection_world()
    child = selected_child(repository, client, root)
    child["status"] = "ANALYZING"
    repository.save_job_metadata(child)
    with patch("c2hunter_controller.app.build_job", wraps=build_job) as allocate:
        response = rerun(client, child, key="unfinished-inherit")
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "REANALYSIS_SELECTION_SOURCE_NOT_FINAL"
    allocate.assert_not_called()


@pytest.mark.parametrize("module", ["ddos_attack", "network_anomaly"])
def test_non_c2_selection_has_its_closed_error_even_with_c2_override(module):
    _, client, root = selection_world(module=module)
    response = rerun(client, root, traffic_selection={}, single_host_detection_enabled=True)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "INVALID_REANALYSIS_TRAFFIC_SELECTION"


@pytest.mark.parametrize("count", [9_007_199_254_740_991, 9_007_199_254_740_992])
def test_new_selection_packet_counts_obey_exact_web_safe_integer_boundary(count):
    repository, client, root = selection_world()
    root["flow_records"] = root["flow_records"][:1]
    root["flow_records"][0]["packet_count"] = count
    root["capture"]["max_packets"] = count
    repository.save_job(root)
    before = deepcopy(repository.get_job(root["id"]))
    with patch("c2hunter_controller.app.build_job", wraps=build_job) as allocate:
        response = rerun(client, root, traffic_selection={})
    if count == 9_007_199_254_740_991:
        assert response.status_code == 201, response.text
        assert response.json()["traffic_selection"]["source_packet_count"] == count
        assert response.json()["traffic_selection"]["selected_packet_count"] == count
        child = repository.get_job(response.json()["id"])
        assert child["flow_records"][0]["packet_count"] == count
        inherited = rerun(client, child, key="safe-count-inherit")
        assert inherited.status_code == 201, inherited.text
        assert inherited.json()["traffic_selection"]["selected_packet_count"] == count
        assert allocate.call_count == 1
    else:
        assert response.status_code == 409, response.text
        assert response.json()["error"]["code"] == "REANALYSIS_SELECTION_SOURCE_UNAVAILABLE"
        allocate.assert_not_called()
        # Shared Flow/capture and unselected legacy omission remain unrestricted.
        legacy = rerun(client, root, key="legacy-unsafe-omission")
        assert legacy.status_code == 201, legacy.text
        assert "traffic_selection" not in legacy.json()
    assert repository.get_job(root["id"]) == before


@pytest.mark.parametrize("field", ["source_packet_count", "source_flow_count"])
def test_inherited_metadata_counts_reject_web_unsafe_integers_without_root_access(field):
    repository, client, root = selection_world()
    child = selected_child(repository, client, root)
    child["traffic_selection"][field] = 9_007_199_254_740_992
    repository.save_job_metadata(child)
    before = deepcopy(repository.get_job(child["id"]))
    original_get = repository.get_job

    def parent_only(job_id):
        assert job_id == child["id"]
        return original_get(job_id)

    with (
        patch.object(repository, "get_job", side_effect=parent_only),
        patch("c2hunter_controller.app.build_job", wraps=build_job) as allocate,
    ):
        response = rerun(client, child, key="unsafe-inherit")
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "REANALYSIS_SELECTION_SOURCE_UNAVAILABLE"
    allocate.assert_not_called()
    assert repository.get_job(child["id"]) == before


@pytest.mark.parametrize("field", ["id", "dataset_id"])
@pytest.mark.parametrize("length", [512, 513])
def test_new_selection_identity_limits_match_web_without_mutating_source(field, length):
    repository, client, root = selection_world()
    assert repository.delete_job(root["id"])
    root[field] = "x" * length
    repository.create_job(root)
    before = deepcopy(repository.get_job(root["id"]))
    with patch("c2hunter_controller.app.build_job", wraps=build_job) as allocate:
        response = rerun(client, root, traffic_selection={})
    if length == 512:
        assert response.status_code == 201, response.text
        child = repository.get_job(response.json()["id"])
        # The producer's own metadata must be accepted for subsequent inheritance.
        inherited = rerun(client, child, key="identity-inherit")
        assert inherited.status_code == 201, inherited.text
    else:
        assert response.status_code == 409, response.text
        assert response.json()["error"]["code"] == "REANALYSIS_SELECTION_SOURCE_UNAVAILABLE"
        allocate.assert_not_called()
    assert repository.get_job(root["id"]) == before


@pytest.mark.parametrize("length", [256, 257])
def test_produced_dataset_identity_obeys_web_utf16_units(length):
    repository, client, root = selection_world()
    root["dataset_id"] = "😀" * length
    repository.save_job(root)
    before = deepcopy(repository.get_job(root["id"]))
    with patch("c2hunter_controller.app.build_job", wraps=build_job) as allocate:
        response = rerun(client, root, traffic_selection={})
    if length == 256:
        assert response.status_code == 201, response.text
    else:
        assert response.status_code == 409, response.text
        assert response.json()["error"]["code"] == "REANALYSIS_SELECTION_SOURCE_UNAVAILABLE"
        allocate.assert_not_called()
    assert repository.get_job(root["id"]) == before


def test_reanalysis_selects_bidirectional_raw_input_without_changing_source():
    repository = MemoryRepository()
    client = api(repository)
    flows = []
    for original in synthetic_flows():
        outbound = {
            **original,
            "destination_port": 443,
            "raw_packet_hex": "160303",
            "payload_sample_hex": "160303",
            "tls_fingerprint": "retained-tls-fingerprint",
            "tcp_sequence": 12345,
            "transport_payload_length": 3,
            "packet_evidence_complete": True,
        }
        inbound = {
            **outbound,
            "source_ip": outbound["destination_ip"],
            "destination_ip": outbound["source_ip"],
            "source_port": 443,
            "destination_port": outbound["source_port"],
            "direction": "INBOUND",
        }
        flows.extend([outbound, inbound])
    created = client.post("/api/v1/analysis-jobs", json=payload(flows=flows, key="selection-root"))
    assert created.status_code == 201, created.text
    root = created.json()
    assert root["status"] == "COMPLETED"
    before = deepcopy(repository.get_job(root["id"]))
    assert before is not None
    expected = [
        record
        for record in before["flow_records"]
        if "10.0.0.1" in {record["source_ip"], record["destination_ip"]}
    ]

    response = client.post(
        f"/api/v1/analysis-jobs/{root['id']}/reanalyze",
        json={
            "idempotency_key": "selection-child",
            "traffic_selection": {
                "include_filters": [{"candidate_ip": "10.0.0.1", "protocol": "tcp", "port": 443}]
            },
        },
    )

    assert response.status_code == 201, response.text
    child = response.json()
    assert child["parent_job_id"] == root["id"]
    assert child["dataset_id"] == root["dataset_id"]
    assert child["status"] == "COMPLETED"
    assert child["traffic_selection"] == {
        "version": "reanalysis-traffic-selection-v1",
        "source_job_id": root["id"],
        "source_dataset_id": root["dataset_id"],
        "include_filters": [{"candidate_ip": "10.0.0.1/32", "protocol": "TCP", "port": 443}],
        "exclude_filters": [],
        "source_flow_count": len(before["flow_records"]),
        "selected_flow_count": len(expected),
        "source_packet_count": sum(record["packet_count"] for record in before["flow_records"]),
        "selected_packet_count": sum(record["packet_count"] for record in expected),
    }
    stored = repository.get_job(child["id"])
    assert stored is not None
    assert stored["flow_records"] == expected
    assert {record["direction"] for record in expected} == {"INBOUND", "OUTBOUND"}
    assert repository.get_job(root["id"]) == before
    assert "traffic_selection" not in child["analysis"]
    assert "traffic_selection" not in root
    assert "flow_records" not in child
    assert "reanalysis_request_binding" not in child
