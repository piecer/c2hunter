"""Exact endpoint scope admission without changing retained source snapshots."""

import json
from copy import deepcopy

import pytest
from pydantic import ValidationError
from test_analysis_job_api import api, synthetic_flows
from test_single_host_mode_api import creation_request

from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import AnalysisJobCreate, AnalysisParameters, ReanalysisRequest


@pytest.mark.parametrize("value", ["10.0.0.1", "2001:0DB8:0000::1", None])
def test_target_schema_normalizes_exact_addresses_and_omits_absent_wire_default(value):
    parameters = AnalysisParameters(target_ip=value)
    expected = "2001:db8::1" if value == "2001:0DB8:0000::1" else value
    assert parameters.target_ip == expected
    serialized = parameters.model_dump(mode="json")
    assert serialized.get("target_ip") == expected
    assert ("target_ip" in serialized) is (expected is not None)
    assert json.loads(parameters.model_dump_json()) == serialized
    url, request = creation_request("HISTORICAL", analysis={"target_ip": value})
    nested = AnalysisJobCreate.model_validate(request).model_dump(mode="json")
    assert nested["analysis"].get("target_ip") == expected
    assert ("target_ip" in nested["analysis"]) is (expected is not None)
    assert "target_ip" not in AnalysisParameters().model_dump()


@pytest.mark.parametrize(
    "value",
    [
        "",
        " 10.0.0.1",
        "10.0.0.1 ",
        "10.0.0.1/32",
        "example.test",
        "fe80::1%eth0",
        "x" * 46,
        1,
        True,
        [],
        {},
    ],
)
@pytest.mark.parametrize("model", [AnalysisParameters, ReanalysisRequest])
def test_target_schema_rejects_non_exact_ip_values(model, value):
    with pytest.raises(ValidationError):
        model.model_validate(
            {"idempotency_key": "invalid", "target_ip": value}
            if model is ReanalysisRequest
            else {"target_ip": value}
        )


@pytest.mark.parametrize("mode", ["LIVE", "HISTORICAL", "PCAP_UPLOAD"])
def test_initial_target_is_saved_without_changing_raw_snapshot(mode):
    repository = MemoryRepository()
    client = api(repository)
    url, request = creation_request(mode, analysis={"target_ip": "2001:0DB8::1"})
    response = client.post(url, json=request)
    assert response.status_code == 201, response.text
    job = response.json()
    assert job["analysis"]["target_ip"] == "2001:db8::1"
    assert repository.get_job(job["id"])["analysis"]["target_ip"] == "2001:db8::1"


@pytest.mark.parametrize("override", ["inherit", None, "10.0.0.2"])
def test_reanalysis_target_inherits_replaces_or_clears_without_dropping_raw(override):
    repository = MemoryRepository()
    client = api(repository)
    url, request = creation_request("HISTORICAL", analysis={"target_ip": "10.0.0.1"})
    request["flow_records"] = synthetic_flows()
    source_response = client.post(url, json=request)
    assert source_response.status_code == 201, source_response.text
    source = source_response.json()
    before = deepcopy(repository.get_job(source["id"]))
    child_request = {"idempotency_key": "target-child"}
    if override != "inherit":
        child_request["target_ip"] = override
    response = client.post(f"/api/v1/analysis-jobs/{source['id']}/reanalyze", json=child_request)
    assert response.status_code == 201, response.text
    child = response.json()
    expected = "10.0.0.1" if override == "inherit" else override
    assert child["analysis"].get("target_ip") == expected
    assert ("target_ip" in child["analysis"]) is (expected is not None)
    saved = repository.get_job(child["id"])
    assert saved["flow_records"] == before["flow_records"]
    assert repository.get_job(source["id"]) == before


@pytest.mark.parametrize("module", ["network_anomaly", "ddos_attack"])
@pytest.mark.parametrize("value", [None, "10.0.0.1"])
def test_non_c2_reanalysis_rejects_explicit_target_even_null(module, value):
    from test_reanalysis_traffic_selection_api import selection_world

    repository, client, source = selection_world(module=module)
    response = client.post(
        f"/api/v1/analysis-jobs/{source['id']}/reanalyze",
        json={"idempotency_key": "not-c2", "target_ip": value},
    )
    assert response.status_code == 422, response.text
    assert len(repository.list_jobs()) == 1


@pytest.mark.parametrize("target", ["10.0.0.1", "2001:0DB8::1"])
def test_legacy_binary_upload_admits_target(target):
    from test_ddos_reference_admission import capture

    repository = MemoryRepository()
    client = api(repository)
    response = client.post(
        "/api/v1/pcap-analysis-jobs",
        params={"name": "target-upload", "filename": "target.pcap", "target_ip": target},
        content=capture(60),
        headers={"content-type": "application/octet-stream"},
    )
    assert response.status_code == 201, response.text
    expected = "2001:db8::1" if ":" in target else target
    assert response.json()["analysis"]["target_ip"] == expected
    saved = repository.get_job(response.json()["id"])
    assert saved["analysis"]["target_ip"] == expected


@pytest.mark.parametrize("module", ["c2", "network_anomaly", "ddos_attack"])
def test_legacy_binary_upload_rejects_invalid_target_before_parsing(module):
    from unittest.mock import patch

    client = api()
    from c2hunter_analysis.pcap import parse_pcap

    with patch("c2hunter_controller.app.parse_pcap", wraps=parse_pcap) as parse:
        response = client.post(
            "/api/v1/pcap-analysis-jobs",
            params={
                "name": "target-upload",
                "filename": "target.pcap",
                "target_ip": "10.0.0.1/32",
                "analysis_module": module,
            },
            content=b"not a capture",
            headers={"content-type": "application/octet-stream"},
        )
    assert response.status_code == 422, response.text
    parse.assert_not_called()


@pytest.mark.parametrize("mode", ["HISTORICAL", "PCAP_UPLOAD", "BINARY"])
@pytest.mark.parametrize("first_target", [None, "10.0.0.1"])
def test_initial_replay_cannot_adopt_or_change_target(mode, first_target):
    from test_ddos_reference_admission import capture

    repository = MemoryRepository()
    client = api(repository)
    if mode == "BINARY":
        url = "/api/v1/pcap-analysis-jobs"
        request = {"name": "scope", "filename": "scope.pcap", "idempotency_key": "scope"}
        if first_target is not None:
            request["target_ip"] = first_target

        def send(value):
            return client.post(
                url,
                params=value,
                content=capture(60),
                headers={"content-type": "application/octet-stream"},
            )
    else:
        url, request = creation_request(mode, analysis={"target_ip": first_target})

        def send(value):
            return client.post(url, json=value)

    first = send(request)
    assert first.status_code == 201, first.text
    original = deepcopy(repository.get_job(first.json()["id"]))
    changed = deepcopy(request)
    if mode == "BINARY":
        changed["target_ip"] = "10.0.0.2"
    else:
        changed["analysis"]["target_ip"] = "10.0.0.2"
    conflict = send(changed)
    assert conflict.status_code == 409, conflict.text
    replay = send(request)
    assert replay.status_code == 201, replay.text
    assert replay.json()["id"] == first.json()["id"]
    assert repository.get_job(first.json()["id"]) == original
    assert len(repository.list_jobs()) == 1


def test_reanalysis_target_null_and_omitted_intents_conflict():
    from test_reanalysis_traffic_selection_api import rerun, selection_world

    _, client, source = selection_world()
    first = rerun(client, source)
    assert first.status_code == 201, first.text
    clear = rerun(client, source, target_ip=None)
    assert clear.status_code == 409, clear.text


def test_legacy_reanalysis_winner_cannot_adopt_explicit_target():
    from test_reanalysis_traffic_selection_api import rerun, selection_world

    repository, client, source = selection_world()
    first = rerun(client, source)
    saved = repository.get_job(first.json()["id"])
    saved.pop("reanalysis_request_binding")
    repository.save_job_metadata(saved)
    response = rerun(client, source, target_ip="10.0.0.1")
    assert response.status_code == 409, response.text


@pytest.mark.parametrize("module", ["network_anomaly", "ddos_attack"])
def test_target_is_c2_only(module):
    with pytest.raises(ValidationError):
        AnalysisParameters(module=module, target_ip="10.0.0.1")
    assert "target_ip" not in AnalysisParameters(module=module, target_ip=None).model_dump()
