from copy import deepcopy
from unittest.mock import patch

import pytest
from test_analysis_history_pcap_api import _pcap_for_packets, _udp_packet
from test_analysis_job_api import api, payload, synthetic_flows

from c2hunter_controller.jobs import build_job
from c2hunter_controller.repositories import MemoryRepository


def creation_request(
    mode: str, *, key: str = "single-host", analysis: dict[str, object] | None = None
) -> tuple[str, dict[str, object]]:
    if mode == "PCAP_UPLOAD":
        return "/api/v1/pcap-analysis-jobs/initiate", {
            "name": "single-host-staged",
            "filename": "capture.pcap",
            "idempotency_key": key,
            "analysis_module": "c2",
            "internal_networks": ["10.0.0.0/8"],
            "analysis": analysis or {},
        }
    request = payload(key=key)
    request["mode"] = mode
    parameters = request["analysis"]
    assert isinstance(parameters, dict)
    parameters.update(analysis or {})
    return "/api/v1/analysis-jobs", request


@pytest.mark.parametrize("mode", ["LIVE", "HISTORICAL", "PCAP_UPLOAD"])
@pytest.mark.parametrize("value", [None, False, True])
def test_creation_snapshots_mode_in_http_and_saved_settings(mode, value):
    repository = MemoryRepository()
    client = api(repository)
    parameters = {} if value is None else {"single_host_detection_enabled": value}
    url, request = creation_request(mode, analysis=parameters)

    response = client.post(url, json=request)

    assert response.status_code == 201, response.text
    job = response.json()
    expected = False if value is None else value
    assert job["analysis"]["single_host_detection_enabled"] is expected
    stored = repository.get_job(job["id"])
    assert stored is not None
    assert stored["analysis"]["single_host_detection_enabled"] is expected
    readback = client.get(f"/api/v1/analysis-jobs/{job['id']}")
    assert readback.status_code == 200, readback.text
    assert readback.json()["analysis"]["single_host_detection_enabled"] is expected
    replay = client.post(url, json=request)
    assert replay.status_code == 201, replay.text
    assert replay.json()["id"] == job["id"]
    assert replay.json()["analysis"]["single_host_detection_enabled"] is expected


@pytest.mark.parametrize("mode", ["LIVE", "HISTORICAL", "PCAP_UPLOAD"])
@pytest.mark.parametrize("value", ["true", "false", "yes", "", 0, 1, 0.0, 1.0, None, [], {}])
def test_creation_rejects_non_json_booleans_before_allocation(mode, value):
    client = api()
    url, request = creation_request(mode, analysis={"single_host_detection_enabled": value})

    with patch("c2hunter_controller.app.build_job", wraps=build_job) as allocate:
        response = client.post(url, json=request)

    assert response.status_code == 422, response.text
    allocate.assert_not_called()


@pytest.mark.parametrize("source_enabled", [True, False])
@pytest.mark.parametrize("override", [False, True, "inherit"])
def test_reanalysis_inherits_or_overrides_without_changing_source(source_enabled, override):
    repository = MemoryRepository()
    client = api(repository)
    url, request = creation_request(
        "HISTORICAL", analysis={"single_host_detection_enabled": source_enabled}
    )
    request["flow_records"] = synthetic_flows()
    created = client.post(url, json=request)
    assert created.status_code == 201, created.text
    source = created.json()
    before = deepcopy(repository.get_job(source["id"]))
    rerun: dict[str, object] = {"idempotency_key": "single-host-child"}
    if override != "inherit":
        rerun["single_host_detection_enabled"] = override

    url = f"/api/v1/analysis-jobs/{source['id']}/reanalyze"
    response = client.post(url, json=rerun)

    assert response.status_code == 201, response.text
    child = response.json()
    expected = source_enabled if override == "inherit" else override
    assert child["analysis"]["single_host_detection_enabled"] is expected
    assert child["id"] != source["id"]
    assert child["parent_job_id"] == source["id"]
    assert child["dataset_id"] == source["dataset_id"]
    saved = repository.get_job(child["id"])
    assert saved is not None
    assert saved["analysis"]["single_host_detection_enabled"] is expected
    readback = client.get(f"/api/v1/analysis-jobs/{child['id']}")
    assert readback.status_code == 200, readback.text
    assert readback.json()["analysis"]["single_host_detection_enabled"] is expected
    replay = client.post(url, json=rerun)
    assert replay.status_code == 201, replay.text
    assert replay.json()["id"] == child["id"]
    assert replay.json()["analysis"]["single_host_detection_enabled"] is expected
    assert repository.get_job(source["id"]) == before
    assert (
        client.get(f"/api/v1/analysis-jobs/{source['id']}").json()["analysis"] == source["analysis"]
    )


@pytest.mark.parametrize("value", [None, "true", "false", "yes", "", 0, 1, 0.0, 1.0, [], {}])
def test_reanalysis_rejects_non_json_booleans_before_source_lookup(value):
    repository = MemoryRepository()
    client = api(repository)

    with patch.object(repository, "get_job", wraps=repository.get_job) as lookup:
        response = client.post(
            "/api/v1/analysis-jobs/not-found/reanalyze",
            json={"idempotency_key": "invalid-boolean", "single_host_detection_enabled": value},
        )

    assert response.status_code == 422, response.text
    lookup.assert_not_called()


@pytest.mark.parametrize(
    ("module", "error_code"),
    [
        ("ddos_attack", "INVALID_DDOS_REANALYSIS_PARAMETER"),
        ("network_anomaly", "INVALID_C2_REANALYSIS_PARAMETER"),
    ],
)
@pytest.mark.parametrize("value", [False, True])
def test_non_c2_reanalysis_rejects_single_host_override_before_allocation(
    module, error_code, value
):
    repository = MemoryRepository()
    client = api(repository)
    url, request = creation_request("HISTORICAL", analysis={"module": module})
    created = client.post(url, json=request)
    assert created.status_code == 201, created.text
    source = created.json()
    before = deepcopy(repository.get_job(source["id"]))

    with patch("c2hunter_controller.app.build_job", wraps=build_job) as allocate:
        response = client.post(
            f"/api/v1/analysis-jobs/{source['id']}/reanalyze",
            json={"idempotency_key": "non-c2-override", "single_host_detection_enabled": value},
        )

    assert response.status_code == 422, response.text
    assert response.json()["error"]["code"] == error_code
    allocate.assert_not_called()
    assert repository.get_job(source["id"]) == before


@pytest.mark.parametrize("query_value", ["null", "2", "maybe", ""])
def test_legacy_pcap_rejects_invalid_query_boolean_before_allocation(query_value):
    client = api()
    capture = _pcap_for_packets([_udp_packet("10.0.0.1", "203.0.113.77", 50001, 1)])

    with patch("c2hunter_controller.app.build_job", wraps=build_job) as allocate:
        response = client.post(
            "/api/v1/pcap-analysis-jobs",
            params={
                "name": "invalid-single-host-pcap",
                "filename": "capture.pcap",
                "single_host_detection_enabled": query_value,
            },
            content=capture,
            headers={"content-type": "application/vnd.tcpdump.pcap"},
        )

    assert response.status_code == 422, response.text
    allocate.assert_not_called()


@pytest.mark.parametrize("value", [False, True])
def test_staged_pcap_capture_preserves_snapshotted_mode(value):
    repository = MemoryRepository()
    client = api(repository)
    url, request = creation_request(
        "PCAP_UPLOAD", analysis={"single_host_detection_enabled": value}
    )
    created = client.post(url, json=request)
    assert created.status_code == 201, created.text
    job = created.json()
    capture = _pcap_for_packets([_udp_packet("10.0.0.1", "203.0.113.77", 50001, 1)])

    response = client.put(
        f"/api/v1/pcap-analysis-jobs/{job['id']}/capture",
        content=capture,
        headers={"content-type": "application/vnd.tcpdump.pcap"},
    )

    assert response.status_code == 202, response.text
    assert response.json()["analysis"]["single_host_detection_enabled"] is value
    stored = repository.get_job(job["id"])
    assert stored is not None
    assert stored["analysis"]["single_host_detection_enabled"] is value
    assert repository.get_job_capture(job["id"]) == capture
    readback = client.get(f"/api/v1/analysis-jobs/{job['id']}")
    assert readback.status_code == 200, readback.text
    assert readback.json()["analysis"]["single_host_detection_enabled"] is value


def test_legacy_reanalysis_without_saved_mode_defaults_off_without_mutating_source():
    repository = MemoryRepository()
    client = api(repository)
    created = client.post("/api/v1/analysis-jobs", json=payload())
    assert created.status_code == 201, created.text
    source = repository.get_job(created.json()["id"])
    assert source is not None
    source["analysis"].pop("single_host_detection_enabled")
    repository.save_job_metadata(source)
    before = deepcopy(repository.get_job(source["id"]))

    response = client.post(
        f"/api/v1/analysis-jobs/{source['id']}/reanalyze",
        json={"idempotency_key": "legacy-single-host-child"},
    )

    assert response.status_code == 201, response.text
    assert response.json()["analysis"]["single_host_detection_enabled"] is False
    assert response.json()["dataset_id"] == source["dataset_id"]
    assert repository.get_job(source["id"]) == before


@pytest.mark.parametrize("module", ["network_anomaly", "ddos_attack"])
def test_non_c2_reanalysis_without_single_host_override_remains_accepted(module):
    client = api()
    url, request = creation_request("HISTORICAL", analysis={"module": module})
    created = client.post(url, json=request)
    assert created.status_code == 201, created.text
    source = created.json()

    response = client.post(
        f"/api/v1/analysis-jobs/{source['id']}/reanalyze",
        json={"idempotency_key": "non-c2-inherit"},
    )

    assert response.status_code == 201, response.text
    assert response.json()["analysis"]["module"] == module
    assert response.json()["analysis"]["single_host_detection_enabled"] is False


@pytest.mark.parametrize("mode", ["LIVE", "HISTORICAL", "PCAP_UPLOAD"])
def test_single_host_mode_does_not_lower_minimum_distinct_clients(mode):
    client = api()
    url, request = creation_request(
        mode, analysis={"single_host_detection_enabled": True, "minimum_distinct_clients": 1}
    )

    with patch("c2hunter_controller.app.build_job", wraps=build_job) as allocate:
        response = client.post(url, json=request)

    assert response.status_code == 422, response.text
    allocate.assert_not_called()


def test_single_host_reanalysis_does_not_lower_minimum_distinct_clients():
    client = api()

    response = client.post(
        "/api/v1/analysis-jobs/not-found/reanalyze",
        json={
            "idempotency_key": "single-host-minimum-clients",
            "single_host_detection_enabled": True,
            "minimum_distinct_clients": 1,
        },
    )

    assert response.status_code == 422, response.text


@pytest.mark.parametrize(
    ("query_value", "expected"),
    [("true", True), ("false", False), ("1", True), ("0", False), ("on", True), (None, False)],
)
def test_legacy_pcap_query_snapshots_single_host_mode(query_value, expected):
    repository = MemoryRepository()
    client = api(repository)
    capture = _pcap_for_packets([_udp_packet("10.0.0.1", "203.0.113.77", 50001, 1)])
    params = {
        "name": "single-host-pcap",
        "filename": "capture.pcap",
        "idempotency_key": "single-host-pcap",
    }
    if query_value is not None:
        params["single_host_detection_enabled"] = query_value

    response = client.post(
        "/api/v1/pcap-analysis-jobs",
        params=params,
        content=capture,
        headers={"content-type": "application/vnd.tcpdump.pcap"},
    )

    assert response.status_code == 201, response.text
    job = response.json()
    assert job["analysis"]["single_host_detection_enabled"] is expected
    stored = repository.get_job(job["id"])
    assert stored is not None
    assert stored["analysis"]["single_host_detection_enabled"] is expected
    readback = client.get(f"/api/v1/analysis-jobs/{job['id']}")
    assert readback.status_code == 200, readback.text
    assert readback.json()["analysis"]["single_host_detection_enabled"] is expected


def test_reanalysis_openapi_describes_optional_non_nullable_boolean():
    client = api()
    response = client.get("/openapi.json")
    assert response.status_code == 200
    schema = response.json()["components"]["schemas"]["ReanalysisRequest"]
    option = schema["properties"]["single_host_detection_enabled"]
    assert option["type"] == "boolean"
    assert "anyOf" not in option
    assert "default" not in option
    assert "single_host_detection_enabled" not in schema.get("required", [])
