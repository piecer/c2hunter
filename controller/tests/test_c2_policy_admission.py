"""Pin opt-in policy semantics before allocation, including primary and replay routes."""

from copy import deepcopy

import pytest
from pydantic import ValidationError
from test_analysis_job_api import api
from test_analysis_jobs_router import BINARY, JOBS, PCAPS, Harness, capture, ordinary
from test_single_host_mode_api import creation_request

from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import AnalysisParameters, ReanalysisRequest

POLICY = "c2_policy_version"
WINDOW = "command_correlation_window_seconds"
SERVICE = {POLICY: "service-v1", WINDOW: 7}


def test_default_wire_and_explicit_rollback_are_legacy():
    baseline = AnalysisParameters().model_dump(mode="json")
    assert POLICY not in baseline
    assert baseline["minimum_candidate_score"] == 0
    assert baseline["max_candidates"] == 100
    assert baseline["single_host_detection_enabled"] is False
    assert baseline[WINDOW] == 10
    assert AnalysisParameters(c2_policy_version="legacy").model_dump(mode="json") == baseline
    assert AnalysisParameters.model_validate(SERVICE).model_dump()[POLICY] == "service-v1"


@pytest.mark.parametrize("invalid", [None, False, 1, "", "SERVICE-V1", "service-v1 ", {}])
def test_invalid_version_is_never_inherited(invalid):
    with pytest.raises(ValidationError):
        AnalysisParameters.model_validate({POLICY: invalid})
    with pytest.raises(ValidationError):
        ReanalysisRequest.model_validate({"idempotency_key": "child", POLICY: invalid})


@pytest.mark.parametrize("mode", ["LIVE", "HISTORICAL", "PCAP_UPLOAD"])
def test_opt_in_roundtrips_through_real_creation(mode):
    repo = MemoryRepository()
    client = api(repo)
    path, body = creation_request(mode, analysis=SERVICE)
    result = client.post(path, json=body)
    assert result.status_code == 201, result.text
    job = result.json()
    assert job["analysis"].items() >= SERVICE.items()
    assert "c2_policy_binding" not in job
    stored = repo.get_job(job["id"])
    assert stored and stored["analysis"] == job["analysis"]


@pytest.mark.parametrize("module", ["network_anomaly", "ddos_attack"])
def test_wrong_module_is_rejected_before_reservation_or_binary_parse(module):
    h = Harness()
    assert h.client.post(JOBS, json=ordinary("x", module, **SERVICE)).status_code == 422
    response = h.client.post(
        PCAPS,
        params={"name": "x", "filename": "x.pcap", "analysis_module": module, **SERVICE},
        content=b"not a capture",
        headers={"content-type": "application/octet-stream"},
    )
    assert response.status_code == 422
    assert h.events() == []


def submit(h, method, analysis, content=None):
    if method == "binary":
        return h.client.post(
            PCAPS,
            params={"name": "x", "filename": "x.pcap", "idempotency_key": "x", **analysis},
            content=content or capture(),
            headers=BINARY,
        )
    if method == "staged":
        path, body = creation_request("PCAP_UPLOAD", key="x", analysis=analysis)
        return h.client.post(path, json=body)
    return h.client.post(JOBS, json=ordinary("x", **analysis))


@pytest.mark.parametrize("method", ["ordinary", "staged", "binary"])
@pytest.mark.parametrize("race", [False, True])
@pytest.mark.parametrize(
    "before,after", [({}, SERVICE), (SERVICE, {}), (SERVICE, {**SERVICE, WINDOW: 4})]
)
def test_replay_cannot_change_policy(method, race, before, after, monkeypatch):
    h = Harness()
    initial = submit(h, method, before)
    assert initial.status_code == 201, initial.text
    h.calls.reset_mock()
    if race:
        monkeypatch.setattr(h.repo, "get_job_by_idempotency", lambda key: None)
    conflict = submit(h, method, after)
    assert conflict.status_code == 409, conflict.text
    assert conflict.json()["code"] == "C2_POLICY_IDEMPOTENCY_CONFLICT"
    assert h.events()[-1:] == (["reserve"] if race else [])
    h.calls.execute.assert_not_called()


@pytest.mark.parametrize("method", ["ordinary", "staged", "binary"])
def test_exact_policy_replay_precedes_mutable_defaults(method):
    h = Harness()
    initial = submit(h, method, SERVICE)
    assert initial.status_code == 201, initial.text
    h.calls.reset_mock()
    assert submit(h, method, SERVICE).json() == initial.json()
    if method == "binary":
        assert submit(h, method, SERVICE, capture(100)).status_code == 409
    assert h.events() == ["public"]


def test_explicit_policy_change_creates_a_new_immutable_analysis():
    repo = MemoryRepository()
    client = api(repo)
    path, body = creation_request("HISTORICAL")
    first = client.post(path, json=body).json()
    before = deepcopy(repo.get_job(first["id"]))
    endpoint = f"{JOBS}/{first['id']}/reanalyze"
    params = {"idempotency_key": "new", **SERVICE}
    reply = client.post(endpoint, json=params)
    assert reply.status_code == 201, reply.text
    new = reply.json()
    assert new["dataset_id"] == first["dataset_id"]
    assert new["analysis"].items() >= SERVICE.items()
    assert client.post(endpoint, json=params).json()["id"] == new["id"]
    assert client.post(endpoint, json={**params, WINDOW: 8}).status_code == 409
    assert repo.get_job(first["id"]) == before
    child = f"{JOBS}/{new['id']}/reanalyze"
    inherited = client.post(child, json={"idempotency_key": "inherit"})
    assert inherited.json()["analysis"] == new["analysis"]
    rollback = client.post(child, json={"idempotency_key": "rollback", POLICY: "legacy"})
    assert rollback.status_code == 201 and POLICY not in rollback.json()["analysis"]


@pytest.mark.parametrize("bad", [None, True, 0, 31, "5", 2.5])
def test_service_requires_integer_window(bad):
    with pytest.raises(ValidationError):
        AnalysisParameters.model_validate({**SERVICE, WINDOW: bad})
    with pytest.raises(ValidationError):
        ReanalysisRequest.model_validate({"idempotency_key": "x", **SERVICE, WINDOW: bad})
