"""Exact old replay identities with bounded service-only request encoding."""

import hashlib
import json
import tracemalloc

import pytest
from test_analysis_job_api import synthetic_flows
from test_analysis_jobs_router import Harness
from test_single_host_mode_api import creation_request

from c2hunter_controller.analysis_job_requests import service_binding
from c2hunter_controller.schemas import AnalysisJobCreate, PcapAnalysisJobCreate

PORTS = "non_well_known_port_exclusions"
LARGE = (1 << 4096) - 1


def _old_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _old_binding(route, model):
    intent = model.model_dump(mode="json", exclude={"flow_records"})
    if "detector_weights" not in model.analysis.model_fields_set:
        intent["analysis"]["detector_weights"] = None
    if isinstance(model, AnalysisJobCreate):
        digest = hashlib.sha256()
        for row in model.flow_records:
            digest.update(_old_bytes(row.model_dump(mode="json")) + b"\n")
        intent["flow_records_sha256"] = digest.hexdigest()
    return hashlib.sha256(_old_bytes({"route": route, "request": intent})).hexdigest()


def _measured(route, model):
    # Measure only binding; the request and the oracle are not simultaneous inputs.
    own_trace = not tracemalloc.is_tracing()
    if own_trace:
        tracemalloc.start()
    try:
        current, prior = tracemalloc.get_traced_memory()
        binding = service_binding(route, model)
        peak = tracemalloc.get_traced_memory()[1]
        return binding, peak - max(current, prior)
    finally:
        if own_trace:
            tracemalloc.stop()


@pytest.mark.parametrize("route", ["ordinary", "initiate"])
def test_combined_integer_expansion_does_not_require_a_whole_request_copy(route):
    # Each individual field is valid. Even this small prefix expands past 2 MiB.
    policy = {"c2_policy_version": "service-v1", PORTS: [LARGE, -LARGE] * 1024}
    if route == "ordinary":
        _, body = creation_request("HISTORICAL", analysis=policy)
        body["flow_records"] = synthetic_flows()[:2]
        model = AnalysisJobCreate.model_validate(body)
    else:
        _, body = creation_request("PCAP_UPLOAD", analysis=policy)
        model = PcapAnalysisJobCreate.model_validate(body)
    expected = _old_binding(route, model)
    actual, peak = _measured(route, model)
    assert actual == expected
    assert peak < 2 * 1024 * 1024


@pytest.mark.parametrize("field", ["domain", "sensor_group_id", "protocols"])
def test_request_and_flow_text_boundaries_preserve_the_exact_compact_bytes(field):
    _, body = creation_request("HISTORICAL", analysis={"c2_policy_version": "service-v1"})
    # Escape sequences and non-BMP text cross the output chunk boundaries.
    text = ("🟢" * 4095 + '\\"\n한') * 64
    body["flow_records"] = synthetic_flows()[:2]
    if field == "domain":
        body["flow_records"][1][field] = text
    elif field == "protocols":
        body["capture"][field] = ["TCP", text]
    else:
        body[field] = text
    model = AnalysisJobCreate.model_validate(body)
    expected = _old_binding("ordinary", model)
    actual, peak = _measured("ordinary", model)
    assert actual == expected
    assert peak < 2 * 1024 * 1024


@pytest.mark.parametrize("field", ["protocols", "directions", "sensor_ids", "tcp_flags"])
def test_large_validated_collections_are_not_copied_for_binding(field):
    _, body = creation_request("HISTORICAL", analysis={"c2_policy_version": "service-v1"})
    body["flow_records"] = synthetic_flows()[:2]
    if field == "tcp_flags":
        body["flow_records"][0][field] = {f"flag{i}": i for i in range(65_536)}
    elif field == "sensor_ids":
        body[field] = [f"s{i}" for i in range(270_000)]
    else:
        body["capture"][field] = ["INBOUND" if field == "directions" else "TCP"] * 270_000
    model = AnalysisJobCreate.model_validate(body)
    expected = _old_binding("ordinary", model)
    actual, peak = _measured("ordinary", model)
    assert actual == expected
    assert peak < 2 * 1024 * 1024


def test_excessive_inline_flag_sort_is_refused_before_reservation():
    h = Harness()
    url, body = creation_request(
        "HISTORICAL", key="flags", analysis={"c2_policy_version": "service-v1"}
    )
    body["sensor_ids"] = ["s"]
    flags = {f"flag{i}": i for i in range(65_537)}
    body["flow_records"] = [dict(synthetic_flows()[0], sensor_id="s", tcp_flags=flags)]
    denied = h.client.post(url, json=body)
    assert denied.status_code == 422
    assert denied.json()["code"] == "C2_POLICY_BINDING_LIMIT"
    assert h.events() == []
    assert h.repo.get_job_by_idempotency("flags") is None
    flags.clear()
    assert h.client.post(url, json=body).status_code == 201
