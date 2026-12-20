"""Both publication paths must report only the enclosing job's command fallback."""

from copy import deepcopy
from dataclasses import replace

import pytest
from c2hunter_analysis.c2_input import normalize_flows
from c2hunter_analysis.custom import CustomDetector, DetectorRegistryCache
from c2hunter_analysis.detectors import DEFAULT_DETECTORS, run_detectors
from c2hunter_analysis.policy_trace import bound_policy_coverage
from c2hunter_worker import analysis as worker
from test_c2_policy_support_pipeline import row
from test_service_nested_registry import _job

from c2hunter_controller import jobs
from c2hunter_controller.c2_result_admission import admit_c2_result
from c2hunter_controller.policy_publication import admit_policy, require_policy_pin


def _anchors(count):
    return [
        row(
            5 * i + 4 * (i % 2),
            source_ip="198.51.100.6",
            destination_ip="10.0.0.3",
            source_port=443,
            destination_port=53333,
            direction="INBOUND",
            protocol="UDP",
        )
        for i in range(count)
    ]


def _publish(adapter, job):
    data = deepcopy(job)
    if adapter is jobs:
        selected = jobs.calculate(data, [])
        selection = data["candidate_selection"]
        fields = data
    else:
        result = worker.execute_analysis(data)
        selected, selection = admit_c2_result(data["analysis"], result, data["id"])
        detached = {
            k: v for k, v in data.items() if k not in ("flow_records", "payload_signatures")
        }
        require_policy_pin(detached)
        fields = admit_policy(detached, result, selected, selection)
    assert data["analysis"] == job["analysis"] and data["flow_records"] == job["flow_records"]
    coverage, trace = fields["c2_policy_coverage"], fields["c2_policy_trace"]
    assert coverage == bound_policy_coverage(job, trace)
    winners = [(item["candidate_kind"], item["score"], item["evidence"]) for item in selected]
    return winners, selection, coverage, trace


@pytest.mark.parametrize("adapter", [jobs, worker], ids=["controller", "worker"])
@pytest.mark.parametrize("selected", [False, True], ids=["empty", "selected"])
@pytest.mark.parametrize("owner,other", [(128, 129), (129, 128)])
def test_nested_registry_preserves_published_coverage(monkeypatch, adapter, selected, owner, other):
    monkeypatch.delenv("C2HUNTER_CUSTOM_DETECTORS_DIR", raising=False)
    rows = _anchors(owner)
    if selected:
        rows.extend(row(t, quality=True) for t in range(0, 150, 30))
    job = _job(rows, c2_policy_version="service-v1")
    baseline = _publish(adapter, job)
    assert [winner[:2] for winner in baseline[0]] == ([("C2", 45)] if selected else [])
    assert baseline[2]["selected_count"] == int(selected)
    warnings = ["SERVICE_POLICY_APPLIED"]
    if owner == 129:
        warnings.insert(0, "COMMAND_LEGACY_FALLBACK")
    assert baseline[2]["warnings"] == warnings
    flows = normalize_flows(_anchors(other), require_timestamp=True, service_v1=True)
    calls = []

    def observe(ctx):
        sibling = replace(ctx, dataset_id="sibling", flows=flows)
        calls.append(run_detectors(sibling))
        return []

    plugin = CustomDetector.from_function(observe, version="1")
    registry = DetectorRegistryCache((*DEFAULT_DETECTORS, plugin))
    with monkeypatch.context() as patch:
        patch.setattr(adapter, "_DETECTOR_REGISTRY", registry)
        actual = _publish(adapter, job)
    assert calls == [[]]
    assert _publish(adapter, job) == baseline
    assert actual == baseline
