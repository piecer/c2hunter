"""Independent adapter executions cannot spend the captured parent's evidence budget."""

from copy import deepcopy
from datetime import timedelta

import pytest
from c2hunter_analysis.custom import CustomDetector, DetectorRegistryCache
from c2hunter_analysis.detectors import DEFAULT_DETECTORS
from c2hunter_analysis.domain import _sources
from c2hunter_worker import analysis as worker
from test_c2_policy_support_pipeline import START, row

from c2hunter_controller import jobs
from c2hunter_controller.policy_publication import pin_policy_signatures
from c2hunter_controller.schemas import AnalysisJobCreate


def _job(rows, **options):
    request = AnalysisJobCreate(
        name="synthetic",
        idempotency_key="synthetic",
        sensor_ids=["s"],
        mode="HISTORICAL",
        start_time=START,
        end_time=START + timedelta(hours=1),
        internal_networks=["10.0.0.0/8"],
        capture={},
        analysis=options,
        flow_records=rows,
    )
    data = jobs.build_job(request)
    data.update(allowlist=[], payload_signatures=[])
    pin_policy_signatures(data)
    return data


def _syn(second, service, local, offsets):
    return row(
        second,
        port=service,
        source_port=local,
        total_bytes=60 * len(offsets),
        packet_count=len(offsets),
        payload_length=None,
        tcp_flags_observed=True,
        tcp_syn_count=len(offsets),
        tcp_syn_only_count=len(offsets),
        tcp_syn_only_observations=[
            {"offset_us": offset * 1_000_000, "sequence": local} for offset in offsets
        ],
        duration_seconds=max(offsets),
    )


def _selection(adapter, job):
    data = deepcopy(job)
    if adapter is jobs:
        candidates = jobs.calculate(data, [])
    else:
        data = worker.execute_analysis(data)
        candidates = data["candidates"]
    return (
        [(c["candidate_kind"], c["score"], c["evidence"]) for c in candidates],
        data["candidate_selection"],
        data.get("c2_policy_trace"),
    )


@pytest.mark.parametrize("parent,child", [(jobs, worker), (worker, jobs)], ids=["inline", "worker"])
@pytest.mark.parametrize("extra", [0, 1])
def test_nested_legacy_does_not_change_service_selection(monkeypatch, parent, child, extra):
    monkeypatch.delenv("C2HUNTER_CUSTOM_DETECTORS_DIR", raising=False)
    late = [_syn(t, 443, 50000, [0]) for t in range(2400, 2450, 10)]
    early = [
        _syn(t, 80, 41000 + i, [0, 2, 6, 12]) for i, t in enumerate([*range(61), 720, 820, 980])
    ]
    outer = _job(late + early, c2_policy_version="service-v1", minimum_candidate_score=40)
    inner = _job(
        [
            row(
                t,
                host,
                port=8443,
                quality=bool(extra) or i < 1624,
                destination_ip=f"198.51.{i // 256}.{i % 256}",
            )
            for i in range(1625)
            for t in (0, 30)
            for host in (3, 4)
        ],
        minimum_distinct_clients=2,
        minimum_candidate_score=60,
    )
    baseline = _selection(parent, outer)
    assert [c[:2] for c in baseline[0]] == [("C2", 45)]
    assert baseline[2]["warnings"] == ["SERVICE_POLICY_APPLIED"]
    stages = {}
    jobs.evaluate_candidates(inner, [], observe=stages.__setitem__)
    width = len(stages["POST_DETECTOR_GATE"])
    del stages
    visits = []

    def observe(context):
        source = _sources.get()
        assert source.context is context and len(source.items) + width == 8192 + extra
        assert _selection(child, inner)[2] is None
        assert _sources.get() is source
        visits.append((len(source.items), source.links, source.overflow))
        return []

    plugin = CustomDetector.from_function(observe, version="1")
    registry = DetectorRegistryCache((*DEFAULT_DETECTORS, plugin))
    monkeypatch.setattr(parent, "_DETECTOR_REGISTRY", registry)
    actual = _selection(parent, outer)
    assert _sources.get() is None
    assert actual == baseline
    assert visits == [(68, 143, False)]
