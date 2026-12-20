"""Retained captures and service upgrades can exceed the inline flag count."""

import tracemalloc

import test_c2_address_admission as admission
from c2hunter_analysis import tcp_sessions as tcp
from test_analysis_job_api import synthetic_flows
from test_c2_address_admission import JOBS, SERVICE, _enqueue, _publish

stored = admission.stored


def test_retained_and_upgraded_syn_ties_do_not_expand_flag_maps(stored, tmp_path, monkeypatch):
    _, _, queue, client = stored
    width = 65_537
    first = dict(
        synthetic_flows()[0],
        payload_hash=None,
        tcp_flags_observed=True,
        tcp_syn_count=1,
        tcp_syn_only_count=1,
        tcp_syn_only_observations=[{"offset_us": 0, "sequence": 1}],
        tcp_flags={f"f{i:06d}": 0 for i in range(width)},
    )
    second = dict(first, tcp_flags={**first["tcp_flags"], "f065536": 1})
    original = tcp.compare_service_rows
    samples = []

    def observe(left, right):
        assert len(left.tcp_flags) == len(right.tcp_flags) == width
        tracing = tracemalloc.is_tracing()
        if not tracing:
            tracemalloc.start()
        try:
            result = original(left, right)
            samples.append((result, None if tracing else tracemalloc.get_traced_memory()[1]))
        finally:
            if not tracing:
                tracemalloc.stop()
        return result

    monkeypatch.setattr(tcp, "compare_service_rows", observe)
    envelope = _enqueue(stored, [second, first])
    _, parent = _publish(stored, envelope, tmp_path)
    assert parent["status"] == "COMPLETED" and not samples
    url = f"{JOBS}/{parent['id']}/reanalyze"
    request = {**SERVICE, "idempotency_key": "upgrade"}
    response = client.post(url, json=request)
    assert response.status_code == 201 and len(queue.jobs) == 1
    child = queue.jobs.pop()
    _, upgraded = _publish(stored, child, tmp_path)
    assert client.post(url, json=request).json()["id"] == upgraded["id"] and not queue.jobs
    before = len(samples)
    _, historical = _publish(stored, _enqueue(stored, key="service", **SERVICE), tmp_path)
    assert 0 < before < len(samples)
    for saved in (historical, upgraded):
        assert saved["status"] == "COMPLETED"
        assert saved["c2_policy_trace"]["warnings"] == ["SERVICE_POLICY_APPLIED"]
        assert [row["tcp_flags"]["f065536"] for row in saved["flow_records"]] == [1, 0]
    assert all(result in (-1, 1) for result, _ in samples)
    assert all(peak is None or peak < 64 * 1024 for _, peak in samples), samples
