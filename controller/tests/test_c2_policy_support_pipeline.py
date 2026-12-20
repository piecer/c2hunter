"""Synthetic service support at the real detector, score and publication boundaries."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from c2hunter_analysis._detector_common import _EvidenceSources
from fastapi.encoders import jsonable_encoder

from c2hunter_controller import jobs
from c2hunter_controller.c2_result_admission import admit_c2_result
from c2hunter_controller.detection_guidance import build_detection_guidance
from c2hunter_controller.flow_review import flow_id
from c2hunter_controller.policy_publication import actual_publication, admit_policy
from c2hunter_controller.schemas import AnalysisJobCreate

START = datetime(2026, 1, 1, tzinfo=UTC)
PEER = "192.0.2.1"
RULE = {"type": "DOMAIN_SUFFIX", "value": "allowed.test", "description": "fixture"}


@pytest.fixture
def worker(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "sensor/worker/src"))
    from c2hunter_worker.analysis import execute_analysis

    return execute_analysis


def row(second, host=1, port=443, *, quality=False, **extra):
    record = dict(
        sensor_id="s",
        timestamp=(START + timedelta(seconds=second)).isoformat(),
        source_ip=f"10.0.0.{host}",
        destination_ip=PEER,
        source_port=41000 + second,
        destination_port=port,
        protocol="TCP",
        direction="OUTBOUND",
        total_bytes=240,
        packet_count=3,
        payload_length=40,
    )
    if quality:
        record.update(
            tcp_flags_observed=True,
            tcp_syn_count=1,
            tcp_syn_only_count=1,
            tcp_ack_count=2,
            tcp_ack_only_count=2,
        )
    return {**record, **extra}


def evaluate(worker, rows, floor, rules=(), version="service-v1", **options):
    request = AnalysisJobCreate(
        name="synthetic",
        idempotency_key="synthetic",
        sensor_ids=["s"],
        mode="HISTORICAL",
        start_time=START,
        end_time=START + timedelta(hours=1),
        internal_networks=["10.0.0.0/8"],
        capture={},
        analysis=dict(c2_policy_version=version, minimum_candidate_score=floor, **options),
        flow_records=rows,
    )
    data = jobs.build_job(request)
    data["allowlist"] = list(rules)
    stages = {}
    scored = jobs.evaluate_candidates(data, data["allowlist"], observe=stages.__setitem__)
    remote = worker(data)
    retained, selection = admit_c2_result(data["analysis"], remote, data["id"])
    fields = admit_policy(data, remote, retained, selection)
    inline = jobs.calculate(data)
    assert data["candidate_selection"] == selection == remote["candidate_selection"]
    assert all(data[key] == value for key, value in fields.items())
    assert data.get("c2_policy_trace") == remote.get("c2_policy_trace")

    def signature(items):
        return jsonable_encoder(
            [(c["candidate_ip"], c["score"], c["evidence"], c["adjustments"]) for c in items]
        )

    assert signature(inline) == signature(remote["candidates"]) == signature(retained)
    candidate = next((c for c in scored if c.candidate_ip == PEER), None)
    return candidate, stages, data, inline


@pytest.mark.parametrize("second", [15, 0])
def test_independent_corroboration_survives_unrelated_bulk(worker, second):
    main = [row(t, host, quality=True) for host in (1, 2, 3) for t in (0, 30)]
    expected, _, _, selected = evaluate(worker, main, 40)
    assert expected.score == 50 and len(selected) == 1
    bulk = row(second, port=80, quality=True, total_bytes=60_000_000)
    actual, _, _, selected = evaluate(worker, [*main, bulk], 40)
    assert actual == expected
    assert len(selected) == 1
    same, _, _, selected = evaluate(worker, [*main, dict(bulk, destination_port=443)], 40)
    assert same.score == 20 and not selected
    assert "HIGH_VOLUME" in {a.kind for a in same.adjustments}


def test_allowed_other_session_does_not_erase_beacon_quality(worker):
    main = [row(t, quality=True) for t in range(0, 150, 30)]
    expected, _, _, _ = evaluate(worker, main, 45, [RULE])
    assert expected.score == 45
    other = row(15, port=80, quality=True, domain="allowed.test")
    actual, _, _, selected = evaluate(worker, [*main, other], 45, [RULE])
    assert actual == expected
    assert len(selected) == 1
    assert [e.type for e in actual.evidence].count("TCP_SESSION_QUALITY") == 1


def test_late_service_overflow_restores_whole_legacy_gate_and_score(worker):
    main = [
        row(t + offset, host, port)
        for offset, host, port in ((0, 1, 443), (10, 2, 80))
        for t in range(0, 150, 30)
    ]
    pressure = [
        row(t, host, 8443, quality=True, destination_ip=f"198.51.{i // 256}.{i % 256}")
        for i in range(1640)
        for t in (0, 30)
        for host in (3, 4)
    ]
    options = {"minimum_distinct_clients": 2}
    clean, _, _, _ = evaluate(worker, main, 60, **options)
    assert clean.score == 40
    legacy, baseline, _, _ = evaluate(worker, main + pressure, 60, version="legacy", **options)
    assert legacy.score == 35
    actual, stages, data, selected = evaluate(worker, main + pressure, 60, **options)
    assert actual == legacy
    assert stages["POST_DETECTOR_GATE"] == baseline["POST_DETECTOR_GATE"]
    assert all(c["candidate_ip"] != PEER for c in selected)
    warnings = data["c2_policy_trace"]["warnings"]
    assert "SERVICE_SCOPE_FALLBACK" in warnings and "SERVICE_POLICY_APPLIED" not in warnings
    assert "TRACE_TRUNCATED" in warnings


def test_complete_fallback_trace_describes_the_unscoped_score(worker, monkeypatch):
    rows = [
        row(t + offset, host, port)
        for offset, host, port in ((0, 1, 443), (10, 2, 80))
        for t in range(0, 150, 30)
    ]
    monkeypatch.setattr(_EvidenceSources, "MAX_ITEMS", 4)
    actual, _, data, selected = evaluate(worker, rows, 60, minimum_distinct_clients=2)
    assert actual.score == 35 and not selected
    trace = data["c2_policy_trace"]
    assert trace["peers"][PEER] == {"kind": "C2", "score": 35, "selected": False}
    assert set(trace["warnings"]) == {"COMMAND_LEGACY_FALLBACK", "SERVICE_SCOPE_FALLBACK"}
    data.update(status="COMPLETED", candidate_count=0)
    assert actual_publication(data, selected, PEER)["reason"] == "BELOW_MINIMUM"


@pytest.mark.parametrize("shape", ["beacon", "common", "port", "partial", "sparse", "gated"])
def test_only_real_pre_policy_evidence_explains_nonpublication(worker, shape):
    main = [row(t, domain="allowed.test") for t in range(0, 150, 30)]
    if shape == "common":
        main = [row(0, i, domain="allowed.test") for i in (1, 2, 3)]
    if shape == "port":
        main = [row(t, port=8443, domain="allowed.test") for t in (0, 30, 60)]
    if shape == "partial":
        main[-1]["domain"] = None
    if shape == "sparse":
        main.pop()
    if shape == "gated":
        main = [
            dict(r, tcp_flags_observed=True, tcp_rst_count=3, payload_length=None) for r in main
        ]
    qualifies = shape not in {"sparse", "gated"}
    for rows in (main, [*main, row(15, port=80)]):
        baseline, control, _, _ = evaluate(worker, rows, 0)
        assert bool(baseline) == qualifies
        actual, stages, data, selected = evaluate(worker, rows, 0, [RULE])
        assert actual is None and not selected
        assert bool(stages["POST_DETECTOR_GATE"]) == bool(control["POST_DETECTOR_GATE"])
        assert data["c2_policy_trace"]["peers"] == ({PEER: None} if qualifies else {})
        data.update(status="COMPLETED", candidate_count=len(selected))
        guidance = build_detection_guidance(
            data,
            flow_id(data["id"], data["flow_records"][0]),
            allowlist=[RULE],
            retained_candidates=selected,
        )
        publication = actual_publication(data, selected, PEER)
        assert guidance["actual_publication"] == publication
        assert publication["reason"] == (
            "POLICY_FILTERED" if qualifies else "NO_POST_GATE_EVIDENCE"
        )
