"""Registered detector evidence through both real C2 scoring adapters."""

from copy import deepcopy
from datetime import timedelta
from pathlib import Path

import pytest
from c2hunter_analysis.payload_features import extract_payload_features
from fastapi.encoders import jsonable_encoder
from test_c2_policy_support_pipeline import PEER, RULE, START, row

from c2hunter_controller import jobs
from c2hunter_controller.c2_result_admission import admit_c2_result
from c2hunter_controller.detection_guidance import _condition_breakdown, build_detection_guidance
from c2hunter_controller.flow_review import flow_id
from c2hunter_controller.policy_publication import admit_policy, pin_policy_signatures
from c2hunter_controller.schemas import AnalysisJobCreate


@pytest.fixture
def worker(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "sensor/worker/src"))
    from c2hunter_worker.analysis import execute_analysis

    return execute_analysis


def evaluate(worker, rows, floor, *, version="service-v1", rules=(), signatures=(), **options):
    request = AnalysisJobCreate(
        name="synthetic",
        idempotency_key="synthetic",
        sensor_ids=sorted({r["sensor_id"] for r in rows}),
        mode="HISTORICAL",
        start_time=START,
        end_time=START + timedelta(hours=1),
        internal_networks=["10.0.0.0/8"],
        capture={},
        analysis=dict(c2_policy_version=version, minimum_candidate_score=floor, **options),
        flow_records=rows,
    )
    job = jobs.build_job(request)
    job.update(allowlist=list(rules), payload_signatures=list(signatures))
    pin_policy_signatures(job)
    before = deepcopy(job)
    stages = {}
    scored = jobs.evaluate_candidates(job, job["allowlist"], observe=stages.__setitem__)
    remote = worker(job)
    assert job == before
    retained, selection = admit_c2_result(job["analysis"], remote, job["id"])
    fields = admit_policy(job, remote, retained, selection)
    inline = jobs.calculate(job, job["allowlist"])
    assert job["flow_records"] == before["flow_records"]
    assert job["candidate_selection"] == selection == remote["candidate_selection"]
    assert all(job[key] == value for key, value in fields.items())
    assert job.get("c2_policy_trace") == remote.get("c2_policy_trace")

    def view(items):
        keys = (
            "candidate_ip",
            "score",
            "candidate_kind",
            "evidence",
            "adjustments",
            "hosts",
            "sensors",
        )
        return jsonable_encoder([{key: c[key] for key in keys} for c in items])

    assert view(inline) == view(remote["candidates"]) == view(retained)
    job.update(status="COMPLETED", candidate_count=len(inline))
    return stages["POST_DETECTOR_GATE"], scored, inline, job


def command_and_beacon():
    commands = [
        row(
            t,
            direction="INBOUND",
            protocol="UDP",
            source_ip=PEER,
            destination_ip=f"10.0.0.{host}",
            source_port=443,
            destination_port=41000,
        )
        for t, hosts in ((0, (1,)), (60, (1, 2, 3)))
        for host in hosts
    ]
    effects = [
        row(61, host, 53, protocol="UDP", destination_ip="198.51.100.10") for host in (1, 2, 3)
    ]
    return commands + effects + [row(t, 4, 80) for t in range(0, 150, 30)]


@pytest.mark.parametrize("pressure", ["services", "rules", "late", "both"])
def test_scope_fallback_never_stacks_service_command_with_unrelated_periodic(worker, pressure):
    rows = command_and_beacon()
    noise_count = 9 if pressure in {"services", "both"} else 8
    rows.extend(
        row(180, port=400 + i, protocol="UDP", destination_ip="203.0.113.42")
        for i in range(noise_count)
    )
    rules = []
    if pressure == "rules":
        rules = [{"type": "IP", "value": "192.0.2.55", "description": "irrelevant"}] * 129
    if pressure in {"late", "both"}:
        rows.extend(
            row(t, host, 8443, quality=True, destination_ip=f"198.18.{i // 256}.{i % 256}")
            for i in range(1640)
            for host, t in ((1, 0), (2, 0), (3, 0), (1, 300))
        )
    legacy = evaluate(worker, rows, 60, version="legacy", rules=rules)
    assert next(c.score for c in legacy[1] if c.candidate_ip == PEER) == 35
    gate, scored, selected, job = evaluate(worker, rows, 60, rules=rules)
    assert not any(c["candidate_ip"] == PEER for c in selected)
    assert (gate, scored) == legacy[:2]
    warnings = {"COMMAND_LEGACY_FALLBACK", "SERVICE_SCOPE_FALLBACK"}
    if pressure in {"late", "both"}:
        warnings.add("TRACE_TRUNCATED")
    assert set(job["c2_policy_trace"]["warnings"]) == warnings


def bulk(port, **extra):
    return row(
        15, port=port, total_bytes=60_000_000, packet_count=50_000, duration_seconds=10, **extra
    )


@pytest.mark.parametrize(
    "seconds,sensors,quality,expected",
    [(300, ("s", "s"), False, 50), (30, ("s", "s2"), False, 55), (300, ("s", "s2"), True, 65)],
)
def test_persistence_and_sensor_evidence_are_independently_qualified(
    worker, seconds, sensors, quality, expected
):
    main = [
        row(t, host, sensor_id=sensor, quality=quality)
        for host in (1, 2, 3)
        for t, sensor in zip((0, seconds), sensors, strict=True)
    ]
    floor = min(expected, 60)
    _, (clean,), selected, _ = evaluate(worker, main, floor)
    assert clean.score == expected and len(selected) == 1
    _, (penalized,), selected, _ = evaluate(worker, [*main, bulk(443)], floor)
    assert not selected and "HIGH_VOLUME" in {a.kind for a in penalized.adjustments}
    for rows in ([*main, bulk(80)], [bulk(443, protocol="UDP"), *reversed(main)]):
        gate, scored, selected, _ = evaluate(worker, rows, floor)
        assert scored == [clean] and len(selected) == 1
        assert all(gate.count(item) == 1 for item in clean.evidence)


@pytest.mark.parametrize("port,protocol", [(8080, "TCP"), (8443, "UDP"), (80, "TCP")])
def test_independent_port_support_retains_ratio_and_publishes_once(worker, port, protocol):
    main = [row(t, port=8443) for t in range(0, 150, 30)]
    _, (clean,), selected, _ = evaluate(worker, main, 60)
    assert clean.score == 65 and len(selected) == 1
    extra = bulk(port, protocol=protocol)
    for rows in ([*main, extra], [extra, *reversed(main)]):
        _, scored, selected, _ = evaluate(worker, rows, 60)
        assert scored == [clean] and len(selected) == 1
        assert [e.type for e in scored[0].evidence].count("NON_WELL_KNOWN_PORT") == 1
    _, (same,), selected, _ = evaluate(worker, [*main, bulk(8443)], 60)
    assert not selected and "HIGH_VOLUME" in {a.kind for a in same.adjustments}


@pytest.mark.parametrize("port_bound", [True, False])
def test_same_flow_signature_keeps_real_tcp_bonus_despite_unrelated_session(worker, port_bound):
    features = extract_payload_features(b"Synthetic aggregate scoring fixture only").as_dict()
    signature = dict(
        id="fixture",
        name="fixture",
        enabled=True,
        version=1,
        protocol="TCP",
        direction="OUTBOUND",
        **features,
    )
    if port_bound:
        signature["service_port"] = 443
    opts = {"signatures": [signature]}
    main = dict(row(0, quality=True), **features)
    other = bulk(
        80, quality=True, domain="allowed.test", tcp_ack_count=49_999, tcp_ack_only_count=49_999
    )
    _, (clean,), selected, _ = evaluate(worker, [main], 85, **opts)
    assert len(selected) == 1 and clean.score == 85
    assert [e.type for e in clean.evidence] == ["ANALYST_PAYLOAD_SIGNATURE", "TCP_SESSION_QUALITY"]
    for rows, rules in (([main, other], [RULE]), ([other, main], [])):
        gate, scored, selected, _ = evaluate(worker, rows, 85, rules=rules, **opts)
        assert all(item in gate for item in clean.evidence)
        assert scored == [clean] and len(selected) == 1
    block = {"type": "CIDR", "value": "192.0.2.0/24", "description": "fixture"}
    _, scored, selected, _ = evaluate(worker, [other, main], 85, rules=[block], **opts)
    assert not scored and not selected


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize(
    "weight,ports",
    [
        (0.5, (80, 8080)),
        (1.0, (80, 8080)),
        (2.0, (80, 8080)),
        (0.96875, (80,)),
        (0.96875, (80, 8080, 8443)),
        (0.90625, (8443, 8080, 80)),
    ],
)
def test_payload_only_snapshot_is_bounded_through_worker_and_guidance(
    worker, version, weight, ports
):
    features = extract_payload_features(b"local test: sensor status").as_dict()
    rows = [row(i, host=i % 2 + 1, protocol="UDP", **features) for i in range(5)]
    signatures = [
        dict(
            id=str(p),
            enabled=True,
            protocol="UDP",
            direction="OUTBOUND",
            service_port=p,
            **features,
        )
        for p in ports
    ]
    opts = dict(
        version=version,
        signatures=signatures,
        detector_weights={"analyst_payload_signature": weight},
    )
    # A duplicated registration cannot move a half-point across the admission floor.
    expected = round(16 * weight)
    _, (candidate,), selected, job = evaluate(worker, rows, expected, **opts)
    assert len(selected) == 1 and candidate.score == expected
    assert sum(a.points for a in candidate.adjustments) == 16 * weight - 16
    assert {e.metrics["signature_id"] for e in candidate.evidence} == set(map(str, ports))
    assert all(e.metrics["match_mode"] == "PAYLOAD_ONLY" for e in candidate.evidence)
    conditions = _condition_breakdown(candidate, job)
    share = round(16 * weight / len(ports), 2)
    assert [c["weighted_contribution"] for c in conditions] == [share] * len(ports)
    assert not evaluate(worker, rows, expected + 1, **opts)[2]


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("value", [0.125, 0.4])
def test_weak_budget_uses_largest_configured_match_not_sum_or_fixed_cap(
    worker, version, reverse, value
):
    features = extract_payload_features(b"scheduled instrument readout").as_dict()
    rows = [row(i, host=1 + i % 2, protocol="UDP", **features) for i in range(5)]
    signatures = [
        dict(id=str(i), enabled=True, service_port=i, payload_only_weight=w, **features)
        for i, w in enumerate((value, value / 2, value / 2), 9010)
    ]
    if reverse:
        signatures.reverse()
    opts = dict(version=version, signatures=signatures)
    points = 80 * value
    _, (candidate,), selected, job = evaluate(worker, rows, int(points), **opts)
    assert len(selected) == 1 and candidate.score == points
    conditions = _condition_breakdown(candidate, job)
    assert sorted(c["weighted_contribution"] for c in conditions) == [points / 4] * 2 + [points / 2]
    assert not evaluate(worker, rows, int(points) + 1, **opts)[2]


@pytest.mark.parametrize("version", ["legacy", "service-v1"])
@pytest.mark.parametrize("weight,expected", [(1.0, 52), (0.6, 32)])
@pytest.mark.parametrize("full,partial", [(0.28, 0.09625), (0.22, 0.21625)])
def test_mixed_fractional_signature_admission_is_order_independent(
    worker, version, weight, expected, full, partial
):
    payload = extract_payload_features(b"scheduled instrument readout")
    assert payload is not None
    features = payload.as_dict()
    rows = [row(0, port=443, protocol="UDP", **features)]
    exact = [
        dict(id=i, enabled=True, service_port=443, exact_match_weight=full, **features)
        for i in ("one", "two")
    ]
    weak = dict(id="three", enabled=True, service_port=80, payload_only_weight=partial, **features)
    lower = dict(weak, id="four", service_port=8080, payload_only_weight=0.01)
    # 22.4 + 22.4 + 7.7 = 17.6 + 17.6 + 17.3 = 52.5; round half to even only once.
    for signatures in ([*exact, weak], [weak, *exact], [lower, *exact, weak]):
        opts = dict(
            version=version,
            signatures=signatures,
            detector_weights={"analyst_payload_signature": weight},
        )
        _, (candidate,), selected, _ = evaluate(worker, rows, expected + 1, **opts)
        assert candidate.score == expected and not selected
        assert len(evaluate(worker, rows, expected, **opts)[2]) == 1


def test_excluded_port_cannot_upgrade_or_hide_remaining_payload_only_match(worker):
    features = extract_payload_features(b"local test: sensor status").as_dict()
    signature = dict(id="saved", enabled=True, service_port=80, **features)
    ignored = row(10, port=80, protocol="UDP", domain="allowed.test", **features)
    rows = [row(i, host=i % 2 + 1, protocol="UDP", **features) for i in range(5)]
    for ordered in ([ignored, *rows], [*rows, ignored]):
        _, (weak,), selected, _ = evaluate(
            worker, ordered, 16, rules=[RULE], signatures=[signature]
        )
        assert weak.score == 16 and len(selected) == 1
        assert weak.evidence[0].metrics["sample_count"] == 5
        assert weak.evidence[0].metrics["match_mode"] == "PAYLOAD_ONLY"
        assert evaluate(worker, ordered, 80, signatures=[signature])[1][0].score == 80


@pytest.mark.parametrize("same_connection", [False, True])
def test_exempt_connection_does_not_lend_or_erase_other_signature_support(worker, same_connection):
    main = row(0, quality=True, payload_hash="1" * 64)
    signature = {"id": "fixture", "enabled": True, "payload_hash": main["payload_hash"]}
    other = row(15, quality=True, domain="allowed.test")
    if same_connection:
        other["source_port"] = main["source_port"]
    _, (candidate,), selected, _ = evaluate(
        worker, [other, main], 85, signatures=[signature], rules=[RULE]
    )
    assert candidate.score == (80 if same_connection else 85)
    assert len(selected) == int(not same_connection)
    assert all(e.metrics["sample_count"] == 1 for e in candidate.evidence)


@pytest.mark.parametrize("population", [8, 30])
def test_filtered_standalone_anomaly_requires_an_actual_pre_policy_outlier(worker, population):
    times = (0, 2, 17, 24, 118)
    main = [
        row(t, 1 + i % 2, domain="allowed.test", payload_hash="a" * 64) for i, t in enumerate(times)
    ]
    controls = [
        row(
            t,
            destination_ip=f"198.51.100.{i}",
            total_bytes=240 if t % 2 == 0 else 1500,
            payload_hash=f"{t:064x}",
        )
        for i in range(1, population)
        for t in times
    ]
    options: dict[str, object] = dict(ml_anomaly_enabled=True, ml_anomaly_allow_standalone=True)
    if population == 8:
        options.update(
            ml_anomaly_min_population=8,
            ml_anomaly_min_directional_features=1,
            ml_anomaly_z_threshold=2.0,
        )
    extra = row(15, port=80)
    rows = [*main, extra, *controls]
    expected, (clean,), selected, _ = evaluate(worker, rows, 0, **options)
    assert [e.type for e in expected] == ["ML_POPULATION_ANOMALY"]
    assert len(selected) == 1 and clean.score > 0
    for records, standalone, reason in (
        (rows, True, "POLICY_FILTERED"),
        (rows[:-5], True, "NO_POST_GATE_EVIDENCE"),
        (rows, False, "NO_POST_GATE_EVIDENCE"),
    ):
        params = dict(options, ml_anomaly_allow_standalone=standalone)
        gate, scored, selected, job = evaluate(worker, records, 0, rules=[RULE], **params)
        assert not scored and not selected
        guidance = build_detection_guidance(
            job,
            flow_id(job["id"], job["flow_records"][0]),
            allowlist=[RULE],
            retained_candidates=selected,
        )
        assert guidance["actual_publication"]["reason"] == reason
        assert gate == (expected if reason == "POLICY_FILTERED" else [])
    # An unrelated exemption must not suppress a surviving anomaly or award it twice.
    visible = [dict(item, domain=None) for item in main]
    baseline = evaluate(worker, visible + controls, 0, **options)
    mixed = evaluate(
        worker,
        visible + [dict(extra, domain="allowed.test")] + controls,
        0,
        rules=[RULE],
        **options,
    )
    assert mixed[:2] == baseline[:2] and len(mixed[2]) == 1
