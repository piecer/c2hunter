"""Synthetic service-v1 detector, scoring and publication boundaries."""

from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta

import pytest

from c2hunter_analysis._detector_common import _base_evidence, _sources
from c2hunter_analysis.c2_input import scoring_options
from c2hunter_analysis.candidate_selection import select_scored_candidates
from c2hunter_analysis.detectors import (
    DEFAULT_DETECTORS,
    AnalystPayloadSignatureDetector,
    PeriodicBeaconDetector,
    SingleHostCompositeBeaconDetector,
    run_detectors,
)
from c2hunter_analysis.domain import AllowlistEntry, AnalysisContext, Evidence, Flow
from c2hunter_analysis.scoring import score_candidates
from c2hunter_analysis.service_scoring import capture_service_evidence, score_service_candidates

START = datetime(2026, 7, 1, tzinfo=UTC)
HOST = "10.0.0.1"
PEER = "203.0.113.8"


def beacon(port=443, protocol="TCP"):
    return [
        Flow(
            "s1",
            START + timedelta(seconds=second),
            HOST,
            PEER,
            45000 + index,
            port,
            protocol,
            "OUTBOUND",
            total_bytes=100,
            payload_length=20,
        )
        for index, second in enumerate((0, 30, 60, 90, 120))
    ]


def context(rows, **params):
    return AnalysisContext(
        "scope",
        START,
        START + timedelta(hours=1),
        rows,
        parameters={"c2_policy_version": "service-v1", **params},
    )


def legacy(ctx, items):
    return score_candidates(
        items,
        traffic_profiles=ctx.candidate_traffic_profiles(),
        minimum_samples=5,
        now=START,
        **scoring_options(ctx.parameters),
    )


def evaluate(ctx, *, entries=(), detectors=DEFAULT_DETECTORS):
    warnings = set()
    with capture_service_evidence(ctx):
        evidence = run_detectors(ctx, detectors=detectors)
        candidates = score_service_candidates(
            ctx, evidence, allowlist=entries, minimum_samples=5, now=START, warnings=warnings
        )
    return evidence, candidates, warnings


def test_unrelated_bulk_does_not_cap_independent_beacon_or_rewrite_legacy():
    rows = beacon()
    # Within the beacon interval, same host, same sensor; only service differs.
    bulk = replace(rows[2], destination_port=80, total_bytes=60_000_000)
    ctx = context([*rows, bulk])
    before = asdict(ctx)
    old = replace(ctx, parameters={})
    previous = run_detectors(old)
    baseline = legacy(old, previous)
    assert [row.score for row in baseline] == [10]
    assert select_scored_candidates(baseline, 40, 100)[0] == []

    evidence, candidates, warnings = evaluate(ctx)
    assert candidates == legacy(context(rows), previous)
    assert [row.score for row in candidates] == [40]
    assert select_scored_candidates(candidates, 40, 100)[0] == candidates
    assert evidence == previous and asdict(ctx) == before
    assert warnings == {"SERVICE_POLICY_APPLIED"}
    assert run_detectors(old) == previous and legacy(old, previous) == baseline


def test_domain_preparation_is_linear_in_rules_plus_rows(monkeypatch):
    from c2hunter_analysis import domain_suffix
    from c2hunter_analysis.c2_policy import service_scores

    rows = [replace(row, domain="BÜCHER.test") for row in beacon()]
    ctx = context(rows)
    entries = [AllowlistEntry("DOMAIN_SUFFIX", f"bücher-{i}.test", "") for i in range(128)]
    original = domain_suffix._domain_key
    calls = []

    def count(value, *, policy):
        calls.append(policy)
        return original(value, policy=policy)

    monkeypatch.setattr(domain_suffix, "_domain_key", count)
    detect = (PeriodicBeaconDetector(), SingleHostCompositeBeaconDetector())
    _, candidates, warnings = service_scores(
        ctx, lambda: run_detectors(ctx, detectors=detect), entries, START, 5
    )
    assert len(candidates) == 1 and warnings == {"SERVICE_POLICY_APPLIED"}
    assert calls.count(True) <= len(entries)
    assert calls.count(False) <= len(rows)


@pytest.mark.parametrize("reverse", [False, True])
def test_equal_scores_pick_stable_service_without_stacking_or_rewriting_exact(reverse):
    a = replace(beacon()[0], payload_hash="a", total_bytes=60_000_000)
    b = replace(a, protocol="UDP", payload_hash="b")
    c = replace(a, destination_port=8443, payload_hash="c")
    ctx = context(
        [c, b, a] if reverse else [a, b, c],
        payload_signatures=[
            {"id": value, "enabled": True, "payload_hash": value} for value in ("a", "b", "c")
        ],
        detector_weights={"analyst_payload_signature": 0.75},
    )
    evidence, candidates, _ = evaluate(ctx, detectors=(AnalystPayloadSignatureDetector(),))
    assert len(evidence) == 3
    expected = next(row for row in evidence if row.metrics["signature_id"] == "a")
    assert candidates == legacy(ctx, [expected])
    assert candidates[0].score == 60
    assert [a.kind for a in candidates[0].adjustments] == [
        "DETECTOR_WEIGHT_ANALYST_PAYLOAD_SIGNATURE"
    ]


@pytest.mark.parametrize(
    "field,kind,value,policy",
    [
        ("domain", "DOMAIN_SUFFIX", "a.unit.test.", ".UNIT.test"),
        ("tls_fingerprint", "TLS_FINGERPRINT", "tls-private", "tls-private"),
        ("certificate_fingerprint", "CERT_FINGERPRINT", "cert-private", "cert-private"),
    ],
)
@pytest.mark.parametrize("port,protocol", [(80, "TCP"), (443, "UDP")])
def test_allowlist_only_suppresses_actual_contributors_not_same_peer(
    field, kind, value, policy, port, protocol
):
    rows = beacon()
    other = replace(
        rows[2], destination_port=port, protocol=protocol, payload_hash="sig", **{field: value}
    )
    ctx = context(
        [*rows, other], payload_signatures=[{"id": "s", "enabled": True, "payload_hash": "sig"}]
    )
    rule = AllowlistEntry(kind, policy, "scope", expires_at=START + timedelta(seconds=1))
    evidence, candidates, _ = evaluate(ctx, entries=[rule])
    assert candidates == legacy(context(rows), run_detectors(context(rows)))
    assert all(field not in item.metrics and value not in repr(asdict(item)) for item in evidence)
    assert evaluate(ctx, entries=[replace(rule, expires_at=START)])[1][0].score == 80
    assert evaluate(ctx, entries=[replace(rule, enabled=False)])[1][0].score == 80
    for entry in (AllowlistEntry("IP", PEER, ""), AllowlistEntry("CIDR", "203.0.113.0/24", "")):
        assert evaluate(ctx, entries=[rule, entry])[1] == []
    # No unrelated service remains; a sole supported match must disappear entirely.
    assert evaluate(replace(ctx, flows=[other]), entries=[rule])[1] == []


def retry():
    return replace(
        beacon(80)[0],
        packet_count=4,
        total_bytes=240,
        duration_seconds=12,
        payload_length=None,
        tcp_flags_observed=True,
        tcp_syn_count=4,
        tcp_syn_only_count=4,
        tcp_syn_only_observations=((0, 1), (2_000_000, 1), (6_000_000, 1), (12_000_000, 1)),
    )


@pytest.mark.parametrize("include_status", [False, True])
def test_suppressed_primary_does_not_promote_unrelated_quality(include_status):
    rows = [replace(row, domain="allowed.test") for row in beacon(protocol="UDP")]
    quality = replace(
        beacon()[1],
        packet_count=3,
        tcp_syn_count=1,
        tcp_syn_only_count=1,
        tcp_ack_count=2,
        tcp_flags_observed=True,
    )
    ctx = context([*rows, quality, *([retry()] if include_status else [])])
    policy = AllowlistEntry("DOMAIN_SUFFIX", "allowed.test", "")
    evidence, candidates, _ = evaluate(ctx, entries=[policy])
    assert "TCP_SESSION_QUALITY" in {item.type for item in evidence}
    if include_status:
        assert [(c.candidate_kind, c.score) for c in candidates] == [("COMMUNICATION_STATUS", 0)]
        assert [e.type for e in candidates[0].evidence] == ["TCP_COMMUNICATION_ATTEMPT_PATTERN"]
        assert select_scored_candidates(candidates, 100, 1)[0] == candidates
    else:
        assert candidates == []
    # No allowlist: independent C2 at score zero must not bypass the threshold via status.
    disabled = {"periodic_beacon": 0, "single_host_composite_beacon": 0}
    _, scored, _ = evaluate(context(ctx.flows, detector_weights=disabled))
    assert [(c.candidate_kind, c.score) for c in scored] == [("C2", 0)]
    assert [e.type for e in scored[0].evidence] == ["PERIODIC_BEACON", "SINGLE_HOST_BEACON"]
    assert select_scored_candidates(scored, 1, 1)[0] == []


class Plugin:
    name = "plugin"
    version = "1"

    def __init__(self, *items):
        self.items = items
        self.calls = 0

    def analyze(self, ctx):
        self.calls += 1
        return list(self.items)


def test_custom_claims_do_not_receive_scoped_exemptions_or_blanket_suppress():
    rows = beacon()
    bulk = replace(rows[1], destination_port=80, total_bytes=60_000_000)
    ctx = context([*rows, bulk], high_volume_penalty=5, high_volume_tcp_session_score_cap=7)
    ambiguous = Evidence(
        PEER,
        "ANALYST_PAYLOAD_SIGNATURE",
        "plugin",
        "1",
        60,
        60,
        "IP-only",
        hosts=(HOST,),
        sensors=("s1",),
        first_seen=rows[0].timestamp,
        last_seen=rows[-1].timestamp,
        metrics={"service_protocol": "TCP", "service_port": 443, "sample_count": 5},
    )
    other = replace(ambiguous, metrics={"domain": "allowed.test"})
    plugin = Plugin(ambiguous, other)
    rule = AllowlistEntry("DOMAIN_SUFFIX", "allowed.test", "")
    _, candidates, warnings = evaluate(ctx, entries=[rule], detectors=(plugin,))
    assert plugin.calls == 1
    assert candidates == legacy(ctx, [ambiguous])
    assert candidates[0].score == 7
    assert [a.kind for a in candidates[0].adjustments] == [
        "SINGLE_HOST",
        "HIGH_VOLUME",
        "HIGH_VOLUME_TCP_SESSION",
    ]
    assert warnings == {"SERVICE_POLICY_APPLIED", "SERVICE_SCOPE_AMBIGUOUS"}
    _, best, _ = evaluate(ctx, detectors=(*DEFAULT_DETECTORS, plugin))
    assert plugin.calls == 2
    assert best == legacy(context(rows), run_detectors(context(rows)))


def test_missing_port_is_not_a_service_or_proof_of_separation_from_bulk():
    rows = beacon(None)
    ctx = context([*rows, replace(rows[2], destination_port=443, total_bytes=60_000_000)])
    evidence, candidates, warnings = evaluate(ctx)
    assert candidates == legacy(ctx, evidence)
    assert [row.score for row in candidates] == [10]
    assert "SERVICE_SCOPE_AMBIGUOUS" in warnings


@pytest.mark.parametrize("policy", [None, "legacy"])
def test_unselected_policy_does_not_enable_service_scoring_or_warnings(policy):
    rows = beacon()
    params = {} if policy is None else {"c2_policy_version": policy}
    ctx = replace(
        context([*rows, replace(rows[0], destination_port=80, total_bytes=60_000_000)]),
        parameters=params,
    )
    evidence, candidates, warnings = evaluate(ctx)
    assert not warnings and candidates == legacy(ctx, evidence)


def test_nested_failed_run_restores_outer_provenance_without_leaking_across_jobs():
    rows = beacon()
    outer = context([*rows, replace(rows[0], destination_port=80, total_bytes=60_000_000)])
    inner = replace(outer, dataset_id="other")

    def score(ctx, evidence):
        warnings = set()
        result = score_service_candidates(
            ctx, evidence, allowlist=(), minimum_samples=5, now=START, warnings=warnings
        )
        return result[0].score, warnings

    with capture_service_evidence(outer):
        items = run_detectors(outer)
        with pytest.raises(RuntimeError, match="sentinel"):
            with capture_service_evidence(inner):
                assert score(outer, items)[0] == 10
                assert score(inner, run_detectors(inner))[0] == 40
                raise RuntimeError("sentinel")
        assert score(outer, items)[0] == 40
        assert score(inner, items)[0] == 10
    score_after, warnings = score(outer, items)
    assert score_after == 10 and "SERVICE_SCOPE_AMBIGUOUS" in warnings


@pytest.mark.parametrize("budget", ["rows", "per_peer", "services", "allowlist", "evidence"])
@pytest.mark.parametrize("extra", [0, 1])
def test_budget_boundary_is_inclusive_and_overflow_falls_back_as_a_whole(budget, extra):
    rows = beacon()
    bulk = replace(rows[2], destination_port=80, total_bytes=60_000_000)
    rows.append(bulk)
    entries = []
    if budget == "rows":
        rows += [bulk] * (8192 + extra - len(rows))
    if budget == "per_peer":
        rows += [replace(bulk, destination_port=100 + i) for i in range(6 + extra)]
    if budget == "services":
        rows += [
            replace(bulk, destination_ip=f"198.51.{i // 256}.{i % 256}")
            for i in range(2046 + extra)
        ]
    if budget == "allowlist":
        entries = [AllowlistEntry("IP", "192.0.2.9", "")] * (128 + extra)
    ctx = context(rows)
    detectors = (PeriodicBeaconDetector(), SingleHostCompositeBeaconDetector())
    warnings = set()
    with capture_service_evidence(ctx):
        items = run_detectors(ctx, detectors=detectors)
        if budget == "evidence":
            items += [items[0]] * (8192 + extra - len(items))
        scored = score_service_candidates(
            ctx, items, allowlist=entries, minimum_samples=5, now=START, warnings=warnings
        )
        blocked = score_service_candidates(
            ctx,
            items,
            allowlist=[*entries, AllowlistEntry("CIDR", "203.0.113.0/24", "")],
            minimum_samples=5,
            now=START,
            warnings=set(),
        )
    assert blocked == []
    if extra:
        assert warnings == {"SERVICE_SCOPE_FALLBACK"}
        assert scored == legacy(ctx, items)
    else:
        assert warnings == {"SERVICE_POLICY_APPLIED"}
        assert [candidate.score for candidate in scored] == [40]


@pytest.mark.parametrize("mode", ["emitted", "links", "repeated"])
def test_provenance_charges_before_expansion_and_releases_overflow(mode):
    flow = beacon()[0]
    ctx = context([flow] * 256)
    warnings = set()
    with capture_service_evidence(ctx):
        count, width = (8192, 1) if mode == "emitted" else (512, 256)
        rows = [(HOST, flow)] * width

        def emit():
            return _base_evidence(PEER, "COMMON_DESTINATION", "builtin", 20, rows, {}, "fixture")

        items = [emit()] * count if mode == "repeated" else [emit() for _ in range(count)]
        score_service_candidates(
            ctx, items, allowlist=(), minimum_samples=5, now=START, warnings=warnings
        )
        assert warnings == {"SERVICE_POLICY_APPLIED"}
        if mode == "repeated":
            items.append(items[0])
        else:
            emit()  # Dropped by registry post-processing, still charged to capture work.
            sources = _sources.get()
            assert sources is not None and not sources.items
        warnings.clear()
        scored = score_service_candidates(
            ctx, items, allowlist=(), minimum_samples=5, now=START, warnings=warnings
        )
        assert warnings == {"SERVICE_SCOPE_FALLBACK"}
        assert scored == legacy(ctx, items)
    assert _sources.get() is None


@pytest.mark.parametrize("other_host", [HOST, "10.0.0.2"])
@pytest.mark.parametrize("allow", [False, True])
def test_other_regular_bulk_cannot_steal_anchor_or_borrow_beacon_exemption(other_host, allow):
    rows = beacon()
    bulk = [
        replace(row, source_ip=other_host, domain="other.test", total_bytes=60_000_000)
        for row in beacon(80)
    ]
    entries = [AllowlistEntry("DOMAIN_SUFFIX", "other.test", "")] if allow else []
    expected = legacy(context(rows), run_detectors(context(rows)))
    for ordered in (bulk + rows, rows + bulk):
        _, candidates, _ = evaluate(context(ordered), entries=entries)
        assert candidates == expected
    _, only_bulk, _ = evaluate(context(bulk), entries=entries)
    assert [row.score for row in only_bulk] == ([] if allow else [10])


def test_command_version_replace_keeps_only_real_inbound_support_and_remote_port():
    incoming = [
        replace(
            beacon()[0],
            source_ip=PEER,
            source_port=443,
            destination_ip=f"10.0.0.{i}",
            destination_port=40000 + i,
            direction="INBOUND",
            protocol="UDP",
            domain="command.test",
        )
        for i in (1, 2, 3)
    ]
    bulk = replace(incoming[0], source_port=80, total_bytes=60_000_000, domain="other.test")
    ctx = context([bulk, *incoming])
    with capture_service_evidence(ctx):
        produced = _base_evidence(
            PEER,
            "COMMAND_ATTACK_CORRELATION",
            "command_attack_correlation",
            25,
            [(flow.destination_ip, flow) for flow in incoming],
            {"sample_count": 6, "service_protocol": "UDP", "service_port": 443},
            "synthetic command",
        )
        versioned = replace(produced, version="service-v1")

        def score(suffix):
            return score_service_candidates(
                ctx,
                [versioned],
                allowlist=[AllowlistEntry("DOMAIN_SUFFIX", suffix, "")],
                minimum_samples=5,
                now=START,
                warnings=set(),
            )

        assert score("other.test") == legacy(context(incoming), [versioned])
        assert score("command.test") == []


def test_ambiguous_exact_signature_cannot_lift_penalty_for_mixed_bulk_evidence():
    mixed = [
        replace(
            beacon(port)[0],
            source_ip=f"10.0.0.{i}",
            payload_hash="same",
            total_bytes=60_000_000,
        )
        for i, port in enumerate((443, 80, 80), 1)
    ]
    ctx = context(mixed, payload_signatures=[{"id": "s", "enabled": True, "payload_hash": "same"}])
    evidence, candidates, warnings = evaluate(ctx)
    signature = next(item for item in evidence if item.type == "ANALYST_PAYLOAD_SIGNATURE")
    assert legacy(ctx, evidence)[0].score == 100
    assert candidates == legacy(ctx, [signature])
    assert candidates[0].score == 80 and "SERVICE_SCOPE_AMBIGUOUS" in warnings
    ordinary = context(mixed)
    evidence, bulk, _ = evaluate(ordinary)
    assert bulk == legacy(ordinary, evidence)
    assert any(a.kind == "HIGH_VOLUME" for a in bulk[0].adjustments)


@pytest.mark.parametrize("flag", ["syn", "fin", "rst"])
@pytest.mark.parametrize("gating", [False, True])
@pytest.mark.parametrize("retained", ["udp", "inbound", "ack", "payload"])
def test_control_flood_remains_negative_only_and_does_not_pollute_support(flag, gating, retained):
    flood = [
        replace(
            flow,
            timestamp=START + timedelta(milliseconds=i),
            packet_count=1_000_000,
            total_bytes=60_000_000,
            payload_length=None,
            tcp_flags={flag: 1_000_000},
            domain="ignored.test",
        )
        for i, flow in enumerate(beacon(80))
    ]
    rows = beacon()
    if retained == "udp":
        rows = [replace(flow, protocol="UDP") for flow in rows]
    elif retained == "inbound":
        rows = [
            replace(
                flow,
                source_ip=PEER,
                destination_ip=HOST,
                source_port=443,
                destination_port=flow.source_port,
                direction="INBOUND",
                payload_length=None,
            )
            for flow in rows
        ]
    elif retained == "ack":
        rows = [replace(flow, payload_length=None, tcp_flags={"ack": 1}) for flow in rows]
    else:
        rows = [replace(flow, payload_length=None, last_payload_hash="retained") for flow in rows]
    args = {"tcp_session_gating_enabled": gating}
    assert evaluate(context(flood, **args))[:2] == ([], [])
    clean = context(rows, **args)
    expected = run_detectors(clean)
    assert [e.type for e in expected] == ["PERIODIC_BEACON", "SINGLE_HOST_BEACON"]
    entries = [AllowlistEntry("DOMAIN_SUFFIX", "ignored.test", "")]
    mixed = context(flood + rows, **args)
    evidence, candidates, _ = evaluate(mixed, entries=entries)
    assert evidence == expected and candidates == legacy(clean, expected)
    if retained != "udp":
        same = context([replace(f, destination_port=443) for f in flood] + rows, **args)
        evidence, penalized, _ = evaluate(same, entries=entries)
        assert evidence == expected and penalized == legacy(same, expected)
        assert penalized[0].score == 10


def test_other_direction_same_service_is_charged_even_outside_support_not_outside_scope():
    rows = beacon()
    inbound = replace(
        rows[-1],
        source_ip=PEER,
        destination_ip=HOST,
        direction="INBOUND",
        source_port=443,
        destination_port=rows[-1].source_port,
        protocol="tcp",
        total_bytes=60_000_000,
        timestamp=START + timedelta(minutes=10),
    )
    ctx = context(
        [*rows, inbound], high_volume_penalty=3, detector_weights={"periodic_beacon": 1.25}
    )
    evidence, scored, _ = evaluate(ctx)
    assert scored == legacy(ctx, evidence)
    assert [a.kind for a in scored[0].adjustments] == [
        "DETECTOR_WEIGHT_PERIODIC_BEACON",
        "SINGLE_HOST",
        "HIGH_VOLUME",
        "HIGH_VOLUME_TCP_SESSION",
    ]
    assert scored[0].score == 20
    outside = [
        replace(inbound, sensor_id="other"),
        replace(inbound, timestamp=ctx.end + timedelta(1)),
    ]
    scoped = replace(ctx, flows=rows + outside, selected_sensors=("s1",))
    assert evaluate(scoped)[1] == legacy(replace(ctx, flows=rows), evidence)


def test_nested_legacy_detector_run_with_identical_rows_does_not_inherit_service_grouping():
    ctx = context(beacon(80) + beacon())
    old = replace(ctx, parameters={})
    expected = run_detectors(old)
    with capture_service_evidence(ctx):
        assert len(run_detectors(ctx)) > len(expected)
        assert run_detectors(old) == expected
