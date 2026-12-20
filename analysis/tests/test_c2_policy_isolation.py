"""Service isolation after the shared peer qualification gates."""

from dataclasses import replace
from datetime import timedelta

import pytest
from test_c2_policy_scope import HOST, PEER, START, Plugin, beacon, context, evaluate, legacy

from c2hunter_analysis._detector_common import _EvidenceSources, _sources
from c2hunter_analysis.c2_policy import service_scores
from c2hunter_analysis.candidate_selection import select_scored_candidates
from c2hunter_analysis.detectors import DEFAULT_DETECTORS, run_detectors
from c2hunter_analysis.domain import AllowlistEntry, Evidence
from c2hunter_analysis.service_scoring import (
    _ServiceIndex,
    capture_service_evidence,
    score_service_candidates,
)


def command_rows():
    seed = replace(
        beacon(protocol="UDP")[0],
        source_ip=PEER,
        source_port=443,
        destination_ip=HOST,
        destination_port=41000,
        direction="INBOUND",
    )
    rows = [seed]
    for i in (1, 2, 3):
        host = f"10.0.0.{i}"
        rows.append(replace(seed, destination_ip=host, timestamp=START + timedelta(seconds=60)))
        rows.append(
            replace(
                beacon(53, "UDP")[0],
                source_ip=host,
                destination_ip="198.51.100.10",
                timestamp=START + timedelta(seconds=61),
            )
        )
    return rows + [replace(flow, source_ip="10.0.0.4") for flow in beacon(80)]


@pytest.mark.parametrize("cause", ["services", "rules", "rows", "job", "late", "iterator", "mixed"])
def test_early_and_late_refusal_use_same_legacy_gate_with_one_plugin(cause, monkeypatch):
    rows = command_rows()
    rules = []
    if cause == "services":
        rows += [replace(rows[0], source_ip="203.0.113.42", source_port=500 + i) for i in range(9)]
    if cause == "rules":
        rules = [AllowlistEntry("IP", "192.0.2.2", "unrelated")] * 129
    if cause == "rows":
        rows += [replace(rows[0], timestamp=START - timedelta(seconds=1))] * (8193 - len(rows))
    if cause == "job":
        rows += [replace(rows[0], source_ip=f"198.18.{i // 256}.{i % 256}") for i in range(2048)]
    ctx = context(rows[::-1])
    old = replace(ctx, parameters={})
    extra = Evidence("192.0.2.3", "CUSTOM", "plugin", "1", 5, 5, "fixture")
    plugin = Plugin(extra)
    detectors = (*DEFAULT_DETECTORS, plugin)
    expected = run_detectors(old) + [extra]
    if cause == "late":
        monkeypatch.setattr(_EvidenceSources, "MAX_ITEMS", 3)
    if cause == "iterator":
        detectors = iter(detectors)
    if cause == "mixed":
        detectors = (plugin, *DEFAULT_DETECTORS)
        expected = [extra] + run_detectors(old)
    gate, scored, warnings = service_scores(
        ctx, lambda: run_detectors(ctx, detectors), rules, START, 5
    )
    assert plugin.calls == 1
    assert gate == expected and scored == legacy(old, expected)
    assert warnings == {"COMMAND_LEGACY_FALLBACK", "SERVICE_SCOPE_FALLBACK"}
    assert _sources.get() is None and ctx.parameters == {"c2_policy_version": "service-v1"}


def test_direct_rule_limit_first_known_at_score_restores_actual_gate_only_once(monkeypatch):
    ctx = context(command_rows())
    old = replace(ctx, parameters={})
    extra = Evidence("192.0.2.3", "CUSTOM", "plugin", "1", 5, 5, "fixture")
    plugin = Plugin(extra)
    expected = run_detectors(old) + [extra]
    detector = DEFAULT_DETECTORS[0]
    original = type(detector).analyze
    calls = []

    def observed(self, context):
        calls.append(len(context.flows))
        return original(self, context)

    monkeypatch.setattr(type(detector), "analyze", observed)
    with capture_service_evidence(ctx):
        gate = run_detectors(ctx, (*DEFAULT_DETECTORS, plugin))
        assert any(item.version == "2.0.0" for item in gate)
        rules = [AllowlistEntry("IP", "192.0.2.2", "unrelated")] * 129
        for _ in range(2):
            warnings = set()
            scored = score_service_candidates(
                ctx, gate, allowlist=rules, minimum_samples=5, now=START, warnings=warnings
            )
            assert scored == legacy(old, expected)
            assert gate == expected
            assert warnings == {"COMMAND_LEGACY_FALLBACK", "SERVICE_SCOPE_FALLBACK"}
    assert plugin.calls == 1 and calls == [len(ctx.flows)] * 2
    assert _sources.get() is None and ctx.parameters == {"c2_policy_version": "service-v1"}


@pytest.mark.parametrize("early", [True, False])
def test_direct_scope_refusal_reports_the_command_fallback_without_an_adapter(early, monkeypatch):
    rows = command_rows()
    if early:
        rows += [
            replace(rows[-1], destination_ip="203.0.113.42", destination_port=i) for i in range(9)
        ]
    else:
        monkeypatch.setattr(_EvidenceSources, "MAX_ITEMS", 3)
    ctx = context(rows)
    gate, scored, warnings = evaluate(ctx)
    assert (gate, scored) == evaluate(replace(ctx, parameters={}))[:2]
    assert warnings == {"COMMAND_LEGACY_FALLBACK", "SERVICE_SCOPE_FALLBACK"}
    assert ctx.parameters == {"c2_policy_version": "service-v1"}


def test_direct_fallback_does_not_discard_caller_added_evidence(monkeypatch):
    ctx = context(beacon())
    monkeypatch.setattr(_EvidenceSources, "MAX_ITEMS", 2)
    with capture_service_evidence(ctx):
        gate = run_detectors(ctx, DEFAULT_DETECTORS[2:4])
        gate.append(Evidence("192.0.2.3", "CUSTOM", "observer", "1", 5, 5, "fixture"))
        before = gate.copy()
        warnings = set()
        scored = score_service_candidates(
            ctx, gate, allowlist=[], minimum_samples=5, now=START, warnings=warnings
        )
        assert warnings == {"SERVICE_SCOPE_FALLBACK"}
        assert gate == before and scored == legacy(ctx, before)


@pytest.mark.parametrize(
    "name,kind",
    [
        ("persistence_rarity", "LOW_VOLUME_PERSISTENCE_RARITY"),
        ("multi_sensor_context", "MULTI_SENSOR_CONTEXT"),
    ],
)
def test_corroboration_cannot_borrow_a_second_sensor_or_time_span(name, kind):
    detector = next(d for d in DEFAULT_DETECTORS if d.name == name)
    first = [replace(beacon()[0], source_ip=f"10.0.0.{i}") for i in (1, 2, 3)]
    second = [replace(f, sensor_id="s2", timestamp=START + timedelta(seconds=300)) for f in first]
    mixed = first + [replace(f, destination_port=80) for f in second]
    ctx = context(mixed)
    gate, scored, warnings = service_scores(
        ctx, lambda: run_detectors(ctx, (detector,)), [], START, 5
    )
    assert [item.type for item in gate] == [kind]
    assert "SERVICE_SCOPE_AMBIGUOUS" in warnings and scored == legacy(ctx, gate)
    allowed = [replace(f, domain="other.test", destination_port=80) for f in first]
    ctx = context(first + second + allowed)
    rules = [AllowlistEntry("DOMAIN_SUFFIX", "other.test", "")]
    gate, scored, _ = service_scores(ctx, lambda: run_detectors(ctx, (detector,)), rules, START, 5)
    assert gate == run_detectors(context(first + second), (detector,))
    assert len(scored) == 1
    ctx = context([replace(f, domain="other.test") for f in first + second] + [beacon(80)[0]])
    gate, scored, _ = service_scores(ctx, lambda: run_detectors(ctx, (detector,)), rules, START, 5)
    assert kind in {item.type for item in gate} and not scored


def test_port_support_rechecks_threshold_per_service_and_keeps_only_real_ip_support():
    detector = next(d for d in DEFAULT_DETECTORS if d.name == "non_well_known_port")

    def detect(rows, **params):
        ctx = context(rows, **params)
        return service_scores(ctx, lambda: run_detectors(ctx, (detector,)), [], START, 5)

    pair = beacon(8443)[:2]
    other = beacon(8080)[0]
    gate, scored, warnings = detect([pair[0], other])
    assert "SERVICE_SCOPE_AMBIGUOUS" in warnings
    assert len(gate) == 1 and gate[0].metrics["service_ports"] == (8080, 8443)
    assert scored[0].evidence == tuple(gate)
    assert detect([pair[0], *beacon()])[0] == []
    assert detect([*pair, *beacon()], non_well_known_port_exclusions=[8443])[0] == []
    assert detect([*pair, *beacon()], non_well_known_port_min_observations=3)[0] == []
    expected = detect(pair)
    assert len(expected[0]) == 1
    assert detect([*pair, *beacon()]) == expected
    gate, scored, warnings = detect([*pair, other])
    assert "SERVICE_SCOPE_AMBIGUOUS" in warnings
    assert len(gate) == 2 and scored == expected[1]


@pytest.mark.parametrize("extra_service", [False, True])
@pytest.mark.parametrize("qualified", [False, True])
def test_signature_alone_needs_its_own_qualified_flow_for_quality(qualified, extra_service):
    session = replace(
        beacon()[0],
        packet_count=3,
        tcp_flags_observed=True,
        tcp_syn_count=1,
        tcp_syn_only_count=1,
        tcp_ack_count=2,
        tcp_ack_only_count=2,
    )
    matched = replace(session, payload_hash="fixture")
    if not qualified:
        matched = replace(matched, tcp_syn_count=0, tcp_syn_only_count=0, tcp_rst_count=1)
    # A valid connection elsewhere on the very same service is not this signature's TCP proof.
    rows = [matched, replace(session, source_port=49999)]
    if extra_service:
        rows.append(replace(session, destination_port=80))
    ctx = context(
        rows, payload_signatures=[{"id": "s", "enabled": True, "payload_hash": "fixture"}]
    )
    gate, (winner,), _ = service_scores(ctx, lambda: run_detectors(ctx), [], START, 5)
    assert "TCP_SESSION_QUALITY" in {item.type for item in gate}
    assert winner.score == (85 if qualified else 80)
    assert sum(e.type == "TCP_SESSION_QUALITY" for e in winner.evidence) == int(qualified)


V6 = "2001:db8::8"
ALIAS = "2001:0DB8::08"


def direct_rows(peer):
    rows = [replace(f, destination_ip=V6) for f in beacon()]
    inbound = replace(
        rows[0],
        timestamp=START + timedelta(seconds=15),
        direction="INBOUND",
        source_ip=peer,
        destination_ip=HOST,
        source_port=443,
        destination_port=rows[0].source_port,
        total_bytes=60_000_000,
        payload_length=None,
    )
    return [*rows, inbound]


def test_direct_service_index_uses_numeric_keys_without_replacing_contributors():
    rows = direct_rows(ALIAS)
    ctx = context(rows)
    with capture_service_evidence(ctx):
        source = _sources.get()
        assert isinstance(source, _ServiceIndex)
        assert set(source.service_keys.values()) == {(V6, "TCP", 443)}
        assert list(map(id, source.rows[V6, "TCP", 443])) == list(map(id, rows))
        for item in run_detectors(ctx):
            assert list(map(id, source.support(item))) == list(map(id, rows[:-1]))
    assert rows[-1].source_ip == ALIAS


@pytest.mark.parametrize("direction", ["OUTBOUND", "UNKNOWN", "BIDIRECTIONAL"])
def test_direct_alias_host_and_peer_keep_directional_cadence_and_signature(direction):
    rows = [
        replace(
            f,
            direction=direction,
            source_ip="fd00::1" if i % 2 else "FD00::01",
            destination_ip=V6 if i % 2 else ALIAS,
            payload_hash="match",
        )
        for i, f in enumerate(beacon())
    ]
    signature = {"id": "s", "enabled": True, "payload_hash": "match", "service_port": 443}
    ctx = replace(context(rows, payload_signatures=[signature]), internal_cidrs=("fd00::/8",))
    gate, scored, warnings = evaluate(ctx)
    assert [e.type for e in gate] == [
        "PERIODIC_BEACON",
        "SINGLE_HOST_BEACON",
        "ANALYST_PAYLOAD_SIGNATURE",
    ]
    assert {e.candidate_ip for e in gate} == {V6}
    assert {e.hosts for e in gate} == {("fd00::1",)}
    assert len(scored) == 1 and warnings == {"SERVICE_POLICY_APPLIED"}
    assert evaluate(ctx, entries=[AllowlistEntry("IP", ALIAS, "")])[1] == []
    old = replace(ctx, parameters={"payload_signatures": [signature]})
    assert {e.candidate_ip for e in run_detectors(old)} == {ALIAS, V6}


@pytest.mark.parametrize("reverse", [False, True])
def test_direct_bulk_alias_uses_the_same_real_traffic_profile(reverse):
    expected = evaluate(context(direct_rows(V6)))
    assert [c.score for c in expected[1]] == [10]
    assert "HIGH_VOLUME" in {a.kind for a in expected[1][0].adjustments}
    rows = direct_rows(ALIAS)
    actual = evaluate(context(rows[::-1] if reverse else rows))
    assert actual == expected
    assert select_scored_candidates(actual[1], 40, 100)[0] == []
