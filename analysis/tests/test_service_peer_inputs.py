"""The low-level Detector protocol and direct scorer accept the same peer spellings."""

from dataclasses import replace

import pytest
from test_c2_policy_isolation import ALIAS, V6, direct_rows
from test_c2_policy_scope import HOST, START, Plugin, beacon, context, legacy

from c2hunter_analysis._detector_common import _base_evidence, _sources
from c2hunter_analysis.c2_policy import service_scores
from c2hunter_analysis.custom import CustomDetector, CustomDetectorError
from c2hunter_analysis.detectors import run_detectors
from c2hunter_analysis.domain import AllowlistEntry, Evidence
from c2hunter_analysis.service_scoring import capture_service_evidence, score_service_candidates

ITEM = Evidence(ALIAS, "COMMON_DESTINATION", "plugin", "1", 20, 20, "fixture")
OTHER = replace(ITEM, candidate_ip=V6, detector="another")
RULES = [AllowlistEntry("IP", "192.0.2.1", "unrelated")] * 129


@pytest.mark.parametrize("pressure", ["none", "rules", "items"])
@pytest.mark.parametrize("route", ["registry", "iterator", "validated", "direct", "suffix"])
def test_raw_protocol_and_direct_inputs_join_the_same_profile_without_rewriting_sources(
    pressure, route
):
    flows = direct_rows(ALIAS)
    ctx = context(flows)
    ids = list(map(id, flows))
    n = 8193 if pressure == "items" else 1
    items = (ITEM,) * n + (OTHER,)
    rules = RULES if pressure == "rules" else []
    plugin = Plugin(*items)
    if route in {"registry", "iterator", "validated"}:
        detector = CustomDetector.from_object(plugin) if route == "validated" else plugin
        registry = iter([detector]) if route == "iterator" else (detector,)
        gate, scored, warnings = service_scores(
            ctx, lambda: run_detectors(ctx, registry), rules, START, 5
        )
        assert plugin.calls == 1 and plugin.items == items
        assert len(gate) == len(items) and {e.candidate_ip for e in gate} == {V6}
    else:
        warnings = set()
        with capture_service_evidence(ctx):
            if route == "suffix":
                gate = run_detectors(ctx, (Plugin(OTHER),))
                items = (*gate, *items)
            scored = score_service_candidates(
                ctx, items, allowlist=rules, now=START, minimum_samples=5, warnings=warnings
            )
    assert len(scored) == 1 and scored[0].candidate_ip == V6 and scored[0].score == 0
    assert [a.kind for a in scored[0].adjustments] == ["HIGH_VOLUME"]
    assert len(scored[0].evidence) == len(items)
    if route != "validated":
        normalized = replace(ITEM, candidate_ip=V6)
        expected = [normalized if e is ITEM else e for e in items]
        assert scored == legacy(ctx, expected)
        assert len({id(e) for e in scored[0].evidence if e.detector == "plugin"}) == 1
    refused = pressure != "none" or route == "iterator"
    assert ("SERVICE_SCOPE_FALLBACK" in warnings) == refused
    assert list(map(id, flows)) == ids and flows[-1].source_ip == ALIAS
    assert ITEM.candidate_ip == ALIAS and items[-1] is OTHER


def test_alias_replacement_keeps_exact_provenance_but_equal_external_items_cannot_borrow_it():
    scoped = [replace(flow, destination_ip=V6) for flow in beacon()]
    bulk = replace(scoped[0], destination_port=80, total_bytes=60_000_000)
    ctx = context([*scoped, bulk])
    with capture_service_evidence(ctx):
        original = _base_evidence(
            ALIAS, ITEM.type, ITEM.detector, 20, [(HOST, f) for f in scoped], {}, "fixture"
        )
        (item,) = run_detectors(ctx, (Plugin(original),))
        source = _sources.get()
        assert original.candidate_ip == ALIAS and item.candidate_ip == V6
        assert source is not None
        assert list(map(id, source.support(item))) == list(map(id, scoped))
        assert not source.support(replace(item))
        for evidence, expected in ((item, context(scoped)), (replace(item), ctx)):
            scored = score_service_candidates(
                ctx, [evidence], allowlist=(), now=START, minimum_samples=5, warnings=set()
            )
            assert scored == legacy(expected, [evidence])


def test_service_scores_callback_keeps_trace_key_aligned_without_editing_custom_input():
    ctx = context(direct_rows(ALIAS))
    supplied = [ITEM, OTHER]
    gate, (candidate,), _ = service_scores(ctx, lambda: supplied, [], START, 5)
    assert gate == [replace(ITEM, candidate_ip=V6), OTHER]
    assert tuple(gate) == candidate.evidence and candidate.candidate_ip == V6
    assert supplied[0] is ITEM and supplied[1] is OTHER


def test_rejected_service_plugin_address_does_not_echo_scoped_input():
    ctx = context(direct_rows(ALIAS))
    scoped = replace(ITEM, candidate_ip="fe80::1%private-interface")
    custom = CustomDetector.from_function(lambda current: [scoped], name="example")
    with pytest.raises(CustomDetectorError, match="index 0") as caught:
        service_scores(ctx, lambda: run_detectors(ctx, (custom,)), [], START, 5)
    assert "private-interface" not in str(caught.value)
    assert _sources.get() is None and "_c2_policy_warnings" not in ctx.parameters
    assert custom.analyze(replace(ctx, parameters={}))[0].candidate_ip == scoped.candidate_ip


def test_low_level_alias_copy_budget_counts_only_new_unadapted_objects():
    ctx = context(direct_rows(ALIAS))
    changed = [replace(ITEM) for _ in range(16_384)]
    with capture_service_evidence(ctx):
        warnings = set()

        def evaluate(items):
            return score_service_candidates(
                ctx, items, allowlist=(), now=START, minimum_samples=5, warnings=warnings
            )

        sequence = [*changed, OTHER, changed[0]]
        (candidate,) = evaluate(sequence)
        assert len(candidate.evidence) == len(sequence)
        assert candidate.evidence[-1] is candidate.evidence[0]
        assert candidate.evidence[-2] is OTHER
        assert warnings == {"SERVICE_SCOPE_FALLBACK"}
        with pytest.raises(ValueError, match="identity budget"):
            evaluate([*sequence, replace(ITEM)])
    assert _sources.get() is None and all(e.candidate_ip == ALIAS for e in changed)
