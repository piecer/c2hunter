"""Late refusal belongs to the captured detector items, not their container."""

from collections.abc import Sequence
from dataclasses import replace

import pytest
from test_c2_policy_isolation import command_rows
from test_c2_policy_scope import PEER, START, context, legacy

from c2hunter_analysis._detector_common import _EvidenceSources, _sources
from c2hunter_analysis.candidate_selection import select_scored_candidates
from c2hunter_analysis.custom import CustomDetector
from c2hunter_analysis.detectors import DEFAULT_DETECTORS, CommonDestinationDetector, run_detectors
from c2hunter_analysis.domain import AllowlistEntry, Evidence
from c2hunter_analysis.service_scoring import capture_service_evidence, score_service_candidates

RULES = [AllowlistEntry("IP", "192.0.2.90", "unrelated")] * 129
EXTRA = Evidence("192.0.2.5", "COMMON_DESTINATION", "extra", "1", 5, 5, "fixture")


class GateView(Sequence):
    def __init__(self, items):
        self.items = items

    def __len__(self):
        return len(self.items)

    def __getitem__(self, index):
        assert not isinstance(index, slice), "do not copy the unbounded suffix"
        return self.items[index]


def score(ctx, items, rules):
    warnings = set()
    scored = score_service_candidates(
        ctx, items, allowlist=rules, minimum_samples=5, now=START, warnings=warnings
    )
    assert warnings == {"COMMAND_LEGACY_FALLBACK", "SERVICE_SCOPE_FALLBACK"}
    return scored


@pytest.mark.parametrize("container", [list.copy, tuple, GateView])
@pytest.mark.parametrize("pressure", ["early", "rules", "suffix", "registry"])
def test_refused_sequence_preserves_independent_tail_and_replays_only_builtins(
    container, pressure, monkeypatch
):
    ctx = context(command_rows())
    old = replace(ctx, parameters={})
    rules = RULES if pressure in {"rules", "early"} else []
    calls = []

    def plugin(current):
        calls.append(current)
        return [EXTRA] * (8193 if pressure == "registry" else 1)

    custom = CustomDetector.from_function(plugin, version="v1")
    registry = (*DEFAULT_DETECTORS, custom)
    tail = [replace(EXTRA, candidate_ip="192.0.2.6")] * (8193 if pressure == "suffix" else 1)
    expected_gate = run_detectors(old, registry)
    expected = legacy(old, [*expected_gate, *tail])
    assert next(c.score for c in expected if c.candidate_ip == PEER) == 35
    assert not select_scored_candidates(expected, 60, 100)[0]
    calls.clear()
    builtin = type(DEFAULT_DETECTORS[0])
    analyze = builtin.analyze
    runs = []

    def observe(self, current):
        runs.append(current)
        return analyze(self, current)

    monkeypatch.setattr(builtin, "analyze", observe)
    with capture_service_evidence(ctx, rules if pressure == "early" else (), START):
        gate = run_detectors(ctx, registry)
        copied = container(gate + tail)
        original = tuple(copied)
        for items in (copied, copied, tuple(copied)):
            assert score(ctx, items, rules) == expected
        assert all(a is b for a, b in zip(original, copied, strict=True))
        assert score(ctx, gate, rules) == legacy(old, expected_gate)
        assert gate == expected_gate
        assert score(ctx, copied, rules) == expected
        assert calls == [ctx] and len(runs) == (1 if pressure == "early" else 2)
    assert _sources.get() is None


@pytest.mark.parametrize("first", ["original", "copy"])
def test_original_and_preexisting_copy_share_one_fallback_but_not_each_others_suffix(first):
    ctx = context(command_rows())
    old = replace(ctx, parameters={})
    expected = run_detectors(old)
    with capture_service_evidence(ctx):
        gate = run_detectors(ctx)
        copied = tuple(gate)
        assert any(item.version == "2.0.0" for item in copied)
        gate.append(EXTRA)
        if first == "copy":
            assert score(ctx, copied, RULES) == legacy(old, expected)
        assert score(ctx, gate, RULES) == legacy(old, [*expected, EXTRA])
        assert gate == [*expected, EXTRA] and gate[-1] is EXTRA
        assert score(ctx, copied, RULES) == legacy(old, expected)


def test_unrelated_sequence_does_not_acquire_a_replayed_registry_prefix():
    ctx = context(command_rows())
    with capture_service_evidence(ctx):
        gate = run_detectors(ctx)
        unrelated = (EXTRA, *gate[1:])
        warnings = set()
        scored = score_service_candidates(
            ctx, unrelated, allowlist=RULES, minimum_samples=5, now=START, warnings=warnings
        )
        assert scored == legacy(ctx, unrelated)
        assert warnings == {"SERVICE_SCOPE_FALLBACK"}
        assert any(item.version == "2.0.0" for item in gate)


@pytest.mark.parametrize("limit", ["MAX_LINKS", "MAX_ITEMS"])
def test_suffix_capture_exhaustion_does_not_erase_the_registered_gate(monkeypatch, limit):
    ctx = context(command_rows())
    old = replace(ctx, parameters={})
    expected = run_detectors(old)
    with capture_service_evidence(ctx):
        gate = run_detectors(ctx)
        assert any(item.version == "2.0.0" for item in gate)
        source = _sources.get()
        assert source is not None
        used = source.links if limit == "MAX_LINKS" else len(source.items)
        monkeypatch.setattr(_EvidenceSources, limit, used)
        extra = CommonDestinationDetector(name="independent").analyze(ctx)
        assert extra and source.overflow and not source.items
        items = (*gate, *extra)
        assert score(ctx, items, []) == legacy(old, [*expected, *extra])
        assert score(ctx, gate, []) == legacy(old, expected)
        assert gate == expected
    assert not source.gated_items and source.replay is source.gate is None
