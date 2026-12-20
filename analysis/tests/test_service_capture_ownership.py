"""A capture belongs to its context, not the surrounding call stack or row list."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier

import pytest
from test_c2_policy_isolation import command_rows
from test_c2_policy_scope import START, beacon, context, evaluate
from test_service_retry_refusal import RULES, pressure

from c2hunter_analysis import _detector_common
from c2hunter_analysis.detectors import (
    DEFAULT_DETECTORS,
    AnalystPayloadSignatureDetector,
    CommandAttackDetector,
    CommonDestinationDetector,
    PeriodicBeaconDetector,
    SingleHostCompositeBeaconDetector,
    TCPCommunicationAttemptDetector,
    run_detectors,
)
from c2hunter_analysis.domain import _sources
from c2hunter_analysis.service_scoring import capture_service_evidence, score_service_candidates


def _state(source):
    return len(source.items), source.links, source.overflow


def _child(ctx, mode):
    if mode == "legacy":
        return replace(ctx, parameters={})
    if mode == "copy":
        return replace(ctx, flows=[replace(row) for row in ctx.flows])
    return replace(ctx, dataset_id="independent")  # Same rows AND parameters, not a built-in view.


@pytest.mark.parametrize("mode", ["legacy", "copy", "shared"])
@pytest.mark.parametrize("raise_after", [False, True])
def test_nested_registry_masks_capture_until_exit_even_on_failure(mode, raise_after):
    outer = context(pressure())
    inner = _child(outer, mode)
    expected = evaluate(outer)
    child_gate = run_detectors(inner)
    seen = []

    class Observer:
        name = "observe"
        version = "1"

        def analyze(self, context):
            assert context is inner
            seen.append(_sources.get())
            if raise_after:
                raise RuntimeError("inner failed")
            return []

    with capture_service_evidence(outer):
        gate = run_detectors(outer)
        source = _sources.get()
        assert source is not None
        before = _state(source)
        assert before == (68, 143, False)
        registry = (*DEFAULT_DETECTORS, Observer())
        if raise_after:
            with pytest.raises(RuntimeError, match="inner failed"):
                run_detectors(inner, registry)
        else:
            assert run_detectors(inner, registry) == child_gate
        assert _sources.get() is source
        assert seen == [None]
        assert _state(source) == before and source.gate is gate
        warnings = set()
        scored = score_service_candidates(
            outer, gate, allowlist=[], minimum_samples=5, now=START, warnings=warnings
        )
        assert (gate, scored, warnings) == expected
    assert _sources.get() is None


def test_child_sharing_both_containers_does_not_inherit_refusal():
    outer = context(pressure())
    child = replace(outer)
    expected = run_detectors(child)
    with capture_service_evidence(outer, RULES, START):
        refused = _sources.get()
        assert refused is not None and refused.overflow
        assert run_detectors(outer) != expected
        assert run_detectors(child) == expected
        assert _sources.get() is refused
    assert _sources.get() is None


def test_parallel_registries_keep_distinct_captures_and_restore_after_nested_job():
    outer = context(beacon())
    child = replace(outer, parameters={})
    expected = run_detectors(child)
    barrier = Barrier(2, timeout=10)

    def threaded():
        with capture_service_evidence(outer):
            source = _sources.get()
            assert source is not None
            gate = run_detectors(outer)
            before = _state(source)
            barrier.wait()
            assert run_detectors(child) == expected
            assert _sources.get() is source and _state(source) == before
            assert all(source.support(item) for item in gate)
        assert _sources.get() is None
        return source

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(threaded) for _ in range(2)]
        assert futures[0].result() is not futures[1].result()


@pytest.mark.parametrize("mode", ["legacy", "copy", "shared"])
@pytest.mark.parametrize(
    "detector",
    [CommonDestinationDetector(), PeriodicBeaconDetector(), AnalystPayloadSignatureDetector()],
    ids=lambda detector: detector.name,
)
def test_direct_builtin_does_not_spend_another_contexts_capture(detector, mode):
    rows = [
        replace(row, source_ip=f"10.0.0.{host}", payload_hash="fixture")
        for row in beacon()
        for host in (1, 2, 3)
    ]
    signature = {"id": "s", "enabled": True, "payload_hash": "fixture"}
    outer = context(rows, payload_signatures=[signature])
    child = _child(outer, mode)
    child.parameters.setdefault("payload_signatures", [signature])
    expected = detector.analyze(child)
    assert expected
    with capture_service_evidence(outer):
        source = _sources.get()
        assert source is not None
        assert detector.analyze(context=child) == expected
        assert _sources.get() is source and _state(source) == (0, 0, False)
        owned = detector.analyze(context=outer)
        assert owned and all(source.support(item) for item in owned)
        assert sorted(map(id, source.support(owned[0]))) == sorted(map(id, rows))
    assert _sources.get() is None


@pytest.mark.parametrize(
    "detector", [PeriodicBeaconDetector(), SingleHostCompositeBeaconDetector()]
)
def test_direct_beacon_restores_outer_capture_on_evidence_error(monkeypatch, detector):
    outer = context(beacon())
    other = replace(outer, parameters={})

    def fail(*args):
        raise RuntimeError("synthetic failure")

    with capture_service_evidence(outer):
        source = _sources.get()
        assert source is not None
        with monkeypatch.context() as patch:
            patch.setattr(_detector_common, "Evidence", fail)
            with pytest.raises(RuntimeError, match="synthetic failure") as caught:
                detector.analyze(other)
        assert _sources.get() is source and _state(source) == (0, 0, False)
        assert source.support(detector.analyze(outer)[0])
        assert caught.value.__traceback__ is not None
    assert _sources.get() is None


@pytest.mark.parametrize(
    "detector,fixture",
    [(TCPCommunicationAttemptDetector(), pressure), (CommandAttackDetector(), command_rows)],
)
def test_direct_replaced_evidence_only_links_to_its_context(detector, fixture):
    outer = context(fixture())
    other = replace(outer)
    expected = detector.analyze(other)
    assert expected
    with capture_service_evidence(outer):
        source = _sources.get()
        assert source is not None
        assert detector.analyze(other) == expected
        assert _state(source) == (0, 0, False)
        items = detector.analyze(outer)
        assert items and all(source.support(item) for item in items)
    assert _sources.get() is None
