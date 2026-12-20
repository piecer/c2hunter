"""Command fallback belongs to one service invocation, not its input mappings."""

from dataclasses import replace
from datetime import timedelta

import pytest
from test_c2_policy_scope import START, context, evaluate
from test_service_retry_refusal import RULES

from c2hunter_analysis.c2_policy import service_scores
from c2hunter_analysis.detectors import CommandAttackDetector, run_detectors
from c2hunter_analysis.domain import Flow

APPLIED = "SERVICE_POLICY_APPLIED"
FALLBACK = "COMMAND_LEGACY_FALLBACK"


def _job(count, **parameters):
    # The extra sensor supplies just the 129th anchor. Uneven spacing keeps the
    # registry gate empty, so no evidence can carry the warning to the scorer.
    rows = [
        Flow(
            "main" if i < 128 else "extra",
            START + timedelta(seconds=5 * i + 4 * (i % 2)),
            "198.51.100.2",
            "10.0.0.3",
            443,
            53333,
            "UDP",
            "INBOUND",
            total_bytes=60,
            packet_count=1,
        )
        for i in range(count)
    ]
    return context(rows, **parameters)


def _expected(count):
    return [], [], {APPLIED, FALLBACK} if count == 129 else {APPLIED}


@pytest.mark.parametrize("count", [128, 129])
@pytest.mark.parametrize("copy", [False, True], ids=["shared", "copied-in-callback"])
@pytest.mark.parametrize("detect_child", [CommandAttackDetector().analyze, run_detectors])
def test_unwrapped_child_cannot_warn_for_parent(count, copy, detect_child):
    outer = replace(_job(count), selected_sensors=("main",))
    assert len(outer.scoped_flows()) == 128
    observed = []

    def detect():
        gate = run_detectors(outer)
        observed.append(dict(outer.parameters))
        parameters = dict(outer.parameters) if copy else outer.parameters
        child = replace(outer, dataset_id="child", selected_sensors=(), parameters=parameters)
        assert len(child.scoped_flows()) == count
        assert detect_child(child) == []
        return gate

    assert service_scores(outer, detect, [], START, 5) == _expected(128)
    assert outer.parameters == {"c2_policy_version": "service-v1"}
    assert observed == [outer.parameters]


@pytest.mark.parametrize("first", ["inner", "outer"])
@pytest.mark.parametrize("fail", [False, True], ids=["success", "caught-error"])
@pytest.mark.parametrize("outer_count,inner_count", [(129, 128), (128, 129), (129, 129)])
def test_scored_child_restores_parent_warnings(first, fail, outer_count, inner_count):
    both = _job(129)
    main = replace(both, selected_sensors=("main",))
    outer = both if outer_count == 129 else main
    inner = both if inner_count == 129 else main
    calls = []

    def child():
        gate = run_detectors(inner)
        calls.append("inner")
        if fail:
            raise RuntimeError("child failed after detection")
        return gate

    def detect():
        if first == "outer":
            gate = run_detectors(outer)
        if fail:
            with pytest.raises(RuntimeError, match="child failed after detection"):
                service_scores(inner, child, [], START, 5)
        else:
            assert service_scores(inner, child, [], START, 5) == _expected(inner_count)
        return gate if first == "outer" else run_detectors(outer)

    assert service_scores(outer, detect, [], START, 5) == _expected(outer_count)
    assert calls == ["inner"]
    assert outer.parameters == {"c2_policy_version": "service-v1"}
    recovered = service_scores(inner, lambda: run_detectors(inner), [], START, 5)
    assert recovered == _expected(inner_count)


@pytest.mark.parametrize("count", [128, 129])
def test_direct_capture_scores_its_own_command_warning(count):
    assert evaluate(_job(count)) == _expected(count)


def test_refused_service_scope_keeps_both_warnings_off_the_caller_sink():
    sink = set()
    ctx = _job(128, _c2_policy_warnings=sink)
    result = service_scores(ctx, lambda: run_detectors(ctx), RULES, START, 5)
    assert result == ([], [], {FALLBACK, "SERVICE_SCOPE_FALLBACK"})
    assert ctx.parameters["_c2_policy_warnings"] is sink and not sink


@pytest.mark.parametrize("detect", [CommandAttackDetector().analyze, run_detectors])
@pytest.mark.parametrize("fail", [False, True], ids=["success", "propagated-error"])
def test_explicit_sink_is_only_for_standalone_calls(detect, fail):
    sink = {"caller"}
    ctx = _job(129, _c2_policy_warnings=sink)
    observed = []

    def scoped():
        observed.append(dict(ctx.parameters))
        assert detect(replace(ctx, dataset_id="other")) == []
        result = detect(ctx)
        if fail:
            raise RuntimeError("failed after refusal")
        return result

    if fail:
        with pytest.raises(RuntimeError, match="failed after refusal"):
            service_scores(ctx, scoped, [], START, 5)
    else:
        assert service_scores(ctx, scoped, [], START, 5) == _expected(129)
    assert observed == [ctx.parameters]
    assert observed[0]["_c2_policy_warnings"] is sink
    assert ctx.parameters["_c2_policy_warnings"] is sink and sink == {"caller"}
    assert detect(ctx) == []
    assert sink == {"caller", FALLBACK}
