"""Passive job-local observations: synthetic labels never imply real detection rates."""

from dataclasses import replace
from datetime import timedelta
from itertools import product

from beacon_cases import Case, validation_cases

from c2hunter_analysis.beacon_features import analyze_beacons
from c2hunter_analysis.c2_input import normalize_flows
from c2hunter_analysis.domain import AnalysisContext
from c2hunter_analysis.protocol_observations import summarize_observations
from c2hunter_analysis.tcp_sessions import qualified_candidate_groups


def test_validation_inputs_reach_qualified_streams():
    for case in validation_cases():
        for role in ("reference", "updater", "monitoring", "polling", "unsupported"):
            flows = normalize_flows(case.records(role), require_timestamp=True, service_v1=True)
            context = AnalysisContext(
                "validation",
                case.start,
                case.end,
                flows,
                internal_cidrs=("10.0.0.0/8", "fd00::/8"),
                parameters={"c2_policy_version": "service-v1"},
            )
            actual = qualified_candidate_groups(context).get(case.peer, [])
            assert len(actual) == len(flows), (case.key, role)
            assert all(host == case.host for host, _ in actual)


def test_validation_matrix_has_independent_roles_and_exact_observation_counts():
    cases = list(validation_cases())
    expected = set(product((4, 6), (False, True), (10, 30, 50), (0, 10, 30), (5, 30, 120)))
    assert len(cases) == len(expected)
    assert {case.key for case in cases} == expected
    for case in cases:
        flows = normalize_flows(case.records(), require_timestamp=True, service_v1=True)
        counts = summarize_observations(flows)
        assert counts is not None
        assert counts["bursts"] == case.retained * 2
        assert counts["sampled"] == counts["limited"] == 0
        assert case.retained == 10 - case.loss // 10
        assert (case.end - case.start) <= timedelta(days=1)
        assert len({f.source_port for f in flows if f.direction == "OUTBOUND"}) == (
            1 if case.persistent else case.retained
        )
        for role in ("updater", "monitoring", "unsupported", "polling"):
            other = normalize_flows(case.records(role), require_timestamp=True, service_v1=True)
            assert other and all(f.sensor_id == case.sensor for f in other)
            if role == "unsupported":
                summary = summarize_observations(other)
                assert summary is not None
                assert summary["unsupported"] == len(other) and summary["bursts"] == 0
            elif role == "polling":
                # Indistinguishable benign control, never an easy negative.
                assert other == flows
            else:
                assert other != flows


def development_context():
    case = Case(6, True, 0, 0, 6, sensor="development")
    return AnalysisContext(
        "dev",
        case.start,
        case.end,
        normalize_flows(case.records(), require_timestamp=True, service_v1=True),
        internal_cidrs=("fd00::/8",),
        clock_offsets_ms={case.sensor: 0},
        parameters={"c2_policy_version": "service-v1"},
    )


def test_actual_burst_counts_not_flow_counts_and_unknown_source_abstains():
    context = development_context()
    report = analyze_beacons(context, as_of=context.start, allowlist=[], source_incomplete=False)
    assert report == analyze_beacons(
        replace(context, flows=context.flows[::-1]),
        source_incomplete=False,
        as_of=context.start,
        allowlist=[],
    )
    (series,) = report.streams
    assert series.observed_count == series.retained_count == 20
    assert [w.event_count for w in series.windows] == [3, 10, 10]
    assert series.windows[0].cadence is None
    assert series.best == series.windows[1]
    assert series.best.reply_count == 10 and series.best.corroborated is True
    assert all(w.period_candidates <= 5 for w in series.windows)
    assert sum(w.period_candidates for w in series.windows) <= 15
    assert "BENIGN_POLLING_POSSIBLE" in report.warnings
    for partial_report in (
        analyze_beacons(context, as_of=context.start, allowlist=[]),
        analyze_beacons(context, as_of=context.start, allowlist=[], source_incomplete=True),
    ):
        (partial,) = partial_report.streams
        assert partial.best is None
        assert partial.windows[-1].event_count == 10
        assert all(w.cadence is None and w.corroborated is None for w in partial.windows)
    bad_clock = replace(context, clock_offsets_ms={})
    (unknown,) = analyze_beacons(
        bad_clock, as_of=context.start, allowlist=[], source_incomplete=False
    ).streams
    assert unknown.best is None and "CLOCK_MISSING" in unknown.warnings
    assert all(w.cadence is None for w in unknown.windows)
