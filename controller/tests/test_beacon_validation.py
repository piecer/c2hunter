"""Paired synthetic validation. Roles label observations, not real-world verdicts."""

import runpy
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from c2hunter_analysis.protocol_observations import VERSION
from c2hunter_worker.analysis import execute_analysis
from test_beacon_shadow import snapshot

from c2hunter_controller.beacon_shadow import compare_job

CASES = tuple(
    runpy.run_path(str(Path(__file__).parents[2] / "analysis/tests/beacon_cases.py"))[
        "validation_cases"
    ]()
)
ROLES = ("reference", "updater", "monitoring", "unsupported", "polling")


def paired_input(case, role, first):
    prefix = "203.0.113." if case.family == 4 else "2001:db8:1::"
    peers = (prefix + "11", prefix + "99")
    focus, control = peers if first else peers[::-1]
    rows = []
    for address, label in ((focus, role), (control, "updater")):
        for row in case.records(label):
            field = "source_ip" if row["direction"] == "INBOUND" else "destination_ip"
            assert row[field] == case.peer
            row[field] = address
            rows.append(row)
    job = snapshot()
    job["analysis"]["max_candidates"] = 1
    assert job["analysis"]["minimum_candidate_score"] == 0
    assert job["analysis"]["single_host_detection_enabled"] is False
    dataset = "-".join(map(str, (*case.key, role, first)))
    job.update(
        id=f"job-{dataset}",
        dataset_id=dataset,
        start_time=case.start.isoformat(),
        end_time=case.end.isoformat(),
        sensor_ids=[case.sensor],
        operations={"sensors": {case.sensor: {"clock_offset_ms": 0, "status": "COMPLETED"}}},
        internal_networks=["10.0.0.0/8", "fd00::/8"],
        flow_records=rows,
        c2_observation_version=VERSION,
    )
    return job, (focus, case.host, case.sensor, "TCP", 8443)


def _covers_episode(case, role, window):
    if role == "unsupported" or window is None:
        return False
    tick = timedelta(microseconds=1)
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    first = (case.start - epoch) // tick + 150_000
    return (
        window.event_count == case.retained
        and window.first_us == first
        and window.last_us == first + case.seconds[-1] * 1_000_000
        and window.client_port_count == (1 if case.persistent else case.retained)
        and window.available_us == (case.end - case.start) // tick
    )


def evaluate_pair(case, role, first):
    job, scope = paired_input(case, role, first)
    original = deepcopy(job)
    worker = execute_analysis(job)
    report = compare_job(job)
    assert report == compare_job(dict(job, flow_records=job["flow_records"][::-1]))
    assert job == original and report.diagnostic_only
    assert (report.job_id, report.dataset_id) == (job["id"], job["dataset_id"])
    assert report.order.eligible == worker["candidate_selection"]["eligible_count"]
    assert report.order.baseline == tuple(row["candidate_ip"] for row in worker["candidates"])
    (item,) = [s for s in report.features.streams if s.key == scope]
    assert all(w.period_candidates <= 5 for w in item.windows)
    assert sum(w.period_candidates for w in item.windows) <= 15
    expected = 0 if role == "unsupported" else case.retained
    assert (
        item.observed_count == item.retained_count == expected * (1 if role == "monitoring" else 2)
    )
    assert item.windows[-1].event_count == expected
    if role == "unsupported":
        assert item.best is None and "OBSERVATION_UNSUPPORTED" in item.warnings
    else:
        assert _covers_episode(case, role, item.best)
        assert item.best.reply_count == (0 if role == "monitoring" else expected)
    if role in ("updater", "monitoring", "unsupported"):
        assert not (item.best and item.best.corroborated)
    arms = report.order.baseline, report.cadence_only, report.shape_only, report.order.comparison
    assert all(len(arm) == 1 for arm in arms)
    selected = tuple(scope[0] in arm for arm in arms)
    if selected[2] and not selected[0]:
        assert scope in report.matched_scopes and item.best.corroborated
    # None of these jobs carries independent, pinned analyst evidence.
    assert report.order.comparison == report.order.baseline
    return selected, item, report.matched_scopes, report.warnings


@pytest.mark.parametrize("case", CASES, ids=lambda c: "-".join(map(str, c.key)))
def test_fixed_budget_selection_and_observational_twins(case):
    for first in (False, True):
        results = {role: evaluate_pair(case, role, first) for role in ROLES}
        assert results["reference"] == results["polling"]
        for role in ("updater", "monitoring", "unsupported"):
            selected = results[role][0]
            assert selected[0] == selected[2]
