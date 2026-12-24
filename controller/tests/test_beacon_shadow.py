"""Offline, job-bound shadow comparisons must not modify the production queue."""

from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime

import pytest
from c2hunter_analysis.domain import Candidate
from c2hunter_analysis.protocol_observations import VERSION
from c2hunter_worker.analysis import execute_analysis

from c2hunter_controller import beacon_shadow, jobs
from c2hunter_controller.beacon_shadow import _compare, _eligible
from c2hunter_controller.schemas import AnalysisParameters


def candidate(suffix, score=10, kind="C2"):
    return Candidate(f"203.0.113.{suffix}", score, "LOW", (), (), (), (), None, None, kind)


def test_compare_full_pool_before_cutoff_with_status_barriers():
    a, b, c = candidate(1), candidate(2), candidate(3)
    status = candidate(4, 10, "COMMUNICATION_STATUS")
    low, first = candidate(6, 9), candidate(7, 11)
    d, e = candidate(5), candidate(8)
    pool = [a, d, c, e, low, first, b, status]
    before = deepcopy(pool)
    order = _compare(_eligible(pool, 10), 2, {c.candidate_ip, e.candidate_ip, low.candidate_ip})
    assert order.baseline == (first.candidate_ip, a.candidate_ip)
    assert order.comparison == (first.candidate_ip, c.candidate_ip)
    assert order.eligible == 7
    full = _compare(_eligible(pool, 10), 100, {c.candidate_ip, e.candidate_ip, low.candidate_ip})
    assert full.comparison == tuple(x.candidate_ip for x in (first, c, a, b, status, e, d))
    assert full.baseline == tuple(x.candidate_ip for x in (first, a, b, c, status, d, e))
    assert pool == before


def test_zero_score_status_is_not_crossed_or_upgraded():
    a, b, c = candidate(1, 0), candidate(2, 0, "COMMUNICATION_STATUS"), candidate(3, 0)
    order = _compare(_eligible([c, b, a], 0), 1, {c.candidate_ip})
    assert order.baseline == order.comparison == (a.candidate_ip,)
    order = _compare(_eligible([c, b, a], 1), 1, {c.candidate_ip})
    assert order.baseline == order.comparison == (b.candidate_ip,)


def snapshot():
    return {
        "id": "offline-job",
        "dataset_id": "sample",
        "status": "COMPLETED",
        "sensor_ids": ["a"],
        "start_time": "2025-04-08T00:00:00Z",
        "end_time": "2025-04-08T01:00:00Z",
        "created_at": "2025-04-08T12:00:00+09:00",
        "allowlist": [],
        "capture_incomplete": False,
        "operations": {"sensors": {"a": {"clock_offset_ms": 0}}},
        "internal_networks": ["10.0.0.0/8"],
        "analysis": AnalysisParameters(c2_policy_version="service-v1").model_dump(mode="json"),
        "flow_records": [],
    }


def aggregate(**fields):
    return {
        "sensor_id": "a",
        "timestamp": "2025-04-08T00:00:00Z",
        "source_ip": "10.0.0.1",
        "destination_ip": "203.0.113.1",
        "protocol": "TCP",
        "source_port": 42000,
        "destination_port": 8443,
        "direction": "OUTBOUND",
        "packet_count": 1,
        "total_bytes": 60,
        "duration_seconds": 0,
        **fields,
    }


def test_replay_requires_original_clock_and_explicit_policy(monkeypatch):
    job = snapshot()
    assert beacon_shadow._admit(job) == datetime(2025, 4, 8, 3, tzinfo=UTC)
    for missing in ("id", "dataset_id", "created_at", "allowlist"):
        with pytest.raises(ValueError):
            beacon_shadow._admit({k: v for k, v in job.items() if k != missing})
    with pytest.raises(ValueError):
        beacon_shadow._admit(dict(job, analysis={"c2_policy_version": "legacy"}))
    monkeypatch.setenv("C2HUNTER_CUSTOM_DETECTORS_DIR", "not-a-real-directory")
    with pytest.raises(ValueError):
        beacon_shadow._admit(job)


def test_raw_budgets_precede_target_filter_and_normalization():
    job = snapshot()
    job["analysis"]["target_ip"] = "192.0.2.9"
    row = aggregate()
    job["flow_records"] = [row] * 8192
    beacon_shadow._admit(job)
    for rows in (
        [row] * 8193,
        [aggregate(tcp_syn_only_observations=[(0, 1)] * 257)],
        [aggregate(destination_port=i + 1) for i in range(9)],
        [aggregate(destination_ip=f"2001:db8::{i:x}") for i in range(1, 258)],
        [aggregate(packet_sizes=[0] * 33)],
        [aggregate(c2_observation="not-valid")],
    ):
        with pytest.raises(ValueError):
            beacon_shadow._admit(dict(job, flow_records=rows))


def test_only_explicit_complete_observations_can_break_ties():
    job = snapshot()
    assert beacon_shadow._source_warnings(job) == ()
    job.pop("capture_incomplete")
    assert "SOURCE_UNVERIFIED" in beacon_shadow._source_warnings(job)
    for updates in (
        {"capture_incomplete": True},
        {"status": "PARTIALLY_COMPLETED"},
        {"capture_quality": {"capture_incomplete": True}},
    ):
        assert "SOURCE_PARTIAL" in beacon_shadow._source_warnings(snapshot() | updates)
    for updates in (
        {"operations": {"warnings": ["CLOCK_SKEW"]}},
        {"capture_quality": {"clock_skew_detected": True}},
    ):
        assert "CLOCK_UNCERTAIN" in beacon_shadow._source_warnings(snapshot() | updates)


def paired_job():
    job = snapshot()
    job["c2_observation_version"] = VERSION
    job["analysis"]["max_candidates"] = 1
    for index in (1, 2):
        peer = f"203.0.113.{index}"
        for inbound in (False, True):
            sizes = [48] * 6
            if inbound:
                sizes = [64, 1000, 160, 450, 1600, 256] if index == 1 else [96] * 6
            delay = 200_000 if inbound else 100_000
            bursts = [[t + delay, t + delay, 1, b] for t, b in zip(TIMES, sizes, strict=True)]
            row = aggregate(
                source_ip=peer if inbound else "10.0.0.1",
                destination_ip="10.0.0.1" if inbound else peer,
                source_port=8443 if inbound else 42000,
                destination_port=42000 if inbound else 8443,
                direction="INBOUND" if inbound else "OUTBOUND",
                packet_count=7,
                total_bytes=sum(sizes) + 420,
                duration_seconds=3290,
                tcp_flags_observed=True,
                tcp_ack_count=7,
                tcp_ack_only_count=1,
                payload_length=sizes[0],
                c2_observation=sidecar(bursts),
            )
            job["flow_records"].append(row)
    return job


TIMES = tuple(t * 1_000_000 for t in (0, 480, 990, 1490, 2500, 2990))


def sidecar(bursts):
    import json

    return json.dumps(
        {
            "v": 1,
            "kind": "AGGREGATE",
            "state": "COMPLETE",
            "payload_packets": len(bursts),
            "bursts": bursts,
            "parser": "INCOMPLETE" if bursts else "NONE",
            "meta": [],
        },
        separators=(",", ":"),
    )


def test_observations_require_snapshot_pin_and_preserve_adapter_selection():
    job = paired_job()
    inline = deepcopy(job)
    before = deepcopy(job)
    expected = jobs.calculate(inline, job["allowlist"])
    worker = execute_analysis(job)
    assert worker["c2_observations"] == inline["c2_observations"]
    assert worker["candidate_selection"] == inline["candidate_selection"]
    assert worker["candidates"][0]["candidate_ip"] == expected[0]["candidate_ip"]
    assert job == before
    for wrong in (None, "unsupported"):
        with pytest.raises(ValueError):
            beacon_shadow._admit(dict(job, c2_observation_version=wrong))
    job.pop("c2_observation_version")
    with pytest.raises(ValueError):
        beacon_shadow._admit(job)


def test_only_qualified_single_scope_winners_with_live_evidence_identity():
    job = paired_job()
    stages = {}
    scored = jobs.evaluate_candidates(job, job["allowlist"], observe=stages.__setitem__)
    assert len(scored) == 2 and scored[0].score == scored[1].score
    assert stages["POLICY_WARNINGS"] == {"SERVICE_POLICY_APPLIED"}
    peer = scored[1].candidate_ip
    key = (peer, "10.0.0.1", "a", "TCP", 8443)
    winners = beacon_shadow._winner_scopes
    assert winners(job, stages)[peer] == key
    for flag in ("COMMAND_LEGACY_FALLBACK", "SERVICE_SCOPE_FALLBACK", "SERVICE_SCOPE_AMBIGUOUS"):
        flags = {"SERVICE_POLICY_APPLIED", flag}
        assert not winners(job, stages | {"POLICY_WARNINGS": flags})
    gate = stages["POST_DETECTOR_GATE"]
    assert not winners(job, stages | {"POST_DETECTOR_GATE": deepcopy(gate)})
    for kind in ("SINGLE_HOST_BEACON", "PERIODIC_BEACON"):
        prior = replace(scored[1].evidence[0], type=kind)
        assert peer not in winners(job, stages | {"POST_DETECTOR_GATE": [*gate, prior]})
    for name in ("non_well_known_port", "periodic_beacon", "single_host_composite_beacon"):
        disabled = deepcopy(job)
        disabled["analysis"]["detector_weights"][name] = 0.0
        assert not winners(disabled, stages)
    for delta in ({"sensor_id": "b"}, {"destination_port": 8444}, {"source_ip": "10.0.0.9"}):
        changed = deepcopy(job)
        changed["flow_records"][2].update(delta)
        assert peer not in winners(changed, stages)


def test_regular_polling_alone_never_displaces_a_tied_candidate():
    report = beacon_shadow.compare_job(paired_job())
    assert report.matched_scopes and report.order.eligible == 2
    assert report.order.comparison == report.order.baseline == ("203.0.113.1",)
    assert "POLLING_PRIORITY_WITHHELD" in report.warnings
    assert report.shape_only == ("203.0.113.2",)


def test_replay_reuses_only_identical_checked_observations_within_one_job(monkeypatch):
    from c2hunter_analysis import protocol_observations as obs

    calls = []
    decode = obs.decode_observation

    def count(value, **kwargs):
        calls.append(value)
        return decode(value, **kwargs)

    monkeypatch.setattr(obs, "decode_observation", count)
    job = paired_job()
    for _ in range(2):
        calls.clear()
        report = beacon_shadow.compare_job(job)
        assert len(calls) == len(set(calls)) == 3
        assert [s.observed_count for s in report.features.streams] == [12, 12]
    # Identical compact payloads do not validate sibling parent fields.
    for field, bad in (("total_bytes", 1), ("packet_count", 7.0), ("duration_seconds", 1)):
        copy = deepcopy(job)
        copy["flow_records"][2][field] = bad
        with pytest.raises(ValueError, match="invalid C2"):
            beacon_shadow.compare_job(copy)
    calls.clear()
    for _ in range(2):
        obs.record_observation(job["flow_records"][0])
    assert len(calls) == 2


def test_replay_memo_is_bounded_and_nested_failure_restores_outer_context():
    from c2hunter_analysis import protocol_observations as obs

    row = paired_job()["flow_records"][0]
    with obs.observation_replay():
        first = obs.record_observation(row)
        with pytest.raises(ValueError, match="invalid C2"):
            with obs.observation_replay():
                assert obs.record_observation(row) is not first
                obs.record_observation(dict(row, total_bytes=True))
        assert obs.record_observation(row) is first
        for i in range(1, 128):
            other = dict(row, total_bytes=row["total_bytes"] + i)
            assert obs.record_observation(other) is obs.record_observation(other)
        excess = dict(row, total_bytes=row["total_bytes"] + 128)
        assert obs.record_observation(excess) is not obs.record_observation(excess)
        assert obs.record_observation(row) is first
    assert obs.record_observation(row) is not first


def _signed_pair():
    from c2hunter_analysis.policy_trace import SIGNATURE_PIN, signature_digest

    job = paired_job()
    for row in job["flow_records"]:
        if row["direction"] == "OUTBOUND":
            row["payload_hash"] = "a" * 64
    job["payload_signatures"] = [
        {
            "id": "synthetic",
            "enabled": True,
            "direction": "OUTBOUND",
            "protocol": "TCP",
            "service_port": 8443,
            "payload_hash": "a" * 64,
        }
    ]
    job[SIGNATURE_PIN] = signature_digest(job["payload_signatures"])
    return job


def test_pinned_empty_policy_does_not_substitute_for_retained_evidence():
    from c2hunter_analysis.policy_trace import SIGNATURE_PIN, signature_digest

    job = paired_job()
    job["payload_signatures"] = []
    job[SIGNATURE_PIN] = signature_digest([])
    report = beacon_shadow.compare_job(job)
    assert report.matched_scopes and report.shape_only == ("203.0.113.2",)
    assert report.order.comparison == report.order.baseline == ("203.0.113.1",)
    assert "POLLING_PRIORITY_WITHHELD" in report.warnings


def test_same_scope_pinned_exact_evidence_can_support_a_shadow_tie_only():
    job = _signed_pair()
    original = deepcopy(job)
    worker = execute_analysis(job)
    report = beacon_shadow.compare_job(job)
    assert report.order.baseline == ("203.0.113.1",)
    assert report.order.comparison == ("203.0.113.2",)
    assert report.order.eligible == 2 and report.diagnostic_only
    assert report.order.baseline == tuple(c["candidate_ip"] for c in worker["candidates"])
    assert "BENIGN_POLLING_POSSIBLE" in report.warnings
    assert job == original and execute_analysis(job) == worker


@pytest.mark.parametrize("issue", ["unbound", "disabled", "partial", "sibling", "clock"])
def test_insufficient_independent_support_does_not_break_a_tie(issue):
    from c2hunter_analysis.policy_trace import SIGNATURE_PIN

    job = _signed_pair()
    if issue == "unbound":
        del job[SIGNATURE_PIN]
    elif issue == "disabled":
        job["analysis"]["detector_weights"]["analyst_payload_signature"] = 0.0
    elif issue == "partial":
        job["capture_incomplete"] = True
    elif issue == "sibling":
        job["flow_records"].append(aggregate(destination_ip="203.0.113.2", destination_port=8000))
    else:
        job["operations"] = {}
    report = beacon_shadow.compare_job(job)
    assert report.order.baseline == report.order.comparison == ("203.0.113.1",)


def test_shadow_replays_one_snapshot_without_mutating_the_saved_selection():
    job = paired_job()
    original = deepcopy(job)
    report = beacon_shadow.compare_job(job)
    assert report.job_id == job["id"] and report.dataset_id == job["dataset_id"]
    assert report.order.baseline == report.cadence_only == ("203.0.113.1",)
    assert report.shape_only == ("203.0.113.2",)
    assert report.order.comparison == report.order.baseline
    assert report.order.eligible == 2
    assert report.diagnostic_only is True
    assert len(report.features.streams) == 2
    assert "BENIGN_POLLING_POSSIBLE" in report.warnings
    assert beacon_shadow.compare_job(dict(job, flow_records=job["flow_records"][::-1])) == report
    assert [row["candidate_ip"] for row in execute_analysis(job)["candidates"]] == list(
        report.order.baseline
    )
    assert job == original


def test_coverage_and_saved_exclusions_override_even_a_strong_tie():
    job = paired_job()
    for update in (
        {"capture_incomplete": True},
        {"status": "PARTIALLY_COMPLETED"},
        {"capture_quality": {"capture_incomplete": True}},
        {"operations": {}},
        {"operations": {"sensors": {"a": {"clock_offset_ms": 2001}}}},
    ):
        report = beacon_shadow.compare_job(job | update)
        assert report.order.comparison == report.order.baseline == ("203.0.113.1",)
        assert not report.matched_scopes and report.shape_only == report.order.baseline
        assert report.warnings
    rule = {"type": "IP", "value": "203.0.113.2", "description": "fixture"}
    active = dict(rule, expires_at="2025-04-08T03:00:00.000001Z")
    expired = dict(rule, expires_at="2025-04-08T03:00:00Z")
    blocked = beacon_shadow.compare_job(dict(job, allowlist=[active]))
    assert blocked.order.eligible == 1 and blocked.order.comparison == blocked.order.baseline
    restored = beacon_shadow.compare_job(dict(job, allowlist=[expired]))
    assert restored.shape_only == ("203.0.113.2",)
    assert restored.order.comparison == restored.order.baseline


def test_oversize_replay_refuses_before_production_evaluation(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("oversized input reached the detector path")

    monkeypatch.setattr(jobs, "evaluate_candidates", unexpected)
    job = paired_job()
    job["analysis"]["target_ip"] = "192.0.2.9"
    job["flow_records"] = [aggregate()] * 8193
    with pytest.raises(ValueError, match="budget"):
        beacon_shadow.compare_job(job)


@pytest.mark.parametrize(
    "update",
    [
        {"capture_delivery": {"status": "INCOMPLETE"}},
        {"capture_quality": {"dropped_packet_count": 1}},
        {"capture_limit": {"discarded_packets": 1}},
        {"source": {"skipped_packet_count": 1}},
        {"operations": {"sensors": {"a": {"clock_offset_ms": 0, "status": "FAILED"}}}},
        {"operations": {"sensors": {"a": {"clock_offset_ms": 0, "loss_reason": "missing"}}}},
    ],
)
def test_contradictory_loss_metadata_cannot_promote_a_peer(update):
    report = beacon_shadow.compare_job(paired_job() | update)
    assert report.order.baseline == report.order.comparison
    assert report.matched_scopes == () and "SOURCE_PARTIAL" in report.warnings


def test_clock_uncertainty_is_not_evidence_of_lost_capture():
    job = paired_job() | {"capture_quality": {"clock_skew_detected": True}}
    report = beacon_shadow.compare_job(job)
    assert report.order.baseline == report.order.comparison
    assert "CLOCK_UNCERTAIN" in report.warnings and "SOURCE_PARTIAL" not in report.warnings
    assert all(stream.best is None for stream in report.features.streams)


@pytest.mark.parametrize(
    "field",
    ["detector_weights", "periodicity_min_samples", "minimum_candidate_score", "max_candidates"],
)
def test_missing_saved_parameters_refused_before_evaluation(monkeypatch, field):
    job = paired_job()
    job["analysis"].pop(field)
    monkeypatch.setattr(jobs, "evaluate_candidates", lambda *a, **kw: pytest.fail("too late"))
    with pytest.raises(ValueError, match="policy"):
        beacon_shadow.compare_job(job)


@pytest.mark.parametrize("field", ["public_dns_ntp_servers", "trusted_infrastructure_ips"])
def test_context_cardinalities_checked_before_evaluation(monkeypatch, field):
    job = paired_job()
    job["analysis"][field] = ["192.0.2.1"] * 129
    monkeypatch.setattr(jobs, "evaluate_candidates", lambda *a, **kw: pytest.fail("too late"))
    with pytest.raises(ValueError, match="budget"):
        beacon_shadow.compare_job(job)


def test_unmatched_winner_is_explicit_and_below_floor_not_counted():
    job = paired_job()
    job["analysis"]["minimum_candidate_score"] = 100
    report = beacon_shadow.compare_job(job)
    assert report.order.eligible == 0 and report.matched_scopes == ()
    job = paired_job()
    job["flow_records"].append(aggregate(destination_ip="203.0.113.2", destination_port=8000))
    report = beacon_shadow.compare_job(job)
    assert report.matched_scopes == () and "WINNER_SCOPE_UNRESOLVED" in report.warnings
    assert report.order.baseline == report.order.comparison


@pytest.mark.parametrize(
    "update",
    [
        {"error_code": "LIVE_CAPTURE_RESTART_INCOMPLETE"},
        {"capture_completions": {"a": {"stop_reason": "MAX_BYTES"}}},
        {"capture_completions": {"a": {"stop_reason": "MAX_PACKETS"}}},
        {"capture": {"requested_end_time": "2025-04-08T01:00:00.000001Z"}},
    ],
)
def test_delivery_completion_does_not_erase_early_capture_stop(update):
    job = paired_job() | update
    job["capture_delivery"] = {"status": "COMPLETE", "dataset_id": job["dataset_id"]}
    result = beacon_shadow.compare_job(job)
    assert result.order.baseline == result.order.comparison and not result.matched_scopes
    assert "SOURCE_PARTIAL" in result.warnings


def test_replay_rejects_displaced_saved_facts_before_evaluation(monkeypatch):
    from c2hunter_analysis.policy_trace import SIGNATURE_PIN, signature_digest

    job = paired_job()
    job["flow_count"] = len(job["flow_records"])
    job["packet_count"] = sum(r["packet_count"] for r in job["flow_records"])
    job["capture"] = {"requested_end_time": "2025-04-08T10:00:00+09:00"}
    job["capture_delivery"] = {"status": "COMPLETE", "dataset_id": job["dataset_id"]}
    job[SIGNATURE_PIN] = signature_digest([])
    jobs.calculate(job, job["allowlist"])
    assert beacon_shadow.compare_job(job).matched_scopes
    monkeypatch.setattr(jobs, "evaluate_candidates", lambda *a, **kw: pytest.fail("too late"))
    for update in (
        {"dataset_id": "other"},
        {"id": "other"},
        {"created_at": "2025-04-08T01:00:01Z"},
        {"analysis": dict(job["analysis"], max_candidates=2)},
        {"capture_delivery": {"status": "COMPLETE", "dataset_id": "other"}},
        {"flow_count": job["flow_count"] - 1},
        {"packet_count": job["packet_count"] + 1},
        {SIGNATURE_PIN: signature_digest([{"id": "detached"}])},
        {"expected_c2_observations": dict(job["expected_c2_observations"], bursts=0)},
        {"c2_observations": dict(job["c2_observations"], legacy=False)},
    ):
        with pytest.raises(ValueError):
            beacon_shadow.compare_job(job | update)


def test_repeated_times_are_scoped_to_exact_wire_value_duration_and_job(monkeypatch):
    job = snapshot()
    rows = [aggregate(duration_seconds=3600) for _ in range(8)]
    job["flow_records"] = rows
    checked = []
    within = beacon_shadow.within_window

    def track(*args):
        checked.append(1)
        return within(*args)

    monkeypatch.setattr(beacon_shadow, "within_window", track)
    for _ in range(2):
        checked.clear()
        beacon_shadow._admit(job)
        assert len(checked) == 1
    for update in (
        {"timestamp": "2025-04-08T00:00:00.000000001Z"},
        {"duration_seconds": 3600.000000001},
    ):
        job["flow_records"] = [*rows, rows[0] | update]
        with pytest.raises(ValueError, match="window"):
            beacon_shadow._admit(job)
    job["flow_records"] = rows
    with pytest.raises(ValueError, match="window"):
        beacon_shadow._admit(dict(job, end_time="2025-04-08T00:59:59Z"))


def test_replay_does_not_round_a_late_observation_into_the_job(monkeypatch):
    job = paired_job()
    row = job["flow_records"][0]
    row.update(timestamp="2025-04-08T00:05:10.000000000Z")
    beacon_shadow._admit(job)
    row["timestamp"] = "2025-04-08T00:05:10.000000001Z"
    monkeypatch.setattr(jobs, "evaluate_candidates", lambda *a, **kw: pytest.fail("too late"))
    with pytest.raises(ValueError, match="window"):
        beacon_shadow.compare_job(job)
