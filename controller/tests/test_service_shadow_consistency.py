"""Real saved-job shadow producers, without external storage or a model call."""

import gc
import json
import tracemalloc
from contextlib import closing
from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest
from c2hunter_worker.analysis import execute_analysis
from pydantic import ValidationError
from test_c2_multistream_shadow import PEER, START, job
from test_c2_shadow_scope import ALIAS, PEER_IP, RULES, saved_job

from c2hunter_controller import ai_analysis as ai
from c2hunter_controller import jobs
from c2hunter_controller.analysis_execution import bind_inline_analysis
from c2hunter_controller.analysis_job_requests import JobAdmission, service_binding
from c2hunter_controller.c2_result_admission import admit_c2_result
from c2hunter_controller.capture_limits import limit_flow_records
from c2hunter_controller.historical_ai import HistoricalAdmissionInput
from c2hunter_controller.historical_ai_builder import build_historical_snapshot
from c2hunter_controller.policy_publication import admit_policy
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import AnalysisJobCreate
from tests import historical_ai_fixtures as history


def shared_peer_job(version, minimum):
    start = datetime.fromisoformat("2026-04-21T07:00:00+00:00")
    jitter = (0, 1, 4, 11, 30, 83, 230, 639)

    def stream(peer, times, *, port=443, polling=False):
        return [
            {
                "sensor_id": "edge-A",
                "timestamp": start + timedelta(seconds=second),
                "source_ip": "10.9.0.87" if port == 443 else "10.9.0.1",
                "destination_ip": peer,
                "source_port": 41000 + i,
                "destination_port": port,
                "protocol": "TCP",
                "direction": "OUTBOUND",
                "packet_count": 1,
                "total_bytes": 100 if polling else (162, 38)[i % 2],
                "duration_seconds": 0,
            }
            for i, second in enumerate(times)
        ]

    rows = [row for i in range(21, 28) for row in stream(f"198.51.100.{i}", jitter)]
    rows += stream("203.0.113.71", range(0, 184, 23), polling=True)
    rows += stream("203.0.113.71", (*jitter, 740, 895), port=8443)
    request = AnalysisJobCreate(
        name="synthetic",
        idempotency_key="offline",
        mode="HISTORICAL",
        sensor_ids=["edge-A"],
        start_time=start,
        end_time=start + timedelta(minutes=20),
        internal_networks=["10.0.0.0/8"],
        capture={},
        analysis={"c2_policy_version": version, "minimum_candidate_score": minimum},
        flow_records=rows,
    )
    assert not request.analysis.single_host_detection_enabled
    assert request.analysis.max_candidates == 100
    raw = jobs.build_job(request)
    admission = JobAdmission(
        jobs.build_job, lambda _: pytest.fail("submission"), list, list, lambda: start
    )
    admission.attach_snapshots(raw, None, binding=service_binding("ordinary", request))
    return raw


def inline_result(raw):
    def apply_limit(item):
        item["flow_records"], stats = limit_flow_records(
            list(item["flow_records"]), item["capture"].get("max_packets")
        )
        assert stats["discarded_packets"] == 0

    with closing(MemoryRepository()) as repo:
        run = bind_inline_analysis(
            repo,
            jobs.StateMachine(),
            lambda *_: None,
            repo.complete_job_with_candidates,
            lambda *_: None,
            apply_limit,
            jobs.calculate,
        )
        run(repo.save_job(raw))
        saved = repo.get_job(raw["id"])
        candidates = repo.get_candidates(raw["id"])
    assert saved is not None
    assert saved["status"] == "COMPLETED" and saved["candidate_count"] == len(candidates)
    assert saved["flow_records"] == raw["flow_records"]
    return saved, candidates


@pytest.mark.parametrize(
    "version,minimum,origin,flow_count",
    [
        ("service-v1", 40, "RULE_AND_BEHAVIOR", 18),
        ("service-v1", 41, "BEHAVIOR", 8),
        ("legacy", 0, "RULE", 18),
        ("legacy", 40, "PREFILTER", 18),
    ],
)
def test_inline_shadow_bundle_matches_admitted_worker(version, minimum, origin, flow_count):
    raw = shared_peer_job(version, minimum)
    worker = json.loads(json.dumps(execute_analysis(raw), allow_nan=False))
    wire, selection = admit_c2_result(raw["analysis"], worker, raw["id"])
    saved, native = inline_result(raw)
    assert saved["candidate_selection"] == selection
    assert all(saved[k] == v for k, v in admit_policy(raw, worker, wire, selection).items())
    before = deepcopy((saved, native, wire))

    def projected(candidates):
        selected, _, summary = ai._shadow_candidate_selection(saved, candidates, 1)
        (winner,) = selected
        assert winner["candidate_ip"] == "203.0.113.71" and winner["discovery_origin"] == origin
        bundle = ai.build_evidence_bundle(winner, job=saved)
        assert bundle.all_flow_summary.flow_count == 74
        assert bundle.candidate_flow_summary.flow_count == flow_count
        assert bundle.candidate.existing_c2hunter_score == winner["score"]
        decoded = json.loads(ai.canonical_bundle_json(bundle))
        # Controller and worker admission independently assign candidate IDs.
        assert decoded["candidate"].pop("candidate_id") == winner["id"]
        if origin.startswith("RULE"):
            # Only jobs.calculate decorates the rule with the peer traffic summary.
            ports, protocols = ([443, 8443], ["TCP"]) if candidates is native else ([], [])
            assert decoded["candidate"].pop("ports") == ports
            assert decoded["candidate"].pop("protocols") == protocols
        return decoded, summary

    expected, summary = projected(wire)
    assert projected(native) == (expected, summary)
    if origin.startswith("RULE"):
        local = next(c for c in native if c["candidate_ip"] == "203.0.113.71")
        remote = next(c for c in wire if c["candidate_ip"] == "203.0.113.71")
        if version == "service-v1":
            assert local["score"] == remote["score"] == 40
        ranked = ai._ranked_candidate_snapshots(saved, native, 5)
        off = next(c for c in ranked if c["id"] == local["id"])
        direct = ai.build_unfinalized_evidence_bundle(local, job=saved).candidate
        ranked_candidate = ai.build_evidence_bundle(off, job=saved).candidate
        for field in ("first_seen", "last_seen"):
            assert isinstance(local[field], datetime)
            assert expected["candidate"][field] == remote[field] == local[field].isoformat()
            assert getattr(direct, field) == getattr(ranked_candidate, field) == remote[field]
    assert (saved, native, wire) == before


def test_direct_bundle_preserves_candidate_timestamp_precision_and_wire_strings():
    first = datetime.fromisoformat("2026-04-21T12:30:00.123456+05:30")
    last = "2026-04-21T07:01:00.000000Z"
    candidate = {"first_seen": first, "last_seen": last}
    result = ai.build_unfinalized_evidence_bundle(candidate).candidate
    assert (result.first_seen, result.last_seen) == (first.isoformat(), last)
    assert candidate == {"first_seen": first, "last_seen": last}
    assert ai.build_evidence_bundle({"first_seen": None}).candidate.first_seen is None
    assert ai.build_evidence_bundle({}).candidate.last_seen is None


def test_invalid_candidate_times_are_not_stringified_or_dropped():
    candidate = {"first_seen": 123, "last_seen": {}}
    with pytest.raises(ValidationError) as exc:
        ai.build_evidence_bundle(candidate)
    assert {(e["loc"], e["type"]) for e in exc.value.errors()} == {
        (("first_seen",), "string_type"),
        (("last_seen",), "string_type"),
    }


@pytest.mark.parametrize("shared", [False, True])
@pytest.mark.parametrize("observed", ["", "elsewhere", "unknown"])
def test_literal_saved_sensor_scope_reaches_selection_and_bundle(shared, observed):
    rows = job(shared=shared)["flow_records"]
    for row in rows:
        if row["destination_ip"] == PEER and row["destination_port"] == 443:
            row.update(sensor_id=observed, domain="polling.test")
        else:
            row["sensor_id"] = "unknown"
    raw = saved_job(rows)
    raw["sensor_ids"] = ["unknown"]
    rules = [{"id": "saved", "candidate_ip": PEER, "score": 80}] if shared else []
    before = deepcopy((raw, rules))
    stages = {}
    jobs.evaluate_candidates(raw, [], observe=stages.__setitem__)
    scoped = stages["CONTEXT"].scoped_flows()
    matched = observed == "unknown"
    assert len(scoped) == 56 + 8 * matched + 9 * shared
    selected, inventory, summary = ai._shadow_candidate_selection(raw, rules, 1)
    winner = selected[0]
    bundle = ai.build_evidence_bundle(winner, job=raw)
    assert bundle.all_flow_summary.flow_count == len(scoped)
    assert summary["discovery_candidate_count"] == int(matched)
    assert summary["reserved_discovery_slots"] == int(matched and not shared)
    assert (PEER in {row["external_ip"] for row in inventory}) == (matched or shared)
    if shared:
        assert winner["discovery_origin"] == ("RULE_AND_BEHAVIOR" if matched else "RULE")
        assert bundle.candidate_flow_summary.flow_count == 9 + 8 * matched
    assert ("polling.test" in bundle.protocol_context.domains) == matched
    assert (raw, rules) == before


def retry_rows(seed):
    start = datetime.fromisoformat(seed["timestamp"])
    return [
        dict(
            seed,
            timestamp=(start + timedelta(seconds=second)).isoformat(),
            tcp_flags_observed=True,
            tcp_flags={"syn": 1},
            tcp_syn_count=1,
            tcp_syn_only_count=1,
            tcp_syn_only_observations=[{"offset_us": 0, "sequence": 12345}],
        )
        for second in (0, 2, 6, 12)
    ]


def historical_facts(raw):
    request = HistoricalAdmissionInput(**history.world(target=raw, sources=3))
    result = build_historical_snapshot(request)
    bundles = [json.loads(b.canonical_json) for b in result.admitted_bundles]
    counts = {
        b["candidate"]["external_ip"]: item["metrics"]["flow_count"]
        for b in bundles
        for item in b["evidence"]
        if item["type"] == "AI_PREFILTER_PEER_BASELINE"
    }
    return counts, result.selection_summary.warnings, result.baseline_summary.profile_counts


@pytest.mark.parametrize("alternate", [False, True])
def test_historical_preselection_and_off_keep_literal_retries(alternate):
    raw = history.job()
    rows = retry_rows(raw["flow_records"][0])
    for i, row in enumerate(rows):
        row["destination_ip"] = ALIAS if alternate and i % 2 else PEER_IP
    raw["flow_records"] = rows
    service = deepcopy(raw)
    service["analysis"]["c2_policy_version"] = "service-v1"
    before = deepcopy(service)
    expected = historical_facts(raw)
    assert expected[0] == ({PEER_IP: 2, ALIAS: 2} if alternate else {PEER_IP: 1})
    assert historical_facts(service) == expected
    assert ai._shadow_preselection(service, []) == ai._shadow_preselection(raw, [])
    assert ai._ranked_candidate_snapshots(service, [], 5) == ai._ranked_candidate_snapshots(
        raw, [], 5
    )
    assert service == before


@pytest.mark.parametrize("kind,field,token,label", RULES, ids=[r[0] for r in RULES])
@pytest.mark.parametrize("enabled", [True, False])
def test_terminal_retry_tie_cannot_move_a_peer_across_the_sample_floor(
    kind, field, token, label, enabled
):
    rows = job(shared=False)["flow_records"]
    population = [row for row in rows if row["destination_ip"] != PEER]
    seed = rows[-8]
    attempts = retry_rows(seed | {field: label})
    tied = [attempts[-1], attempts[-1] | {field: None}]
    polling = [
        dict(
            seed,
            timestamp=(START + timedelta(seconds=12 + 30 * i)).isoformat(),
            source_port=54000 + i,
        )
        for i in range(1, 8)
    ]
    raw = saved_job(population + attempts[:3] + tied + polling)
    raw["allowlist"] = [dict(type=kind, value=token, description="synthetic", enabled=enabled)]

    def observe(raw):
        before = deepcopy(raw)
        selected, inventory, summary = ai._shadow_candidate_selection(raw, [], 1)
        winner = selected[0]
        bundle = ai.build_evidence_bundle(winner, job=raw)
        assert raw == before
        assert "SUPPRESSED_CONTROL_OR_RETRY_ROWS" in summary["warnings"]
        assert winner["candidate_ip"] == PEER
        if enabled:
            assert bundle.candidate_flow_summary.flow_count == 7
            assert summary["reserved_discovery_slots"] == 0
            assert label not in ai.canonical_bundle_json(bundle)
        else:
            assert bundle.candidate_flow_summary.flow_count == 9
            assert summary["reserved_discovery_slots"] == 1
        return selected, inventory, summary, ai.canonical_bundle_json(bundle)

    forward = observe(raw)
    raw["flow_records"].reverse()
    assert observe(raw) == forward


def test_coincident_retry_start_offsets_have_one_stable_bundle():
    attempts = retry_rows(job()["flow_records"][0])
    offset = START.astimezone(timezone(timedelta(hours=9)))
    raw = saved_job([*attempts, dict(attempts[0], timestamp=offset.isoformat())])

    def bundle():
        selected, _, summary = ai._shadow_candidate_selection(raw, [], 1)
        assert "SUPPRESSED_CONTROL_OR_RETRY_ROWS" in summary["warnings"]
        result = ai.build_evidence_bundle(selected[0], job=raw)
        assert result.candidate_flow_summary.flow_count == 2
        return ai.canonical_bundle_json(result)

    forward = bundle()
    raw["flow_records"].reverse()
    assert bundle() == forward


def test_full_shadow_retains_all_distinct_ack_sessions_within_working_budget():
    seed = job()["flow_records"][0]
    start = START.astimezone(timezone(timedelta(hours=9)))
    raw = saved_job(
        [
            dict(
                seed,
                timestamp=(start + timedelta(microseconds=i)).isoformat(),
                source_ip=f"FD00:AAAA:FFFF:ABCD:FFFF:EEEE:AAAA:{i + 0x1234:X}",
                destination_ip=f"2001:DB8:BBBB:ABCD:EEEE:AAAA:DDDD:{0x1000 + i % 256:X}",
                source_port=10000 + i,
                packet_count=300,
                total_bytes=18000,
                tcp_flags={"ack": 300},
                tcp_flags_observed=True,
                tcp_ack_count=300,
                tcp_ack_only_count=300,
                duration_seconds=1.0,
            )
            for i in range(8192)
        ]
    )
    tracing = tracemalloc.is_tracing()
    if not tracing:
        gc.collect()
        tracemalloc.start()
    try:
        selected, inventory, summary = ai._shadow_candidate_selection(raw, [], 1)
        bundle = ai.build_evidence_bundle(selected[0], job=raw)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        if not tracing:
            tracemalloc.stop()
    assert summary["candidate_pool_count"] == len(inventory) == 256
    assert "INSUFFICIENT_STREAM_SAMPLES" in summary["warnings"]
    assert not any("BUDGET" in warning for warning in summary["warnings"])
    assert bundle.all_flow_summary.flow_count == 8192
    assert bundle.candidate_flow_summary.flow_count == 32
    if not tracing:
        assert peak <= 12 * 1024 * 1024
