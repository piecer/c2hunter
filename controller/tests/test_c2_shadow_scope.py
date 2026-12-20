"""Service-v1 job-local selection and evidence only, without model requests."""

from copy import deepcopy
from datetime import timedelta
from pathlib import Path

import pytest
from c2hunter_analysis import behavior_discovery as discovery
from test_c2_multistream_shadow import PEER, START, job

from c2hunter_controller import ai_analysis as ai
from c2hunter_controller import jobs
from c2hunter_controller.schemas import AnalysisJobCreate

PEER_IP = "2001:db8::1"
ALIAS = "2001:0db8:0:0:0:0:0:1"


def saved_job(rows, *, seconds=3600):
    request = AnalysisJobCreate(
        name="shadow",
        mode="HISTORICAL",
        idempotency_key="synthetic",
        sensor_ids=["s1"],
        start_time=START,
        end_time=START + timedelta(seconds=seconds),
        capture={},
        internal_networks=["10.0.0.0/8"],
        analysis={"c2_policy_version": "service-v1"},
        flow_records=[{k: v for k, v in row.items() if k != "attack_target_ip"} for row in rows],
    )
    return jobs.build_job(request, dataset_id="synthetic") | {
        "created_at": START.isoformat(),
        "allowlist": [],
        "status": "COMPLETED",
    }


def test_portless_peers_count_before_suppression_and_prefilter(monkeypatch):
    raw = job()
    rows = raw["flow_records"]
    rows.extend(
        dict(rows[0], destination_ip=f"2001:db8::{i:x}", destination_port=None) for i in range(248)
    )
    rows.append(dict(rows[-1], destination_ip="2001:0db8:0:0:0:0:0:1"))
    selected, _, summary = ai._shadow_candidate_selection(raw, [], 1)
    assert selected[0]["candidate_ip"] == PEER
    assert "PEER_BUDGET_EXCEEDED:256" not in summary["warnings"]
    coverage = selected[0]["evidence"][0]["metrics"]
    assert (coverage["examined_peer_count"], coverage["excluded_peer_count"]) == (8, 248)
    rows.append(dict(rows[-1], destination_ip="2001:db8::ffff"))
    raw["allowlist"] = [{"type": "DOMAIN_SUFFIX", "value": "trusted.test", "description": "ok"}]
    before = deepcopy(raw)

    def premature(*args, **kwargs):
        pytest.fail("peer overflow reached sorting, suppression, matching or prefilter")

    monkeypatch.setattr(discovery, "_compare_shadow_rows", premature)
    monkeypatch.setattr(ai._ObservationRules, "matches", premature)
    monkeypatch.setattr(discovery, "syn_retry_duplicate_flow_ids", premature)
    monkeypatch.setattr(ai, "generate_high_recall_candidates", premature)
    selected, inventory, summary = ai._shadow_candidate_selection(raw, [], 1)
    assert selected == inventory == []
    assert "PEER_BUDGET_EXCEEDED:256" in summary["warnings"]
    assert raw == before


@pytest.mark.parametrize("flag", ["syn", "fin", "rst"])
def test_portless_aggregate_suppresses_controls_but_not_udp(flag):
    raw = job()
    for row in raw["flow_records"]:
        if row["destination_ip"] == PEER:
            if row["destination_port"] == 443:
                row["tcp_flags"] = {flag: 1}
            else:
                row["protocol"] = "UDP"
    aggregate = dict(
        raw["flow_records"][0],
        destination_ip=PEER,
        destination_port=None,
        packet_count=2000,
        duration_seconds=1,
        tcp_flags={flag: 2000},
    )
    raw["flow_records"].append(aggregate)
    pool, behavior, result = ai._shadow_preselection(raw, [], service_shadow=True)
    assert behavior == []
    assert result is not None and "SUPPRESSED_CONTROL_OR_RETRY_ROWS" in result.warnings
    assert next(r for r in pool if r["candidate_ip"] == PEER)["ports"] == [8443]
    aggregate["destination_port"] = 80
    assert (pool, behavior, result) == ai._shadow_preselection(raw, [], service_shadow=True)


@pytest.mark.parametrize("flag", ["syn", "fin", "rst"])
def test_numeric_aliases_cannot_split_prefilter_control_gate(flag):
    raw = job()
    seed = raw["flow_records"][0]
    raw["flow_records"] = [
        dict(seed, destination_ip=ip, packet_count=16, duration_seconds=1, tcp_flags={flag: 16})
        for ip in (PEER_IP, ALIAS)
    ]
    before = deepcopy(raw)
    selected, inventory, summary = ai._shadow_candidate_selection(raw, [], 1)
    assert selected == inventory == []
    assert "SUPPRESSED_CONTROL_OR_RETRY_ROWS" in summary["warnings"]
    assert raw == before


def test_selection_obeys_saved_window_and_sensors_not_record_extrema():
    raw = saved_job(job()["flow_records"], seconds=10)
    rows = raw["flow_records"]
    rows.extend(
        [
            dict(rows[0], destination_ip=PEER_IP, sensor_id="elsewhere"),
            dict(
                rows[0], destination_ip=ALIAS, timestamp=(START - timedelta(seconds=1)).isoformat()
            ),
            dict(rows[0], destination_ip=PEER, timestamp=raw["end_time"]),
        ]
    )
    before = deepcopy(raw)
    stage = {}
    jobs.evaluate_candidates(raw, [], observe=stage.__setitem__)
    scoped = stage["CONTEXT"].scoped_flows()
    expected = discovery.discover_behavior_candidates(stage["CONTEXT"])
    assert not expected.candidates
    assert len([row for row in scoped if row.destination_ip == PEER]) == 5
    pool, behavior, result = ai._shadow_preselection(raw, [], service_shadow=True)
    assert behavior == []
    assert result is not None and result.examined_peer_count == expected.examined_peer_count
    assert PEER_IP not in {row["candidate_ip"] for row in pool}
    target = next(row for row in pool if row["candidate_ip"] == PEER)
    assert target["prefilter_factors"][0]["metrics"]["flow_count"] == 5
    assert target["last_seen"] == (START + timedelta(seconds=10)).isoformat()
    assert raw == before


@pytest.mark.parametrize("bound", ["start_time", "end_time"])
def test_service_never_invents_missing_saved_bounds(bound):
    raw = job()
    del raw[bound]
    with pytest.raises(ai.AIAnalysisError, match="saved"):
        ai._shadow_candidate_selection(raw, [], 1)


def test_bundle_preserves_winning_stream_across_aliases_without_unrelated_rows():
    rows = job(shared=False)["flow_records"]
    for i, row in enumerate(rows):
        if row["destination_ip"] == PEER:
            row.update(destination_ip=ALIAS if i % 2 else PEER_IP, domain="winner.test")
    rows.extend(
        dict(
            rows[0],
            source_ip="10.0.0.2",
            destination_ip=ALIAS,
            destination_port=8443,
            domain="bulk.test",
            timestamp=(START + timedelta(seconds=i * 2)).isoformat(),
            total_bytes=512,
        )
        for i in range(16)
    )
    raw = saved_job(rows)
    raw["flow_records"].extend(
        [
            dict(rows[-17], sensor_id="elsewhere", domain="other.test"),
            dict(rows[-17], timestamp=(START + timedelta(hours=2)).isoformat(), domain="late.test"),
        ]
    )
    before = deepcopy(raw)
    selected, _, _ = ai._shadow_candidate_selection(raw, [], 1)
    winner = selected[0]
    assert winner["ports"] == [443] and winner["discovery_origin"] == "BEHAVIOR"
    bundle = ai.build_evidence_bundle(winner, job=raw)
    assert bundle.candidate_flow_summary.flow_count == 8
    assert bundle.candidate_flow_summary.last_seen == winner["last_seen"]
    assert bundle.candidate_flow_summary.total_bytes == 8 * 120
    assert bundle.protocol_context.domains == ["winner.test"]
    assert bundle.all_flow_summary.flow_count == bundle.data_quality.source_flow_count == 80
    assert raw == before


def test_prefilter_bundle_includes_both_spellings_but_off_mode_remains_literal():
    raw = job()
    seed = raw["flow_records"][0]
    raw["flow_records"] = [dict(seed, destination_ip=ip) for ip in (PEER_IP, ALIAS)]
    raw["flow_records"].append(dict(seed, destination_ip=ALIAS, sensor_id="elsewhere"))
    saved = {"candidate_ip": ALIAS, "id": "saved", "score": 73}
    selected, _, _ = ai._shadow_candidate_selection(raw, [saved], 1)
    assert selected[0]["candidate_ip"] == ALIAS
    bundle = ai.build_evidence_bundle(selected[0], job=raw)
    assert bundle.candidate.existing_c2hunter_score == 73
    assert bundle.candidate_flow_summary.flow_count == bundle.all_flow_summary.flow_count == 2
    off = ai.build_evidence_bundle(saved, job=raw)
    assert off.candidate_flow_summary.flow_count == 2 and off.all_flow_summary.flow_count == 3


RULES = [
    ("DOMAIN_SUFFIX", "domain", ".TRUSTED.test.", "sub.trusted.test"),
    ("TLS_FINGERPRINT", "tls_fingerprint", "a" * 64, "a" * 64),
    ("CERT_FINGERPRINT", "certificate_fingerprint", "b" * 64, "b" * 64),
]


@pytest.mark.parametrize("kind,field,token,label", RULES, ids=[r[0] for r in RULES])
@pytest.mark.parametrize("delta", [0, 1])
def test_shadow_cannot_resurrect_an_excepted_signature(
    kind, field, token, label, delta, monkeypatch
):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "sensor/worker/src"))
    from c2hunter_worker.analysis import execute_analysis

    rows = job(shared=False)["flow_records"]
    for row in rows:
        if row["destination_ip"] == PEER:
            row.update({field: label}, payload_hash="f" * 64)
    raw = saved_job(rows)
    raw["created_at"] = "2026-01-01T09:00:00+09:00"
    raw["allowlist"] = [
        {
            "type": kind,
            "value": token,
            "description": "synthetic",
            "expires_at": (START + timedelta(microseconds=delta)).isoformat(),
        }
    ]
    raw["payload_signatures"] = [{"id": "synthetic", "enabled": True, "payload_hash": "f" * 64}]
    inline = jobs.calculate(deepcopy(raw))
    worker = execute_analysis(deepcopy(raw))["candidates"]
    for actual in (inline, worker):
        scores = [item["score"] for item in actual if item["candidate_ip"] == PEER]
        assert scores == ([] if delta else [100])
    # The worker result has no persisted candidate IDs. Select the controller snapshots.
    before = deepcopy((raw, inline))
    selected, inventory, summary = ai._shadow_candidate_selection(raw, inline, 1)
    assert summary["reserved_discovery_slots"] == 0
    assert (PEER in {item["external_ip"] for item in inventory}) is (delta == 0)
    assert summary["discovery_candidate_count"] == (1 if delta == 0 else 0)
    if not delta:
        assert selected[0]["score"] == 100
        assert selected[0]["discovery_origin"] == "RULE_AND_BEHAVIOR"
    assert (raw, inline) == before


@pytest.mark.parametrize("kind,field,token,label", RULES, ids=[r[0] for r in RULES])
def test_only_observed_matches_leave_both_lanes_and_bundle(kind, field, token, label):
    raw = job()
    raw["allowlist"] = [{"type": kind, "value": token, "description": "synthetic"}]
    for row in raw["flow_records"]:
        if row["destination_ip"] == PEER and row["destination_port"] == 443:
            row[field] = label
    before = deepcopy(raw)
    selected, _, summary = ai._shadow_candidate_selection(raw, [], 5)
    assert summary["discovery_candidate_count"] == 0
    other = next(item for item in selected if item["candidate_ip"] == PEER)
    assert other["ports"] == [8443] and other["discovery_origin"] == "PREFILTER"
    assert other["prefilter_factors"][0]["metrics"]["flow_count"] == 9
    bundle = ai.build_evidence_bundle(other, job=raw)
    assert bundle.candidate_flow_summary.flow_count == 9
    assert bundle.all_flow_summary.flow_count == 65
    assert label not in ai.canonical_bundle_json(bundle)
    assert raw == before


def test_excepted_portless_aggregate_cannot_revive_control_rows():
    raw = job(shared=False)
    raw["allowlist"] = [{"type": "DOMAIN_SUFFIX", "value": "trusted.test", "description": "ok"}]
    for row in raw["flow_records"]:
        if row["destination_ip"] == PEER:
            row["tcp_flags"] = {"syn": 1}
    raw["flow_records"].append(
        dict(
            raw["flow_records"][-1],
            domain="trusted.test",
            destination_port=None,
            packet_count=2000,
            duration_seconds=1,
            tcp_flags={"syn": 2000},
            payload_length=1,
        )
    )
    _, inventory, summary = ai._shadow_candidate_selection(raw, [], 5)
    assert "SUPPRESSED_CONTROL_OR_RETRY_ROWS" in summary["warnings"]
    assert PEER not in {item["external_ip"] for item in inventory}


def test_exception_does_not_reclassify_peer_controls_after_the_gate():
    raw = job()
    seed = raw["flow_records"][0]
    raw["allowlist"] = [{"type": "DOMAIN_SUFFIX", "value": "trusted.test", "description": "ok"}]
    raw["flow_records"] = [
        dict(seed, packet_count=32, duration_seconds=1, tcp_flags={"syn": 32}),
        dict(seed, packet_count=32, tcp_flags={"ack": 32}, domain="trusted.test"),
    ]
    selected, _, summary = ai._shadow_candidate_selection(raw, [], 1)
    assert "SUPPRESSED_CONTROL_OR_RETRY_ROWS" not in summary["warnings"]
    assert len(selected) == 1
    assert selected[0]["prefilter_factors"][0]["metrics"]["flow_count"] == 1


def test_nonlocal_coverage_does_not_opt_in_to_job_local_scope():
    raw = job()
    raw["end_time"] = (START + timedelta(seconds=10)).isoformat()
    candidate = {
        "candidate_ip": PEER,
        "id": "saved",
        "score": 60,
        "discovery_origin": "RULE",
        "evidence": [
            {"type": "BEHAVIOR_COVERAGE", "metrics": {"reference": "/historical_reference"}}
        ],
    }
    actual = ai.build_unfinalized_evidence_bundle(candidate, job=raw)
    del raw["analysis"]["c2_policy_version"]
    assert actual == ai.build_unfinalized_evidence_bundle(candidate, job=raw)


def test_same_stream_match_filters_only_its_observation_including_protocol_context():
    raw = job(shared=False)
    seed = raw["flow_records"][-1]
    raw["allowlist"] = [{"type": "DOMAIN_SUFFIX", "value": "trusted.test", "description": "ok"}]
    seed["domain"] = "nottrusted.test"
    raw["flow_records"].append(dict(seed, domain="ok.trusted.test", total_bytes=999999))
    selected, _, _ = ai._shadow_candidate_selection(raw, [], 1)
    winner = selected[0]
    assert winner["candidate_ip"] == PEER and winner["discovery_origin"] == "BEHAVIOR"
    assert winner["prefilter_factors"][0]["metrics"]["flow_count"] == 8
    bundle = ai.build_evidence_bundle(winner, job=raw)
    assert bundle.candidate_flow_summary.flow_count == 8
    assert bundle.protocol_context.domains == ["nottrusted.test"]
