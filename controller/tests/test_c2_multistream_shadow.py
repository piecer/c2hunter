"""Completed synthetic C2 jobs. Exercise only local selection, not a gateway."""

from copy import deepcopy
from dataclasses import asdict
from datetime import UTC, datetime, timedelta

import pytest
from c2hunter_analysis.domain import Flow

from c2hunter_controller import ai_analysis as ai
from c2hunter_controller import ai_job_investigation_behavior as investigation
from c2hunter_controller.live_capture_policy import attach_live_capture_delivery

START = datetime(2026, 1, 1, tzinfo=UTC)
PEER = "203.0.113.42"
HOST = "10.0.0.8"


def series(peer, *, polling=False, bulk=False):
    times = range(0, 240, 30) if polling else (0, 1, 3, 11, 43, 171, 683, 2731)
    if bulk:
        times = (*times, 3500)
    rows = []
    for i, second in enumerate(times):
        flow = Flow(
            sensor_id="s1",
            timestamp=START + timedelta(seconds=second),
            source_ip="10.0.0.1" if bulk else HOST,
            destination_ip=peer,
            source_port=50000,
            destination_port=8443 if bulk else 443,
            protocol="TCP",
            direction="OUTBOUND",
            total_bytes=6000000 if bulk else (120 if polling else (64, 128, 256, 512)[i % 4]),
        )
        rows.append(asdict(flow) | {"timestamp": flow.timestamp.isoformat()})
    return rows


def job(*, shared=True, uniform=False):
    rows = [r for i in range(1, 8) for r in series(f"198.51.100.{i}", polling=uniform)]
    rows += series(PEER, polling=True)
    if shared:
        rows += series(PEER, bulk=True)
    return {
        "id": "local-shadow",
        "dataset_id": "synthetic",
        "created_at": START.isoformat(),
        "start_time": START.isoformat(),
        "end_time": (START + timedelta(hours=1)).isoformat(),
        "sensor_ids": ["s1"],
        "operations": {"sensors": {"s1": {"clock_offset_ms": 0.0, "status": "COMPLETED"}}},
        "internal_networks": ["10.0.0.0/8"],
        "status": "COMPLETED",
        "analysis": {
            "module": "c2",
            "periodicity_min_samples": 5,
            "minimum_candidate_score": 0,
            "c2_policy_version": "service-v1",
        },
        "allowlist": [],
        "flow_records": rows,
    }


@pytest.mark.parametrize("limit", [1, 5])
def test_shadow_reservation_does_not_misattribute_bulk_or_overwrite_rule_scores(limit):
    raw = job()
    before = deepcopy(raw)
    rules = [{"candidate_ip": "198.51.100.1", "id": "rule", "score": 90, "evidence": []}]
    selected, inventory, summary = ai._shadow_candidate_selection(raw, rules, limit)
    assert summary["reserved_discovery_slots"] == summary["discovery_candidate_count"] == 1
    assert summary["selected_count"] == len(selected) == limit
    assert summary["candidate_pool_count"] == len(inventory) == 8
    assert "MULTISTREAM_BEST_ONLY" in summary["warnings"]
    assert "PRIMARY_STREAM_ONLY" not in summary["warnings"]
    assert next(r for r in inventory if r["candidate_id"] == "rule")["existing_score"] == 90
    winner = selected[0]
    assert winner["candidate_ip"] == PEER and winner["score"] == 0
    assert winner["ports"] == [443] and winner["internal_hosts"] == [HOST]
    assert winner["last_seen"] == (START + timedelta(seconds=210)).isoformat()
    coverage = winner["evidence"][0]["metrics"]
    assert coverage["examined_peer_count"] == 8 and coverage["excluded_peer_count"] == 0
    assert coverage["warnings"] == summary["warnings"]
    assert raw == before
    legacy = deepcopy(raw)
    del legacy["analysis"]["c2_policy_version"]
    _, _, old = ai._shadow_candidate_selection(legacy, rules, limit)
    assert old["discovery_candidate_count"] == 0 and "PRIMARY_STREAM_ONLY" in old["warnings"]


def test_historical_builder_seam_keeps_primary_only_for_opted_in_source():
    raw = job()
    legacy = deepcopy(raw)
    del legacy["analysis"]["c2_policy_version"]
    assert ai._shadow_preselection(raw, []) == ai._shadow_preselection(legacy, [])


def test_non_shadow_job_investigation_stays_primary_only():
    raw = job()
    rows = raw.pop("flow_records")
    scores, coverage = investigation.discover(raw, rows)
    assert coverage.examined_peers == 8
    assert scores == {}
    del raw["analysis"]["c2_policy_version"]
    assert investigation.discover(raw, rows) == (scores, coverage)


@pytest.mark.parametrize("kind,value", [("IP", PEER), ("CIDR", "203.0.113.0/24")])
def test_saved_exclusions_apply_at_job_creation_to_all_shadow_lanes(kind, value):
    raw = job()
    entry = {
        "type": kind,
        "value": value,
        "description": "synthetic",
        "expires_at": (START + timedelta(seconds=1)).isoformat(),
    }
    raw["allowlist"] = [entry]
    rules = [{"candidate_ip": PEER, "id": "stale", "score": 72, "evidence": []}]
    before = deepcopy((raw, rules))
    selected, inventory, summary = ai._shadow_candidate_selection(raw, rules, 5)
    assert PEER not in {r["external_ip"] for r in inventory}
    assert summary["discovery_candidate_count"] == 0
    assert "TRUSTED_PEERS_EXCLUDED" in summary["warnings"]
    assert "INSUFFICIENT_SERVICE_COHORT" in summary["warnings"]
    coverage = selected[0]["evidence"][0]["metrics"]
    assert (coverage["examined_peer_count"], coverage["excluded_peer_count"]) == (7, 1)
    assert (raw, rules) == before
    for inactive in ({"expires_at": START.isoformat()}, {"enabled": False}):
        raw["allowlist"] = [entry | inactive]
        selected, _, summary = ai._shadow_candidate_selection(raw, [], 1)
        assert selected[0]["candidate_ip"] == PEER
        assert summary["discovery_candidate_count"] == 1


def test_trusted_network_cannot_be_reintroduced_by_prefilter_when_all_peers_excluded():
    raw = job()
    raw["allowlist"] = [{"type": "CIDR", "value": "0.0.0.0/0", "description": "fixture"}]
    selected, inventory, summary = ai._shadow_candidate_selection(raw, [], 5)
    assert selected == inventory == []
    assert {"TRUSTED_PEERS_EXCLUDED", "NO_DISCOVERY_EVIDENCE"} <= set(summary["warnings"])
    assert "PRIMARY_STREAM_ONLY" not in summary["warnings"]


@pytest.mark.parametrize("created_at", [None, "2026-01-01T00:00:00", "invalid"])
def test_service_shadow_never_invents_a_policy_instant(created_at):
    raw = job()
    raw["created_at"] = created_at
    with pytest.raises(ai.AIAnalysisError, match="saved"):
        ai._shadow_candidate_selection(raw, [], 1)


@pytest.mark.parametrize(
    "axis,warning",
    [
        ("rows", "INPUT_FLOW_BUDGET_EXCEEDED:8192"),
        ("syn", "SYN_OBSERVATION_BUDGET_EXCEEDED:256"),
        ("context", "CONTEXT_BUDGET_EXCEEDED:128"),
        ("peers", "PEER_BUDGET_EXCEEDED:256"),
    ],
)
def test_overflow_does_not_expand_prefilter_or_reintroduce_trust(axis, warning, monkeypatch):
    raw = job()
    seed = raw["flow_records"][0]
    if axis == "rows":
        raw["flow_records"] = [seed] * 8193
    elif axis == "syn":
        seed["tcp_syn_only_observations"] = [(0, 1)] * 257
    elif axis == "context":
        raw["sensor_ids"] = ["s1"] * 129
    else:
        raw["flow_records"] = [dict(seed, destination_ip=f"2001:db8::{i:x}") for i in range(257)]
    raw["allowlist"] = [{"type": "IP", "value": PEER, "description": "synthetic"}]
    rules = [{"candidate_ip": PEER, "id": "stale", "score": 90, "evidence": []}]

    def premature(*args, **kwargs):
        pytest.fail("oversize input expanded before admission")

    monkeypatch.setattr(ai, "generate_high_recall_candidates", premature)
    if axis != "peers":
        monkeypatch.setattr(ai, "_analysis_context_from_job", premature)
    selected, inventory, summary = ai._shadow_candidate_selection(raw, rules, 1)
    assert not selected and not inventory
    assert any(code.startswith(warning) for code in summary["warnings"])
    assert "NO_DISCOVERY_EVIDENCE" in summary["warnings"]


def test_ipv6_alias_cannot_relabel_operational_peer_or_claim_two_slots():
    raw = job()
    peer = "2001:db8::1"
    alias = "2001:db8:0:0:0:0:0:1"
    for row in raw["flow_records"]:
        if row["destination_ip"] == PEER:
            row["destination_ip"] = alias if row["destination_port"] == 443 else peer
    rules = [
        {"candidate_ip": alias, "id": "tcp", "score": 0, "candidate_kind": "COMMUNICATION_STATUS"}
    ]
    before = deepcopy((raw, rules))
    _, inventory, summary = ai._shadow_candidate_selection(raw, rules, 5)
    assert summary["candidate_pool_count"] == len(inventory) == 8
    assert summary["discovery_candidate_count"] == 0
    operational = next(item for item in inventory if item["candidate_id"] == "tcp")
    assert operational["origin"] == "RULE" and operational["anomaly_score"] is None
    assert (raw, rules) == before
    raw["allowlist"] = [{"type": "IP", "value": peer, "description": "synthetic"}]
    _, inventory, summary = ai._shadow_candidate_selection(raw, rules, 5)
    assert len(inventory) == 7 and "TRUSTED_PEERS_EXCLUDED" in summary["warnings"]


@pytest.mark.parametrize("delivery", ["PARTIAL", "UNCONFIRMED", "COMPLETE"])
@pytest.mark.parametrize("empty", [False, True])
def test_completed_shadow_preserves_capture_coverage_in_summary_and_bundle(delivery, empty):
    raw = job(shared=False)
    raw["mode"] = "LIVE"
    if empty:
        raw["flow_records"] = []
    attach_live_capture_delivery(raw, {"revision": 1, "status": delivery})
    assert raw["status"] == "COMPLETED"
    incomplete = delivery != "COMPLETE"
    assert (raw.get("capture_incomplete") is True) == incomplete
    before = deepcopy(raw)
    selected, _, summary = ai._shadow_candidate_selection(raw, [], 1)
    assert summary["warnings"].count("SOURCE_PARTIAL") == int(incomplete)
    assert len(selected) == int(not empty)
    for item in selected:
        bundle = ai.build_evidence_bundle(item, job=raw)
        assert bundle.evidence[0].metrics["warnings"] == summary["warnings"]
    assert raw == before


@pytest.mark.parametrize(
    "fields,expected",
    [
        ({"capture_incomplete": True}, 1),
        ({"capture_incomplete": "false"}, 0),
        ({"capture_quality": {"capture_incomplete": True}}, 1),
        ({"status": "PARTIALLY_COMPLETED", "capture_incomplete": True}, 1),
    ],
)
def test_shadow_partial_marker_is_strict_unique_and_service_only(fields, expected):
    raw = job() | fields
    _, _, summary = ai._shadow_candidate_selection(raw, [], 1)
    assert summary["warnings"].count("SOURCE_PARTIAL") == expected
    raw["analysis"].pop("c2_policy_version")
    assert "SOURCE_PARTIAL" not in ai._shadow_candidate_selection(raw, [], 1)[2]["warnings"]


def test_partial_job_and_unattributed_skew_do_not_fabricate_a_sensor_offset():
    raw = job()
    clean, _, _ = ai._shadow_candidate_selection(raw, [], 1)
    raw["status"] = "PARTIALLY_COMPLETED"
    raw["operations"] = {"warnings": ["CLOCK_SKEW"]}
    chosen, _, summary = ai._shadow_candidate_selection(raw, [], 1)
    assert {"SOURCE_PARTIAL", "CAPTURE_CLOCK_UNCERTAINTY", "CAPTURE_CLOCK_UNOBSERVED"} <= set(
        summary["warnings"]
    )
    assert chosen[0]["behavior_anomaly_score"] == clean[0]["behavior_anomaly_score"]
    assert not any(
        item["contribution"] < 0
        for item in chosen[0]["evidence"]
        if item["type"].startswith("BEHAVIOR_")
    )


@pytest.mark.parametrize("axis", ["flags", "sizes", "clock_warnings"])
def test_nested_limits_precede_shadow_compatibility_conversion(axis, monkeypatch):
    raw = job()
    if axis == "flags":
        raw["flow_records"][0]["tcp_flags"] = {str(i): 0 for i in range(17)}
    elif axis == "sizes":
        raw["flow_records"][0]["packet_sizes"] = [0] * 33
    else:
        raw["operations"]["warnings"] = ["CLOCK_SKEW"] * 129

    def premature(*args, **kwargs):
        pytest.fail("oversized nested input reached compatibility conversion")

    monkeypatch.setattr(ai, "_analysis_context_from_job", premature)
    selected, inventory, summary = ai._shadow_candidate_selection(raw, [], 5)
    assert selected == inventory == []
    assert any("BUDGET_EXCEEDED" in code for code in summary["warnings"])
