"""Job-local discovery must use the same identities as the admitted observations and policy."""

from collections import Counter
from copy import deepcopy
from ipaddress import ip_address

import pytest
from c2hunter_analysis.behavior_discovery import discover_behavior_candidates
from c2hunter_analysis.domain import AllowlistEntry
from c2hunter_worker.analysis import execute_analysis
from test_c2_multistream_shadow import PEER, START, job
from test_c2_shadow_scope import saved_job

from c2hunter_controller import ai_analysis as ai
from c2hunter_controller import jobs
from c2hunter_controller.analysis_job_requests import JobAdmission
from c2hunter_controller.c2_result_admission import admit_c2_result
from c2hunter_controller.policy_publication import actual_publication, admit_policy
from c2hunter_controller.schemas import AllowlistCreate


def published(raw, rules):
    admission = JobAdmission(
        jobs.build_job, lambda j: (j, True), list, lambda: rules, lambda: START
    )
    admission.attach_snapshots(raw, None)
    worker = execute_analysis(deepcopy(raw))
    inline = jobs.calculate(raw)
    raw["candidate_count"] = len(inline)
    retained, selection = admit_c2_result(raw["analysis"], worker, raw["id"])
    assert selection == raw["candidate_selection"]
    assert all(raw[k] == v for k, v in admit_policy(raw, worker, retained, selection).items())
    assert [(r["candidate_ip"], r["score"]) for r in retained] == [
        (r["candidate_ip"], r["score"]) for r in inline
    ]
    return retained


@pytest.mark.parametrize("peer", ["fe80::42", "2001:db8::42"])
@pytest.mark.parametrize(
    "kind,suffix,excluded",
    [("IP", "%2", False), ("IP", "%synthetic", False), ("IP", "", True), ("CIDR", "/64", True)],
)
def test_scoped_ip_policy_matches_actual_publication_in_both_shadow_lanes(
    peer, kind, suffix, excluded
):
    rows = job()["flow_records"]
    alias = ip_address(peer).exploded.upper()
    for i, row in enumerate(rows):
        if row["destination_ip"] == PEER:
            row["destination_ip"] = alias if i % 2 else peer
    rule = AllowlistCreate(type=kind, value=alias + suffix, description="synthetic").model_dump(
        mode="json"
    )
    raw = saved_job(rows)
    retained = published(raw, [rule])
    assert AllowlistEntry.from_mapping(rule).matches(peer, [], START) is excluded
    actual = actual_publication(raw, retained, peer)
    assert actual["reason"] == ("POLICY_FILTERED" if excluded else "PUBLISHED")
    assert actual["retention"] == ("NOT_RETAINED" if excluded else "RETAINED")
    before = deepcopy((raw, retained))
    for existing in (retained, []):
        selected, inventory, summary = ai._shadow_candidate_selection(raw, existing, 5)
        assert ("TRUSTED_PEERS_EXCLUDED" in summary["warnings"]) is excluded
        targets = [
            item for item in inventory if ip_address(item["external_ip"]) == ip_address(peer)
        ]
        assert len(targets) == int(not excluded)
        assert summary["discovery_candidate_count"] == int(not excluded)
        assert summary["reserved_discovery_slots"] == int(not excluded and not existing)
        if excluded:
            assert ai.build_evidence_bundle(selected[0], job=raw).all_flow_summary.flow_count == 56
        else:
            assert targets[0]["origin"] == ("RULE_AND_BEHAVIOR" if existing else "BEHAVIOR")
            winner = next(row for row in selected if row["candidate_ip"] == peer)
            bundle = ai.build_evidence_bundle(winner, job=raw)
            assert bundle.candidate_flow_summary.flow_count == (17 if existing else 8)
            assert bundle.all_flow_summary.flow_count == 73
    assert (raw, retained) == before


@pytest.mark.parametrize("kind,value", [("IP", "fe80::42%eth0"), ("CIDR", "fe80::42%eth0/128")])
def test_zoned_rules_use_saved_exact_or_network_semantics_even_for_scoped_lookups(kind, value):
    rule = AllowlistCreate(type=kind, value=value, description="scope").model_dump(mode="json")
    entry = AllowlistEntry.from_mapping(rule)
    policy = ai._saved_exclusions({"created_at": START, "allowlist": [rule]})
    for peer, expected in (
        ("FE80:0::42%eth0", True),
        ("fe80::42%ETH0", kind == "CIDR"),
        ("fe80::42", kind == "CIDR"),
        ("fe80::43%eth0", False),
    ):
        assert entry.matches(peer, [], START) is expected
        assert policy.excludes_peer(peer) is expected


def protocol_job(reference, other, *, split):
    rows = job()["flow_records"]
    extras = []
    for i, row in enumerate(rows):
        if row["destination_port"] != 443:
            continue
        row["protocol"] = reference
        if row["destination_ip"] == PEER and i % 2 == 0:
            changed = dict(row, protocol=other, domain="secondary.test")
            if split:
                rows[i] = changed
            else:
                extras.append(changed)
    raw = saved_job(rows + extras)
    raw["analysis"]["minimum_candidate_score"] = 100
    assert published(raw, []) == []
    return raw


@pytest.mark.parametrize(
    "reference,other,split,eligible",
    [
        ("UNKNOWN", "", True, False),
        ("UNKNOWN", "OTHER", True, False),
        ("UNKNOWN", "unknown", True, True),
        ("UNKNOWN", "", False, True),
        ("", "UNKNOWN", False, True),
    ],
)
def test_observed_protocol_survives_shadow_ranking_and_winner_projection(
    reference, other, split, eligible
):
    raw = protocol_job(reference, other, split=split)
    before = deepcopy(raw)
    stages = {}
    jobs.evaluate_candidates(raw, [], observe=stages.__setitem__)
    context = stages["CONTEXT"]
    direct = discover_behavior_candidates(context)
    assert len(direct.candidates) == int(eligible)
    selected, inventory, summary = ai._shadow_candidate_selection(raw, [], 1)
    assert (
        summary["reserved_discovery_slots"] == summary["discovery_candidate_count"] == int(eligible)
    )
    assert set(direct.warnings) <= set(summary["warnings"])
    winner = selected[0]
    assert winner["candidate_ip"] == PEER
    assert winner["discovery_origin"] == ("BEHAVIOR" if eligible else "PREFILTER")
    bundle = ai.build_evidence_bundle(winner, job=raw)
    scoped = context.scoped_flows()
    assert bundle.all_flow_summary.protocols == Counter(f.protocol for f in scoped)
    target = [f for f in scoped if f.destination_ip == PEER]
    if eligible:
        target = [f for f in target if f.protocol.upper() == reference]
        assert len(target) == 8 and winner["protocols"] == [reference]
        metrics = winner["evidence"][1]["metrics"]
        assert metrics["protocol"] == reference and metrics["service_port"] == 443
        assert metrics["record_count"] == metrics["cohort_peers"] == 8
    else:
        assert len(target) == 17 and "INSUFFICIENT_STREAM_SAMPLES" in summary["warnings"]
    assert bundle.candidate_flow_summary.protocols == Counter(f.protocol for f in target)
    assert bundle.candidate_flow_summary.flow_count == len(target)
    assert bundle.protocol_context.domains == (["secondary.test"] if split else [])
    assert raw == before
    reverse = dict(raw, flow_records=raw["flow_records"][::-1])
    assert ai._shadow_candidate_selection(reverse, [], 1) == (selected, inventory, summary)
    assert ai.build_evidence_bundle(winner, job=reverse) == bundle


def test_nonlocal_and_legacy_keep_original_empty_protocol_fallback():
    raw = protocol_job("UNKNOWN", "", split=True)
    legacy = deepcopy(raw)
    del legacy["analysis"]["c2_policy_version"]
    assert ai._shadow_preselection(raw, []) == ai._shadow_preselection(legacy, [])
    selected, _, summary = ai._shadow_candidate_selection(legacy, [], 1)
    assert summary["reserved_discovery_slots"] == 0 and "PRIMARY_STREAM_ONLY" in summary["warnings"]
    bundle = ai.build_evidence_bundle(selected[0], job=legacy)
    assert bundle.candidate_flow_summary.protocols == {"TCP": 9, "UNKNOWN": 8}
