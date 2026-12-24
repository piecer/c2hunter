"""Synthetic episodes through the real detector, selection and local publication."""

import json
from copy import deepcopy

import pytest
from test_c2_evaluation_manifest import manifest_data, prepared_manifest, refresh_digest

from c2hunter_controller.c2_evaluation import evaluate_manifest


def service_data():
    data = manifest_data()
    job = data["cases"][0]["job"]
    job["analysis"].update(c2_policy_version="service-v1", single_host_detection_enabled=False)
    return data


def evaluate(data, *, publish=False):
    refresh_digest(data["cases"][0])
    manifest = prepared_manifest(data, local_publication=publish)
    return evaluate_manifest(manifest, split="VALIDATION", ai_limit=1, local_publication=publish)


def test_periodic_service_has_exclusive_credit_through_readback():
    data = service_data()
    case = data["cases"][0]
    for row in case["job"]["flow_records"]:
        row["domain"] = "shared.example"
    case["episodes"][0]["domain"] = "shared.example"
    report = evaluate(data, publish=True)
    (row,) = report["miss_ledger"]
    assert report["cases"][0]["selected_peers"] == [row["peer"]]
    assert row["reason"] == "SELECTED"
    assert row["post_detector_gate_evidence"] and row["locally_published"]
    assert row["selected_detectors"] == ["periodic_beacon", "single_host_composite_beacon"]
    assert len(row["evidence_refs"]) == 2
    assert not row["legacy_match_selected"]
    assert report["metrics"]["candidate_recall"]["numerator"] == 1


@pytest.mark.parametrize("fault", ["mixed", "missing", "overlap", "duration"])
def test_shared_or_incomplete_support_does_not_create_credit(fault):
    data = service_data()
    case = data["cases"][0]
    episode = case["episodes"][0]
    episode["domain"] = "shared.example"
    rows = case["job"]["flow_records"]
    for row in rows:
        row["domain"] = episode["domain"]
    if fault == "overlap":
        case["episodes"].append(dict(episode, domain=None, episode_id="wildcard"))
    elif fault == "duration":
        for row in rows[-2:]:
            row["duration_seconds"] = 150
    else:
        for row in rows[2:4]:
            row["domain"] = None if fault == "missing" else "other.example"
    report = evaluate(data)
    assert report["cases"][0]["selected_peers"]
    assert {row["reason"] for row in report["miss_ledger"]} == {"ATTRIBUTION_UNRESOLVED"}


@pytest.mark.parametrize("rule", [None, "disabled", "unrelated"])
def test_port_contributors_do_not_credit_another_active_service(rule):
    data = service_data()
    case = data["cases"][0]
    if rule:
        case["job"]["allowlist"] = [
            {
                "type": "IP",
                "value": "203.0.113.99" if rule == "unrelated" else case["episodes"][0]["peer"],
                "enabled": rule != "disabled",
                "description": "not applied",
            }
        ]
    rows = case["job"]["flow_records"]
    other = deepcopy(rows)
    for row in other:
        row["destination_port" if row["direction"] == "OUTBOUND" else "source_port"] = 8443
    rows.extend(other)
    case["episodes"].append(dict(case["episodes"][0], service_port=8443, episode_id="high"))
    report = evaluate(data)
    standard, high = report["miss_ledger"]
    assert high["selected"] and not standard["selected"]
    assert "non_well_known_port" in high["selected_detectors"]
    assert standard["post_detector_gate_evidence"]
    assert standard["reason"] == "SERVICE_NOT_RETAINED"


@pytest.mark.parametrize("reason", ["CANDIDATE_LIMIT", "BELOW_THRESHOLD", "POLICY_CONTEXT_EFFECT"])
def test_per_detector_summary_accounts_for_a_miss_once_per_detector(reason):
    data = service_data()
    case = data["cases"][0]
    job = case["job"]
    if reason == "CANDIDATE_LIMIT":
        job["analysis"]["max_candidates"] = 1
        extra = deepcopy(job["flow_records"])
        for row in extra:
            side = "destination_ip" if row["direction"] == "OUTBOUND" else "source_ip"
            row[side] = "203.0.113.1"
        job["flow_records"].extend(extra)
    elif reason == "BELOW_THRESHOLD":
        job["analysis"]["minimum_candidate_score"] = 100
    else:
        job["allowlist"] = [
            {"type": "IP", "value": case["episodes"][0]["peer"], "description": "test"}
        ]
    report = evaluate(data)
    assert report["miss_ledger"][0]["reason"] == reason
    metrics = report["metrics"]
    assert metrics["confirmed_c2_miss_reasons"] == {reason: 1}
    for detector in ("single_host_composite_beacon", "periodic_beacon"):
        result = metrics["detector_episodes"][detector]
        assert result["miss_reasons"] == {reason: 1}
        assert result["selected"] == 0 and result["gate"] == 1


def test_report_separates_changed_matcher_from_detection_gains():
    report = evaluate(service_data())
    counts = report["metrics"]["detector_episodes"]
    assert counts["periodic_beacon"]["matcher_delta"] == 1
    assert counts["single_host_composite_beacon"]["matcher_delta"] == 1
    assert report["metrics"]["matcher_delta"]["CONFIRMED_C2"] == {
        "previous": 0,
        "current": 1,
        "gained": 1,
        "lost": 0,
    }


def test_replay_drift_cannot_be_reported_as_a_cap_miss(monkeypatch):
    from c2hunter_controller import jobs

    original = jobs.calculate

    def changed(*args, **kwargs):
        selected = original(*args, **kwargs)
        selected[0]["evidence"][0]["version"] = "unreviewed"
        return selected

    monkeypatch.setattr(jobs, "calculate", changed)
    with pytest.raises(ValueError, match="selection drift"):
        evaluate(service_data())


def test_scope_fallback_reports_loss_of_attribution_without_losing_the_candidate():
    data = service_data()
    case = data["cases"][0]
    job = case["job"]
    job["analysis"]["single_host_detection_enabled"] = True
    rows = job["flow_records"]
    for port in range(8000, 8008):
        rows.append(dict(rows[0], destination_port=port, source_port=port + 1000))
    report = evaluate(data)
    assert "SERVICE_SCOPE_FALLBACK" in report["cases"][0]["policy_warnings"]
    assert report["cases"][0]["selected_peers"]
    assert report["miss_ledger"][0]["reason"] == "ATTRIBUTION_UNRESOLVED"
    assert report["miss_ledger"][0]["review_context"] is None


def test_same_selected_service_can_lose_old_credit_after_fallback():
    data = service_data()
    job = data["cases"][0]["job"]
    job["analysis"]["single_host_detection_enabled"] = True
    rows = job["flow_records"]
    for port in range(8000, 8008):
        rows.append(dict(rows[0], destination_ip="203.0.113.6", destination_port=port))
    rows.append(dict(rows[0], destination_ip="203.0.113.6", destination_port=9000))
    report = evaluate(data)
    metrics = report["metrics"]
    assert metrics["matcher_delta"]["CONFIRMED_C2"]["lost"] == 1
    assert metrics["detector_episodes"]["single_host_composite_beacon"]["matcher_delta"] == -1


def test_readback_evidence_must_match_the_selected_record(monkeypatch):
    from c2hunter_controller import c2_evaluation

    original = c2_evaluation.replay_publication

    def changed(job, result):
        published = original(job, result)
        published["candidates"][0]["id"] = "another-record"
        return published

    monkeypatch.setattr(c2_evaluation, "replay_publication", changed)
    row = evaluate(service_data(), publish=True)["miss_ledger"][0]
    assert row["selected"] and not row["locally_published"]
    assert not row["ai_selected"]
    assert row["ai_reason"] == "PUBLICATION_UNVERIFIED"


def _restored_cadence():
    data = service_data()
    case = data["cases"][0]
    job = case["job"]
    for row in deepcopy(job["flow_records"][:2]):
        row["domain"] = "excluded.example"
        row["source_port" if row["direction"] == "OUTBOUND" else "destination_port"] = 50100
        job["flow_records"].append(row)
    job["allowlist"] = [
        {"type": "DOMAIN_SUFFIX", "value": "excluded.example", "description": "filter noisy rows"},
        {"type": "IP", "value": case["episodes"][0]["peer"], "description": "exclude peer"},
    ]
    return data


def test_policy_only_gate_is_not_no_evidence():
    data = _restored_cadence()
    report = evaluate(data)
    (row,) = report["miss_ledger"]
    assert not row["without_allowlist_evidence"] and not row["policy_scored_evidence"]
    assert row["post_detector_gate_evidence"] and row["gate_detectors"]
    assert row["reason"] == "GATED_NOT_SCORED"
    assert report["metrics"]["confirmed_c2_miss_reasons"] == {"GATED_NOT_SCORED": 1}


@pytest.mark.parametrize("stage", ["selected", "below_threshold", "excluded"])
def test_ambiguous_policy_restored_evidence_never_means_absent(stage):
    data = _restored_cadence()
    case = data["cases"][0]
    job = case["job"]
    if stage != "excluded":
        job["allowlist"].pop()
    if stage == "below_threshold":
        job["analysis"]["minimum_candidate_score"] = 100
    first = case["episodes"][0]
    case["episodes"].append(dict(first, episode_id="overlap", end="2026-07-20T00:04:00Z"))
    result = evaluate(data)
    trace = result["cases"][0]["stage_trace"]
    assert trace["post_detector_gate_evidence_count"] > 0
    assert trace["scored_candidate_count"] == int(stage != "excluded")
    assert trace["selected_candidate_count"] == int(stage == "selected")
    for row in result["miss_ledger"]:
        assert not row["post_detector_gate_evidence"] and not row["selected"]
        assert not row["without_allowlist_evidence"] and not row["policy_scored_evidence"]
        assert row["eligible_peer_rank"] == (1 if stage == "selected" else None)
        assert row["reason"] == "ATTRIBUTION_UNRESOLVED"
    assert result["metrics"]["confirmed_c2_miss_reasons"] == {"ATTRIBUTION_UNRESOLVED": 2}


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
def test_zero_size_stable_payload_is_comparable_but_report_stays_finite(policy):
    from c2hunter_controller import jobs

    data = service_data()
    case = data["cases"][0]
    job = case["job"]
    job["analysis"].update(c2_policy_version=policy, single_host_detection_enabled=True)
    for flow in job["flow_records"]:
        flow.update(packet_sizes=[0], payload_hash="a" * 64)
    refresh_digest(case)
    source = prepared_manifest(data).cases[0].job.detector_input()
    (candidate,) = jobs.evaluate_candidates(source)
    item = next(e for e in candidate.evidence if e.type == "SINGLE_HOST_BEACON")
    assert item.metrics["size_coefficient_of_variation"] == float("inf")
    report = evaluate(data)
    assert report["miss_ledger"][0]["selected"]
    json.dumps(report, allow_nan=False)
