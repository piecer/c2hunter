"""Offline checks at the producer, validation and canonical encoding boundaries."""

import json
from copy import deepcopy

import pytest
from c2hunter_analysis.ddos_attack import analyze_ddos_attack
from pydantic import ValidationError
from test_ddos_attack_api import DDOS_PARAMETERS, syn_records

from c2hunter_controller import ddos_ai, network_ai
from c2hunter_controller.ai_analysis import canonical_bundle_json
from c2hunter_controller.ai_investigation_contract import Evidence, canonical_bytes
from c2hunter_controller.ai_investigation_evaluation import generate_cases
from c2hunter_controller.ai_investigation_evaluation_report import build_report, serialize_report
from c2hunter_controller.ai_job_investigation_behavior import _context
from c2hunter_controller.ai_job_investigation_runtime_schema import JobRun
from c2hunter_controller.ai_job_investigation_store import initialize_job_investigation_store
from c2hunter_controller.historical_ai import HistoricalAdmissionInput
from c2hunter_controller.historical_ai_builder import build_historical_snapshot
from c2hunter_controller.historical_baseline import canonical_json
from c2hunter_controller.repositories import MemoryRepository
from tests.historical_ai_fixtures import decode_with_matching_commitment, world
from tests.test_ai_investigation_evaluation import outcome
from tests.test_ai_investigation_evidence import service
from tests.test_ai_job_investigation_service import request_for, scripted, service_for
from tests.test_ai_job_investigation_source import behavior_job, flow, job
from tests.test_network_input_budget import rich_report


def test_syn_budget_is_shared_and_precedes_shape_validation():
    metadata = behavior_job()
    seed = metadata.pop("flow_records")[0]
    observations = [{"offset_us": i, "sequence": i} for i in range(128)]
    row = dict(
        seed,
        packet_count=128,
        duration_seconds=1,
        tcp_flags_observed=True,
        tcp_syn_count=128,
        tcp_syn_only_count=128,
        tcp_syn_only_observations=observations,
    )
    before = deepcopy(row)
    context = _context(metadata, [row, row])
    expected = tuple((i, i) for i in range(128))
    assert [f.tcp_syn_only_observations for f in context.flows] == [expected, expected]
    bad = dict(row, tcp_syn_only_observations=[{"extra": 1}])
    with pytest.raises(ValueError, match="^unsupported SYN budget$"):
        _context(metadata, [row, row, bad])
    with pytest.raises(ValueError, match="^unsupported SYN shape$"):
        _context(metadata, [row, bad])
    assert row == before


def test_protocol_unavailability_is_separate_from_direction_uncertainty():
    repo = MemoryRepository()
    try:
        repo.save_job(job([flow(domain="x.test"), flow(direction="UNKNOWN"), flow(sensor_id="s2")]))
        tools = service(repo, target_ip="2001:db8::1", traffic_direction="OUTBOUND")
        evidence = tools.call("peer_protocol_observations", {"limit": 1})
        assert evidence.counts.model_dump() == dict(
            inspected=3,
            matched=2,
            retained=1,
            omitted=0,
            not_observed=0,
            unavailable=1,
            scope_unavailable=1,
        )
        assert [p.domain for p in evidence.protocols] == ["x.test"]
        metrics = {m.name: m for m in evidence.metrics}
        assert metrics["outbound_bytes"].value is None
        assert metrics["outbound_bytes"].observed_rows == 2
        assert metrics["inbound_bytes"].value == 0
        wire = canonical_bytes(evidence.model_dump(mode="json"))
        assert Evidence.model_validate_json(wire) == evidence
        assert tools.call("peer_protocol_observations", {"limit": 1}) is evidence
        assert tools.retained_bytes == len(wire)
    finally:
        repo.close()


def test_report_keeps_zero_unknown_and_partial_distinct():
    cases = generate_cases()[:1]
    rows = [
        outcome(
            cases[0],
            verdict="LIKELY_BENIGN",
            calls=[dict(input_tokens=0, output_tokens=None, http_attempts=1)],
            output_audits=[dict(schema_valid=False, invalid_citations=None, citation_count=0)],
            interpretation={"counter_factors": [{}]},
        ),
        outcome(cases[0], "investigation", status="PARTIAL", calls=[], steps=[{"kind": "TOOL"}]),
    ]
    report = build_report(cases, rows)
    assert json.loads(serialize_report(report)) == report
    legacy = report["metrics"]["legacy"]
    assert legacy["input_tokens"] == 0 and legacy["output_tokens"] is None
    assert legacy["invalid_output_count"] == legacy["counterevidence_items"] == 1
    assert legacy["invalid_citations"] is None and legacy["citation_count"] == 0
    partial = report["metrics"]["investigation"]
    assert partial["tool_calls"] == partial["partial"] == 1
    assert partial["assessed"] == partial["http_attempts"] == 0
    assert partial["input_tokens"] is None and partial["invalid_output_count"] is None


def test_job_counter_and_reservation_errors_precede_binding(monkeypatch):
    repo = MemoryRepository()
    try:
        repo.save_job(job())
        initialize_job_investigation_store(repo)
        with scripted(monkeypatch, pytest.fail) as (gateway, calls):
            queued, _ = service_for(repo, gateway).admit("alice", "job", request_for())
            assert calls == []
        raw = queued.model_dump(mode="json")
        assert JobRun.model_validate_json(canonical_bytes(raw)) == queued
        raw["job_id"] = "other"
        for changes, message in [
            ({"transport_attempts": 1}, "unreachable source or attempt counters"),
            ({"model_calls": 1}, "source reservation missing"),
            ({"source_bytes": 8650752, "source_records": 1}, "queued work already executed"),
        ]:
            raw["progress"].update(changes)
            with pytest.raises(ValidationError) as error:
                JobRun.model_validate_json(canonical_bytes(raw))
            assert [e["msg"] for e in error.value.errors()] == ["Value error, " + message]
    finally:
        repo.close()


def test_ddos_minimum_retains_the_first_whole_finding_or_rejects(monkeypatch):
    report = analyze_ddos_attack(syn_records(), parameters=DDOS_PARAMETERS)
    first = report["findings"][0]
    report["findings"] = [first, dict(first, id="ddos-ffffffffffffffff")]
    report["payload"] = first["private"] = "excluded-test-data"
    before = deepcopy(report)
    expected = ddos_ai.build_ddos_input(report)
    expected["findings"].pop()
    expected["omitted_input_findings"] = 1
    wire = ddos_ai.canonical_ddos_input(expected)
    assert "excluded-test-data" not in wire
    monkeypatch.setattr(ddos_ai, "MAX_DDOS_INPUT_BYTES", len(wire.encode()))
    assert ddos_ai.build_ddos_input(report) == expected
    monkeypatch.setattr(ddos_ai, "MAX_DDOS_INPUT_BYTES", len(wire.encode()) - 1)
    with pytest.raises(ValueError, match="minimum facts exceed byte budget"):
        ddos_ai.build_ddos_input(report)
    assert report == before


@pytest.mark.parametrize(
    "build", [network_ai.build_network_input, network_ai.build_network_input_v2]
)
def test_network_round_robin_reverts_a_single_utf8_unit(monkeypatch, build):
    report = rich_report(monkeypatch, peers=2)
    for issue in report["issues"]:
        issue["next_checks"] = ["한" * 401, "확인"]
    before = deepcopy(report)
    expected = build(report)
    wire = network_ai.canonical_network_input(expected)
    assert "203.0.113." not in wire
    monkeypatch.setattr(network_ai, "MAX_NETWORK_INPUT_BYTES", len(wire.encode()))
    assert build(report) == expected
    assert expected["issues"][1]["next_checks"].pop() == "확인"
    expected["input_detail_counts"]["retained"] -= 1
    expected["input_detail_counts"]["omitted"] += 1
    monkeypatch.setattr(network_ai, "MAX_NETWORK_INPUT_BYTES", len(wire.encode()) - 1)
    assert build(report) == expected
    assert report == before


def test_no_generation_still_records_selected_missing_comparison():
    request = HistoricalAdmissionInput(**world(sources=0))
    snapshot = build_historical_snapshot(request)
    assert snapshot.baseline_sources == ()
    assert [(c.status, c.selected) for c in snapshot.baseline_comparisons] == [("MISSING", True)]
    assert snapshot.selection_summary.warnings[-3:] == (
        "NO_DISCOVERY_EVIDENCE",
        "CAPTURE_COMPLETENESS_UNVERIFIED",
        "PRIMARY_STREAM_ONLY",
    )
    wire = canonical_json(snapshot.to_mapping())
    (bundle,) = decode_with_matching_commitment(wire, request=request.request)
    assert bundle.historical_reference.availability == "UNUSABLE"
    assert snapshot.admitted_bundles[0].canonical_json == canonical_bundle_json(bundle)
