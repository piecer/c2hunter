"""Validated plugin output must meet built-ins, traffic and the trace at one peer."""

from copy import deepcopy
from datetime import timedelta
from ipaddress import ip_address
from pathlib import Path

import pytest
from c2hunter_analysis._detector_common import _sources
from c2hunter_analysis.custom import CustomDetector, DetectorRegistryCache
from c2hunter_analysis.detectors import DEFAULT_DETECTORS
from c2hunter_analysis.domain import Evidence
from test_c2_policy_support_pipeline import START, row

from c2hunter_controller import jobs
from c2hunter_controller.c2_result_admission import admit_c2_result
from c2hunter_controller.policy_publication import (
    actual_publication,
    admit_policy,
    pin_policy_signatures,
)
from c2hunter_controller.schemas import AnalysisJobCreate

PEER = "2001:db8::8"
RAW = ip_address(PEER).exploded
ALIAS = "2001:0DB8::008"
NOISE = "2001:db8:1::9"
BLOCK = {"type": "IP", "value": NOISE, "description": "only padding"}


def observed(peer):
    return Evidence(
        peer,
        "COMMON_DESTINATION",
        "placeholder",
        "0",
        20,
        20,
        "paired observations",
        hosts=("10.0.0.1", "10.0.0.2"),
        sensors=("s",),
        metrics={"sample_count": 5},
    )


def evaluate(monkeypatch, *, version="service-v1", peer=RAW, pressure="", floor=10, rules=()):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "sensor/worker/src"))
    monkeypatch.delenv("C2HUNTER_CUSTOM_DETECTORS_DIR", raising=False)
    from c2hunter_worker import analysis as worker

    rows = [
        row(t, host, destination_ip=RAW, total_bytes=240 if pressure == "light" else 12_000_000)
        for t, host in ((0, 1), (10, 2), (22, 1), (39, 1), (44, 2))
    ]
    if pressure == "builtins":
        rows.append(row(51, 3, destination_ip=ALIAS))
    if pressure == "services":
        rows.extend(row(90, port=200 + i, protocol="UDP") for i in range(9))
    if pressure == "rules":
        rules = [BLOCK] * 129
    if pressure == "quality":
        rows[0] = row(0, destination_ip=RAW, total_bytes=12_000_000, quality=True)
    item = observed(peer)
    padding = observed(ip_address(NOISE).exploded)
    calls = []

    def paired(ctx):
        calls.append("paired")
        assert ip_address(ctx.flows[0].destination_ip) == ip_address(PEER)
        return [item]

    def pad(ctx):
        calls.append("pad")
        return [padding] * (8191 if pressure == "exact" else 8192)

    def tail(ctx):
        calls.append("tail")
        return [observed(ALIAS)]

    plugins = [CustomDetector.from_function(paired, version="3")]
    if pressure in {"exact", "late"}:
        rules = [*rules, BLOCK]
        plugins.append(CustomDetector.from_function(pad))
        if pressure == "late":
            plugins.append(CustomDetector.from_function(tail))
    for module in (jobs, worker):
        registry = DetectorRegistryCache((*DEFAULT_DETECTORS, *plugins))
        monkeypatch.setattr(module, "_DETECTOR_REGISTRY", registry)
    analysis = {"minimum_candidate_score": floor}
    if version is not None:
        analysis["c2_policy_version"] = version
    request = AnalysisJobCreate(
        name="synthetic",
        idempotency_key="synthetic",
        sensor_ids=["s"],
        mode="HISTORICAL",
        start_time=START,
        end_time=START + timedelta(hours=1),
        internal_networks=["10.0.0.0/8"],
        capture={},
        analysis=analysis,
        flow_records=rows,
    )
    job = jobs.build_job(request)
    if version == "legacy":
        job["analysis"]["c2_policy_version"] = version
    if version is None:
        assert "c2_policy_version" not in job["analysis"]
    job.update(allowlist=list(rules), payload_signatures=[])
    pin_policy_signatures(job)
    before = deepcopy(job)
    stages = {}
    scored = jobs.evaluate_candidates(job, job["allowlist"], observe=stages.__setitem__)
    remote = worker.execute_analysis(job)
    assert job == before
    retained, selection = admit_c2_result(job["analysis"], remote, job["id"])
    fields = admit_policy(job, remote, retained, selection)
    inline = jobs.calculate(job, job["allowlist"])
    assert job["flow_records"] == before["flow_records"]
    assert job["candidate_selection"] == selection == remote["candidate_selection"]
    assert job.get("c2_policy_trace") == remote.get("c2_policy_trace")
    assert all(job[k] == v for k, v in fields.items())
    for items in (inline, retained):
        assert [(c["candidate_ip"], c["score"]) for c in items] == [
            (c["candidate_ip"], c["score"]) for c in remote["candidates"]
        ]
    assert calls == [plugin.name for plugin in plugins] * 3
    assert item == observed(peer) and padding == observed(ip_address(NOISE).exploded)
    assert _sources.get() is None and "_c2_policy_warnings" not in stages["CONTEXT"].parameters
    job.update(status="COMPLETED", candidate_count=len(inline))
    return stages["POST_DETECTOR_GATE"], scored, inline, job


@pytest.mark.parametrize("version", [None, "legacy"])
def test_default_and_explicit_legacy_keep_literal_custom_evidence(monkeypatch, version):
    gate, (candidate,), selected, job = evaluate(monkeypatch, version=version)
    assert [e.candidate_ip for e in gate] == [candidate.candidate_ip] == [RAW]
    assert candidate.score == 0 and [a.kind for a in candidate.adjustments] == ["HIGH_VOLUME"]
    assert selected == [] and "c2_policy_trace" not in job


@pytest.mark.parametrize(
    "pressure", ["", "quality", "builtins", "services", "rules", "exact", "late"]
)
@pytest.mark.parametrize("peer", [RAW, PEER])
def test_real_registry_joins_alias_before_gate_scoring_and_trace(monkeypatch, pressure, peer):
    gate, (candidate,), selected, job = evaluate(monkeypatch, pressure=pressure, peer=peer)
    assert candidate.score == 0 and [a.kind for a in candidate.adjustments] == ["HIGH_VOLUME"]
    assert candidate.candidate_ip == PEER and selected == []
    assert {e.candidate_ip for e in candidate.evidence} == {PEER}
    paired = [e for e in gate if e.detector == "paired"]
    assert [(e.candidate_ip, e.version) for e in paired] == [(PEER, "3")]
    if pressure == "quality":
        assert [e.type for e in gate] == ["COMMON_DESTINATION", "TCP_SESSION_QUALITY"]
        assert candidate.evidence == tuple(paired)  # no unrelated service bonus
    if pressure == "builtins":
        assert {e.detector for e in gate} == {"common_destination", "protocol_similarity", "paired"}
    trace = job["c2_policy_trace"]
    assert trace["scored_count"] == 1 and trace["eligible_count"] == trace["selected_count"] == 0
    fallback = pressure in {"rules", "services", "late"}
    assert ("SERVICE_SCOPE_FALLBACK" in trace["warnings"]) == fallback
    assert ("SERVICE_POLICY_APPLIED" in trace["warnings"]) != fallback
    if pressure in {"exact", "late"}:
        padded = [e.candidate_ip for e in gate if e.detector == "pad"]
        assert len(padded) == (8191 if pressure == "exact" else 8192)
        assert set(padded) == {NOISE} and len(set(map(id, padded))) == 1
    if pressure == "late":
        assert [e.detector for e in candidate.evidence] == ["paired", "tail"]
        if peer == RAW:
            assert candidate.evidence[0].candidate_ip is candidate.evidence[1].candidate_ip
        assert "TRACE_TRUNCATED" in trace["warnings"] and trace["peers"] == {}
    else:
        facts = {PEER: {"kind": "C2", "score": 0, "selected": False}}
        if pressure == "exact":
            facts[NOISE] = None
        assert trace["peers"] == facts
        assert actual_publication(job, selected, ALIAS)["reason"] == "BELOW_MINIMUM"


@pytest.mark.parametrize("floor,expected", [(0, 0), (20, 20), (21, None)])
def test_custom_peer_selection_uses_real_threshold_even_at_zero(monkeypatch, floor, expected):
    _, (candidate,), selected, job = evaluate(
        monkeypatch, pressure="light" if floor else "", floor=floor
    )
    score = 20 if floor else 0
    assert (candidate.candidate_ip, candidate.score) == (PEER, score)
    assert [c["score"] for c in selected] == ([] if expected is None else [expected])
    assert job["c2_policy_trace"]["peers"] == {
        PEER: {"kind": "C2", "score": score, "selected": expected is not None}
    }
    reason = "BELOW_MINIMUM" if expected is None else "PUBLISHED"
    assert actual_publication(job, selected, RAW)["reason"] == reason


@pytest.mark.parametrize("kind,value", [("IP", ALIAS), ("CIDR", "2001:db8::/64")])
@pytest.mark.parametrize("pressure", ["builtins", "services"])
def test_explicit_numeric_blocks_keep_only_a_gate_fact(monkeypatch, kind, value, pressure):
    rule = dict(BLOCK, type=kind, value=value)
    gate, scored, selected, job = evaluate(monkeypatch, pressure=pressure, rules=[rule], floor=0)
    assert {e.candidate_ip for e in gate} == {PEER}
    assert scored == selected == [] and job["c2_policy_trace"]["peers"] == {PEER: None}
    assert actual_publication(job, selected, RAW)["reason"] == "POLICY_FILTERED"
