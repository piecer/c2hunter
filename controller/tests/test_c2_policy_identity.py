"""Numeric working identities, literal saved records, and one service-v1 publication."""

from contextlib import closing
from copy import deepcopy
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_analysis_job_api import START, api, payload, synthetic_flows
from test_https_beacon_pipeline import both_paths

from c2hunter_controller import jobs
from c2hunter_controller.c2_result_admission import admit_c2_result
from c2hunter_controller.detection_guidance import build_detection_guidance
from c2hunter_controller.flow_review import flow_id
from c2hunter_controller.policy_publication import admit_policy
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import AnalysisJobCreate

PEER = "2001:db8::77"
ALIAS = "2001:0DB8:0:0:0:0:0:77"
JOBS = "/api/v1/analysis-jobs"


@pytest.fixture
def worker(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "sensor/worker/src"))
    from c2hunter_worker.analysis import execute_analysis

    return execute_analysis


def _body():
    rows = [dict(row, destination_ip=ip) for row in synthetic_flows() for ip in (PEER, ALIAS)]
    body = payload(flows=rows)
    body["analysis"]["c2_policy_version"] = "service-v1"
    return body


@pytest.mark.parametrize("adapter", ["controller", "worker"])
def test_adapters_score_one_numeric_peer_before_selection(worker, adapter):
    job = jobs.build_job(AnalysisJobCreate.model_validate(_body()))
    before = deepcopy(job["flow_records"])
    if adapter == "controller":
        rows = jobs.calculate(job)
        trace = job["c2_policy_trace"]
    else:
        result = worker(job)
        rows = result["candidates"]
        trace = result["c2_policy_trace"]
        retained, selection = admit_c2_result(job["analysis"], result, job["id"])
        assert admit_policy(job, result, retained, selection)["c2_policy_trace"] == trace
    assert job["flow_records"] == before
    assert [row["candidate_ip"] for row in rows] == [PEER]
    assert list(trace["peers"]) == [PEER]
    assert trace["scored_count"] == trace["selected_count"] == 1


def test_http_alias_job_completes_once_without_rewriting_saved_flows():
    repo = MemoryRepository()
    body = _body()
    with (
        closing(api(repo)) as fixture,
        closing(TestClient(fixture.app, raise_server_exceptions=False)) as client,
    ):
        response = client.post(JOBS, json=body)
        assert response.status_code == 201, response.text
        created = response.json()
        assert created["status"] == "COMPLETED" and created["candidate_count"] == 1
        replay = client.post(JOBS, json=body).json()
        assert replay["id"] == created["id"] and replay["status"] == "COMPLETED"
        saved = repo.get_job(created["id"])
        assert saved is not None
        assert list(saved["c2_policy_trace"]["peers"]) == [PEER]
        assert [row["destination_ip"] for row in saved["flow_records"]] == [
            row["destination_ip"] for row in body["flow_records"]
        ]
        fixture.app.state.wait_for_candidate_enrichment()


def test_alias_guidance_rescores_the_published_peer_but_keeps_the_flow_id():
    repo = MemoryRepository()
    with closing(api(repo)) as client:
        created = client.post(JOBS, json=_body()).json()
        job_id = created["id"]
        saved = repo.get_job(job_id)
        assert saved is not None
        first, alias = saved["flow_records"][:2]
        identifier = flow_id(job_id, alias)
        assert identifier != flow_id(job_id, first)
        repo.save_flow_label(
            {
                "id": "label",
                "job_id": job_id,
                "flow_id": identifier,
                "verdict": "C2",
                "created_at": created["created_at"],
            }
        )
        response = client.get(f"{JOBS}/{job_id}/flows/{identifier}/detection-guidance")
        client.app.state.wait_for_candidate_enrichment()
        assert response.status_code == 200, response.text
        guidance = response.json()
        assert guidance["flow_id"] == identifier and guidance["candidate_ip"] == ALIAS
        assert guidance["actual_publication"]["status"] == "C2"
        assert guidance["current_score"] == guidance["actual_publication"]["score"] > 0
        assert guidance["initially_detected"] is True


def test_legacy_unscored_alias_cannot_borrow_another_literal_score():
    body = _body()
    body["analysis"].pop("c2_policy_version")
    rows = body["flow_records"]
    body["flow_records"] = rows[::2] + [dict(rows[1], destination_port=443)]
    job = jobs.build_job(AnalysisJobCreate.model_validate(body))
    (winner,) = jobs.evaluate_candidates(job)
    assert winner.candidate_ip == PEER and winner.score > 0
    identifier = flow_id(job["id"], job["flow_records"][-1])
    guidance = build_detection_guidance(job, identifier)
    assert guidance["candidate_ip"] == ALIAS
    assert guidance["rescore_candidate_present"] is False
    assert guidance["current_score"] == 0 and not guidance["initially_detected"]


def _job(rows, **options):
    body = payload(flows=rows)
    body["internal_networks"].append("fd00::/8")
    body["analysis"].update(c2_policy_version="service-v1", **options)
    return jobs.build_job(AnalysisJobCreate.model_validate(body))


@pytest.mark.parametrize(("kind", "port"), [("TRUSTED_DNS", 53), ("TRUSTED_NTP", 123)])
def test_trusted_server_alias_is_effective_at_creation_in_both_adapters(worker, kind, port):
    rows = [
        dict(row, protocol="UDP", destination_ip=PEER, destination_port=port)
        for row in synthetic_flows()[:4]
    ]
    job = _job(rows)
    job["allowlist"] = [{"type": kind, "value": ALIAS, "description": "stored"}]
    (candidate,), result = both_paths(job, worker)
    assert "PUBLIC_DNS_NTP" in {a["kind"] for a in candidate["adjustments"]}
    assert job["c2_policy_trace"] == result["c2_policy_trace"]
    assert job["allowlist"][0]["value"] == ALIAS
    job["allowlist"][0]["expires_at"] = job["created_at"]
    (expired,), _ = both_paths(job, worker)
    assert "PUBLIC_DNS_NTP" not in {a["kind"] for a in expired["adjustments"]}


@pytest.mark.parametrize(
    ("option", "penalty"),
    [("public_dns_ntp_servers", "PUBLIC_DNS_NTP"), ("trusted_infrastructure_ips", "CDN_CLOUD")],
)
def test_saved_infrastructure_parameters_use_the_same_identity(worker, option, penalty):
    job = _job(
        [
            dict(row, protocol="UDP", destination_ip=PEER, destination_port=53)
            for row in synthetic_flows()[:4]
        ]
    )
    job["analysis"][option] = [ALIAS]
    (candidate,), _ = both_paths(job, worker)
    assert penalty in {a["kind"] for a in candidate["adjustments"]}
    assert job["analysis"][option] == [ALIAS]


def test_bad_stored_trusted_address_is_not_a_new_failure_or_a_match(worker):
    job = _job(
        [
            dict(row, protocol="UDP", destination_ip=ALIAS, destination_port=53)
            for row in synthetic_flows()[:4]
        ]
    )
    job["allowlist"] = [{"type": "TRUSTED_DNS", "value": "bad:entry", "description": "old"}]
    (candidate,), _ = both_paths(job, worker)
    assert "PUBLIC_DNS_NTP" not in {a["kind"] for a in candidate["adjustments"]}


@pytest.mark.parametrize(("kind", "value"), [("IP", ALIAS), ("CIDR", "2001:0DB8::/64")])
def test_numeric_target_and_explicit_exclusions_span_aliases(worker, kind, value):
    job = _job(_body()["flow_records"], target_ip=ALIAS)
    job["allowlist"] = [{"type": kind, "value": value, "description": "explicit"}]
    rows, result = both_paths(job, worker)
    assert not rows and result["c2_policy_trace"]["peers"] == {PEER: None}
    job["allowlist"][0]["enabled"] = False
    (winner,), _ = both_paths(job, worker)
    assert winner["candidate_ip"] == PEER
    common = next(x for x in winner["evidence"] if x["type"] == "COMMON_DESTINATION")
    assert common["metrics"]["connections"] == len(job["flow_records"])


def _wire(second, host, peer, *, inbound=False, protocol="UDP", port=443, **extra):
    return dict(
        timestamp=(START + timedelta(seconds=second)).isoformat(),
        sensor_id="s1",
        source_ip=peer if inbound else host,
        destination_ip=host if inbound else peer,
        source_port=port if inbound else 51000,
        destination_port=51000 if inbound else port,
        protocol=protocol,
        direction="INBOUND" if inbound else "OUTBOUND",
        **extra,
    )


def test_same_service_bulk_cannot_escape_penalties_using_peer_or_client_aliases(worker):
    rows = [
        _wire(
            t, "fd00::1", PEER, protocol="TCP", total_bytes=240, packet_count=3, payload_length=40
        )
        for t in range(0, 150, 30)
    ]
    (unpenalized,), _ = both_paths(_job(rows, minimum_candidate_score=40), worker)
    assert unpenalized["score"] >= 40
    bulk = _wire(15, "FD00::01", ALIAS, inbound=True, protocol="TCP", total_bytes=60_000_000)
    job = _job([*rows, bulk], minimum_candidate_score=40)
    original = deepcopy(job)
    stages = {}
    (winner,) = jobs.evaluate_candidates(job, observe=stages.__setitem__)
    assert job == original
    assert winner.hosts == ("fd00::1",) and winner.candidate_ip == PEER
    assert "HIGH_VOLUME" in {a.kind for a in winner.adjustments}
    assert winner.score == unpenalized["score"] - 30 < 40
    profile = stages["CONTEXT"].candidate_traffic_profiles()[PEER]
    assert profile["tcp_session_count"] == 1
    assert profile["max_tcp_session_bytes"] == sum(row["total_bytes"] for row in [*rows, bulk])
    selected, result = both_paths(job, worker)
    assert not selected and result["c2_policy_trace"]["peers"][PEER]["score"] == winner.score


@pytest.mark.parametrize("flag", ["syn", "fin", "rst"])
def test_alias_control_aggregates_are_suppressed_before_detector_grouping(worker, flag):
    rows = [
        _wire(
            1,
            f"fd00::{i}",
            peer,
            protocol="TCP",
            packet_count=4,
            tcp_flags={flag: 4},
            duration_seconds=1,
        )
        for i in range(1, 5)
        for peer in (PEER, ALIAS)
    ]
    job = _job(rows)
    selected, result = both_paths(job, worker)
    assert not selected and not result["c2_policy_trace"]["peers"]
    for version in (None, "legacy"):
        legacy = _job(rows)
        if version is None:
            legacy["analysis"].pop("c2_policy_version")
        else:
            legacy["analysis"]["c2_policy_version"] = version
        candidates, remote = both_paths(legacy, worker)
        assert {c["candidate_ip"] for c in candidates} == {PEER, ALIAS}
        assert "c2_policy_trace" not in remote


def _commands(job, worker):
    candidates, result = both_paths(job, worker)
    assert job["c2_policy_trace"] == result["c2_policy_trace"]
    return [
        item
        for candidate in candidates
        for item in candidate["evidence"]
        if item["type"] == "COMMAND_ATTACK_CORRELATION"
    ]


def test_command_qualification_precedes_scoring_and_sees_both_tcp_directions(worker):
    ack = dict(protocol="TCP", tcp_flags_observed=True, tcp_ack_count=1, tcp_ack_only_count=1)
    rows = []
    replies = []
    for i in range(1, 4):
        rows.append(_wire(60, f"fd00::{i}", PEER, inbound=True, **ack))
        replies.append(_wire(60, f"FD00::0{i}", ALIAS, **ack))
        rows.append(_wire(61, f"FD00::0{i}", "2001:db8::8"))
    assert not _commands(_job(rows), worker)
    (winner,) = _commands(_job(rows + replies), worker)
    assert winner["candidate_ip"] == PEER
    assert winner["metrics"]["affected_hosts"] == 3 and winner["metrics"]["effect_packets"] == 3
    baseline = _wire(59, "fd00::1", "2001:0DB8::08", packet_count=4)
    assert not _commands(_job([baseline, *rows, *replies]), worker)


def test_alias_command_overflow_falls_back_once_on_numeric_rows(worker):
    rows = []
    for i in range(1, 4):
        rows.append(_wire(60, f"fd00::{i}", ALIAS if i == 2 else PEER, inbound=True))
        rows.append(_wire(61, f"FD00::0{i}", "2001:DB8::8"))
    for i in range(8):
        rows.append(_wire(100, "fd00::1", ALIAS if i % 2 else PEER, inbound=True, port=5000 + i))
    job = _job(rows)
    (match,) = _commands(job, worker)
    assert match["candidate_ip"] == PEER and match["version"] != "2.0.0"
    assert "COMMAND_LEGACY_FALLBACK" in job["c2_policy_trace"]["warnings"]
    (enhanced,) = _commands(_job(rows[:-1]), worker)
    assert enhanced["version"] == "2.0.0" and enhanced["metrics"]["streams_examined"] == 8


def test_alias_host_does_not_supply_a_cohort_in_either_adapter(worker):
    rows = [
        row
        for host in ("fd00::1", "fd00:0::1", "FD00::0001")
        for row in (_wire(60, host, ALIAS, inbound=True), _wire(61, host, "2001:db8::8"))
    ]
    job = _job(rows)
    stages = {}
    jobs.evaluate_candidates(job, observe=stages.__setitem__)
    kinds = {e.type for e in stages["POST_DETECTOR_GATE"]}
    assert not kinds.intersection({"COMMAND_ATTACK_CORRELATION", "COMMON_DESTINATION"})
    assert not _commands(job, worker)


def test_one_peer_wins_across_services_in_either_order_before_the_limit(worker):
    rows = [
        _wire(
            i * 30,
            "fd00::1",
            ALIAS,
            protocol="TCP",
            payload_length=40,
            packet_count=3,
            total_bytes=240,
        )
        for i in range(6)
    ]
    rows.extend(_wire(15, f"fd00::{i}", PEER, port=80) for i in range(1, 4))
    reference = None
    for records in (rows, rows[::-1]):
        job = _job(records, max_candidates=1)
        (winner,), result = both_paths(job, worker)
        trace = result["c2_policy_trace"]
        assert winner["candidate_ip"] == PEER and trace["scored_count"] == 1
        assert trace == job["c2_policy_trace"]
        assert any(e["type"] == "PERIODIC_BEACON" for e in winner["evidence"])
        if reference is not None:
            assert result["candidates"] == reference
        reference = result["candidates"]
