"""Cross-adapter policy selection, expiry clock and saved result boundaries."""

from copy import deepcopy
from datetime import timedelta
from pathlib import Path

import pytest
from test_https_beacon_pipeline import PEER, START, both_paths, request

from c2hunter_controller import jobs


@pytest.fixture
def worker(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "sensor/worker/src"))
    from c2hunter_worker.analysis import execute_analysis

    return execute_analysis


def policy_job(**options):
    job = request(c2_policy_version="service-v1", **options)
    job.update(created_at="2001-01-01T09:00:00+09:00", allowlist=[])
    return job


@pytest.mark.parametrize("version", ["service-v2", None, True, 1, {}, " service-v1"])
@pytest.mark.parametrize("adapter", ["inline", "worker"])
def test_invalid_policy_marker_does_not_fall_back_to_legacy(worker, version, adapter):
    job = policy_job()
    job["analysis"]["c2_policy_version"] = version
    with pytest.raises(ValueError, match="policy"):
        (worker if adapter == "worker" else jobs.calculate)(job)
    assert "candidate_selection" not in job


@pytest.mark.parametrize("clock", [None, "", "2025-01-01", "bad", False, "0001-01-01T00:00+10:00"])
@pytest.mark.parametrize("adapter", ["inline", "worker"])
def test_service_mode_does_not_guess_the_saved_time(worker, clock, adapter):
    job = policy_job()
    job["created_at"] = clock
    with pytest.raises(ValueError, match="policy"):
        (worker if adapter == "worker" else jobs.calculate)(job)
    assert "candidate_selection" not in job


@pytest.mark.parametrize("expires,active", [("00:00:00Z", False), ("00:00:00.000001Z", True)])
def test_policy_is_evaluated_at_creation_not_execution(worker, expires, active):
    job = policy_job()
    job["allowlist"] = [
        {
            "type": kind,
            "value": PEER,
            "description": "frozen",
            "expires_at": "2001-01-01T" + expires,
        }
        for kind in ("IP", "TRUSTED_DNS", "TRUSTED_NTP")
    ]
    original = deepcopy(job)
    observed = {}
    inline = jobs.evaluate_candidates(job, job["allowlist"], observe=observed.__setitem__)
    assert bool(inline) is not active
    for key in ("trusted_dns_servers", "trusted_ntp_servers"):
        assert observed["CONTEXT"].parameters[key] == ([PEER] if active else [])
    assert job == original
    rows, remote = both_paths(job, worker)
    assert bool(rows) is not active
    assert remote["candidate_selection"]["selected_count"] == len(rows)
    assert all(job[key] == value for key, value in original.items())


@pytest.mark.parametrize("port", [80, 443])
def test_real_service_penalty_matches_its_originating_rows(worker, port):
    job = policy_job(minimum_candidate_score=40)
    bulk = dict(job["flow_records"][0], destination_port=port, total_bytes=60_000_000)
    job["flow_records"].append(bulk)
    legacy = deepcopy(job)
    del legacy["analysis"]["c2_policy_version"]
    assert both_paths(legacy, worker)[0] == []
    rows, remote = both_paths(job, worker)
    assert bool(rows) is (port == 80)
    assert "SERVICE_POLICY_APPLIED" in remote["c2_policy_trace"]["warnings"]
    assert "_c2_policy_warnings" not in job["analysis"]


def test_saved_policy_is_not_silently_replaced_at_inline_publication():
    job = policy_job()
    job["allowlist"] = [{"type": "IP", "value": PEER, "description": "snapshot"}]
    with pytest.raises(ValueError, match="allowlist"):
        jobs.calculate(job, [])
    assert "candidate_selection" not in job
    assert jobs.calculate(job) == []


@pytest.mark.parametrize("reverse", [False, True])
def test_one_signature_on_two_services_keeps_the_unrelated_match(worker, reverse):
    job = policy_job(times=(0,))
    first = dict(job["flow_records"][0], payload_hash="1" * 64)
    other = dict(first, destination_port=80, domain="a.permitted.test")
    job["flow_records"] = [first, other] if not reverse else [other, first]
    job["payload_signatures"] = [
        {"id": "sig", "enabled": True, "payload_hash": first["payload_hash"]}
    ]
    job["allowlist"] = [
        {"type": "DOMAIN_SUFFIX", "value": ".PerMitted.Test.", "description": "one service"}
    ]
    rows, _ = both_paths(job, worker)
    assert len(rows) == 1 and rows[0]["score"] == 80
    metrics = rows[0]["evidence"][0]["metrics"]
    assert metrics["matched_flow_count"] == 1
    assert [item["service_port"] for item in metrics["comparisons"]] == [443]


def test_common_service_survives_an_unrelated_domain_exception(worker):
    job = policy_job(times=(0,))
    row = job["flow_records"][0]
    rows = [dict(row, source_ip=f"10.0.0.{i}") for i in range(1, 4)]
    job["flow_records"] = rows + [dict(row, destination_port=80, domain="trusted.test")]
    job["allowlist"] = [{"type": "DOMAIN_SUFFIX", "value": "trusted.test", "description": "one"}]
    actual, _ = both_paths(job, worker)
    assert len(actual) == 1
    common = next(item for item in actual[0]["evidence"] if item["type"] == "COMMON_DESTINATION")
    assert common["metrics"]["service_ports"] == (443,)
    assert common["metrics"]["connections"] == 3


@pytest.mark.parametrize("window,expected", [(2, []), (3, [443])])
def test_allowed_first_command_service_cannot_consume_another_services_slot(
    worker, window, expected
):
    job = policy_job(command_correlation_window_seconds=window)
    job["allowlist"] = [{"type": "DOMAIN_SUFFIX", "value": "allowed.test", "description": "one"}]
    records = []
    for second, port, packets in ((0, 80, 20), (60, 443, 2)):
        for i in (1, 2, 3):
            host = f"10.0.0.{i}"
            when = START + timedelta(seconds=second)
            records.append(
                dict(
                    sensor_id="s1",
                    timestamp=when.isoformat(),
                    direction="INBOUND",
                    protocol="UDP",
                    source_ip=PEER,
                    source_port=port,
                    destination_ip=host,
                    destination_port=50000,
                    domain="allowed.test" if port == 80 else None,
                )
            )
            records.append(
                dict(
                    sensor_id="s1",
                    timestamp=(when + timedelta(seconds=3)).isoformat(),
                    direction="OUTBOUND",
                    protocol="UDP",
                    source_ip=host,
                    source_port=50000,
                    destination_ip="198.51.100.20",
                    destination_port=80,
                    packet_count=packets,
                )
            )
    job["flow_records"] = records
    rows, _ = both_paths(job, worker)
    correlated = [
        item["metrics"]["service_port"]
        for row in rows
        for item in row["evidence"]
        if item["type"] == "COMMAND_ATTACK_CORRELATION"
    ]
    assert correlated == expected
