"""PCAP observations are selected by controller policy at admission, not upload time."""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any

import pytest
from c2hunter_analysis.pcap import parse_pcap
from fastapi.testclient import TestClient
from test_analysis_history_pcap_api import _pcap

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.pcap_preparation_worker import PcapPreparationWorker
from c2hunter_controller.repositories import MemoryRepository

_VERSION = "c2-observation-v1"
_ROUTE = "/api/v1/pcap-analysis-jobs"
_HEADERS = {"content-type": "application/vnd.tcpdump.pcap"}


def _client(repo: MemoryRepository, enabled: bool) -> TestClient:
    return TestClient(
        create_app(Settings(environment="test", c2_observations_enabled=enabled), repo)
    )


def _check_pin(job: dict[str, Any], active: bool) -> None:
    if active:
        assert job["c2_observation_version"] == _VERSION
    else:
        assert "c2_observation_version" not in job


def _check_private(job: dict[str, Any]) -> None:
    assert "c2_observation_version" not in job
    assert "expected_c2_observations" not in job
    assert "flow_records" not in job


def _check_dataset(job: dict[str, Any], active: bool) -> None:
    _check_pin(job, active)
    records = job["flow_records"]
    assert len(records) == 18
    if not active:
        assert all("c2_observation" not in record for record in records)
        assert "expected_c2_observations" not in job
        assert "c2_observations" not in job
        return
    assert all(json.loads(record["c2_observation"])["kind"] == "PACKET" for record in records)
    expected = job["expected_c2_observations"]
    assert expected["version"] == _VERSION
    assert expected["rows"] == expected["packet"] == expected["complete"] == 18
    assert expected["payload_packets"] == expected["opaque"] == expected["bursts"] == 18
    assert expected["legacy"] == 0


@pytest.mark.parametrize(
    ("module", "enabled"),
    [("c2", True), ("c2", False), ("network_anomaly", True), ("ddos_attack", True)],
)
def test_staged_observation_pin_survives_replay_upload_and_preparation(
    module: str, enabled: bool
) -> None:
    active = enabled and module == "c2"
    repo = MemoryRepository()
    request = {
        "name": "staged observations",
        "filename": "synthetic.pcap",
        "idempotency_key": "staged-observation-key",
        "analysis_module": module,
        "internal_networks": ["10.0.0.0/8"],
        "analysis": {"module": module, **({"target_ip": "10.0.0.1"} if module == "c2" else {})},
    }
    created = _client(repo, enabled).post(f"{_ROUTE}/initiate", json=request)
    assert created.status_code == 201
    job_id = created.json()["id"]
    pending = repo.get_job(job_id)
    assert pending is not None
    _check_pin(pending, active)
    _check_private(created.json())
    assert "expected_c2_observations" not in pending
    other = _client(repo, not enabled)
    replay = other.post(f"{_ROUTE}/initiate", json=request)
    assert replay.status_code == 201 and replay.json()["id"] == job_id
    _check_private(replay.json())
    uploaded = other.put(f"{_ROUTE}/{job_id}/capture", content=_pcap(), headers=_HEADERS)
    assert uploaded.status_code == 202
    _check_private(uploaded.json())
    prepared: list[dict[str, Any]] = []
    worker = PcapPreparationWorker(repo, enqueue=prepared.append, lease_seconds=30, max_packets=100)
    assert worker.run_once()
    stored = repo.get_job(job_id)
    assert stored is not None and stored["status"] == "ANALYZING"
    _check_dataset(stored, active)
    assert len(prepared) == 1
    _check_dataset(prepared[0], active)
    detail = other.get(f"/api/v1/analysis-jobs/{job_id}")
    assert detail.status_code == 200
    _check_private(detail.json())
    assert "c2_observations" not in detail.json()


def test_staged_parser_accepts_only_exact_saved_c2_pin() -> None:
    from c2hunter_controller.analysis_job_upload import observation_options

    pin = {"c2_observation_version": _VERSION}
    assert observation_options("c2", {}) == {}
    assert observation_options("c2", {"c2_observation_version": "other"}) == {}
    assert observation_options("network_anomaly", pin) == {}
    assert observation_options("ddos_attack", pin) == {}
    parsed = parse_pcap(
        _pcap(),
        sensor_id="offline",
        internal_networks=["10.0.0.0/8"],
        retain_packet_bytes=False,
        **observation_options("c2", pin),
    )
    assert all(json.loads(row["c2_observation"])["kind"] == "PACKET" for row in parsed.records)


def test_legacy_preparation_without_explicit_analysis_module_remains_unobserved() -> None:
    job: dict[str, Any] = {
        "name": "legacy preparation",
        "idempotency_key": "legacy-capture",
        "internal_networks": ["10.0.0.0/8"],
        "capture": {},
        "analysis": {},
        "source": {},
    }
    capture = _pcap()
    parsed = parse_pcap(
        capture,
        sensor_id="offline",
        internal_networks=job["internal_networks"],
        retain_packet_bytes=False,
    )
    prepared: list[dict[str, Any]] = []
    worker = PcapPreparationWorker(
        MemoryRepository(), enqueue=prepared.append, lease_seconds=30, max_packets=100
    )
    worker._apply_parsed_capture(
        job, parsed, digest=hashlib.sha256(capture).hexdigest(), sensor_id="offline"
    )
    _check_dataset(job, False)


def test_one_shot_parser_uses_admitted_pin_not_current_setting() -> None:
    from c2hunter_controller.analysis_job_binary import _parse

    parsed = asyncio.run(
        _parse(
            parse_pcap,
            _pcap(),
            "offline",
            ["10.0.0.0/8"],
            Settings(environment="test"),
            "c2",
            {"c2_observation_version": _VERSION},
        )
    )
    assert all(json.loads(row["c2_observation"])["kind"] == "PACKET" for row in parsed.records)


@pytest.mark.parametrize(
    ("module", "enabled"),
    [("c2", True), ("c2", False), ("network_anomaly", True), ("ddos_attack", True)],
)
def test_one_shot_observation_pin_and_summary_survive_replay(module: str, enabled: bool) -> None:
    active = enabled and module == "c2"
    repo = MemoryRepository()
    params = {
        "name": "one shot observations",
        "filename": "synthetic.pcap",
        "idempotency_key": "one-shot-observation-key",
        "analysis_module": module,
    }
    if module == "c2":
        params["target_ip"] = "10.0.0.1"
    created = _client(repo, enabled).post(_ROUTE, params=params, content=_pcap(), headers=_HEADERS)
    assert created.status_code == 201
    assert created.json()["status"] == "COMPLETED"
    _check_private(created.json())
    job_id = created.json()["id"]
    stored = repo.get_job(job_id)
    assert stored is not None
    _check_dataset(stored, active)
    other = _client(repo, not enabled)
    replay = other.post(_ROUTE, params=params, content=_pcap(), headers=_HEADERS)
    assert replay.status_code == 201 and replay.json()["id"] == job_id
    _check_private(replay.json())
    assert repo.get_job(job_id) == stored
    detail = other.get(f"/api/v1/analysis-jobs/{job_id}")
    assert detail.status_code == 200
    _check_private(detail.json())
    if active:
        assert detail.json()["c2_observations"] == stored["expected_c2_observations"]
    else:
        assert "c2_observations" not in detail.json()
