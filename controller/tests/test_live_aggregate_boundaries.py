"""Unedited Go aggregates in test-built envelopes, through LIVE admission and freeze."""

import hashlib
import json
from contextlib import closing
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from test_c2_capture_completeness import finish_analysis
from test_durable_pipeline import AGENT_HEADERS, AGENT_TOKEN, job_payload, sensor
from test_live_delivery_http import CONTROL, JOBS, VERSION, WIRE

from c2hunter_controller import app as application
from c2hunter_controller.capture_limits import limit_flow_records
from c2hunter_controller.config import Settings
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from c2hunter_controller.schemas import FlowRecord
from c2hunter_controller.storage import MemoryFlowStore

BASE = datetime(2026, 7, 20, 10, 40, tzinfo=UTC)
SENSOR = "/api/v1/sensors/fixture"
FIXTURE = Path(__file__).parents[2] / "analysis/tests/fixtures/ddos-live-timestamp-boundaries.json"
GO = json.loads(FIXTURE.read_bytes())


class AggregateCapture:
    def __init__(self, repo, monkeypatch):
        self.repo = repo
        self.now = BASE
        self.monkeypatch = monkeypatch
        monkeypatch.setattr(application, "_now", lambda: self.now)
        self.queue = MemoryControllerQueue()
        self.flows = MemoryFlowStore()
        settings = Settings(
            environment="test",
            _env_file=None,
            inline_flow_records_enabled=False,
            flow_ingestion_grace_seconds=3,
        )
        self.app = application.create_app(settings, repo, flow_store=self.flows, queue=self.queue)
        self.client = TestClient(self.app)
        repo.upsert_sensor(
            {
                "sensor_id": "fixture",
                "internal_networks": ["10.0.0.0/8"],
                "config_version": 1,
                "capture_sources": [
                    {"interface": "eth0", "direction": "BIDIRECTIONAL", "enabled": True}
                ],
            }
        )
        repo.save_sensor_credential(
            {"sensor_id": "fixture", "token_hash": hashlib.sha256(AGENT_TOKEN.encode()).hexdigest()}
        )
        registered = self.client.post(
            "/api/v1/sensors/register",
            json={**sensor(), "sensor_id": "fixture"},
            headers=AGENT_HEADERS,
        )
        assert registered.status_code == 201

    def create(self, *, start=BASE, seconds=5, limit=None, legacy=False):
        self.end = BASE + timedelta(seconds=seconds)
        body = job_payload()
        body.update(
            mode="LIVE",
            start_time=start.isoformat(),
            end_time=self.end.isoformat(),
            sensor_ids=["fixture"],
            capture={"directions": ["INBOUND", "OUTBOUND"], "max_packets": limit},
        )
        created = self.client.post(JOBS, json=body)
        assert created.status_code == 201, created.text
        self.job = created.json()["id"]
        self.path = f"{JOBS}/{self.job}"
        self.origin = None
        if not legacy:
            offer = self.client.get(
                SENSOR + "/agent-config", headers={**AGENT_HEADERS, "X-C2Hunter-Delivery": VERSION}
            )
            assert offer.json()["capture_jobs"][0]["capture_id"] == self.job

    def control(self, kind, **fields):
        assert self.origin
        response = self.client.post(
            SENSOR + "/flow-batches",
            headers={**AGENT_HEADERS, CONTROL: kind},
            json={**self.origin, **fields},
        )
        assert response.status_code == 202, response.text

    def open(self, boot, started_at):
        self.origin = {
            "version": VERSION,
            "capture_id": self.job,
            "stream_epoch": str(UUID(int=boot)),
            "boot_id": str(UUID(int=boot + 10)),
        }
        self.control("open", interface="eth0", config_version=1, started_at=started_at)

    def close_stream(self, *, reason="END_TIME", at=None):
        self.control(
            "end",
            final_sequence=1,
            ended_at=at or self.end.isoformat(),
            stop_reason=reason,
            kernel_drops=0,
            queue_losses=0,
            spool_losses=0,
            pcap_drops=0,
        )

    def send(self, case):
        fixture = GO[case]
        payload = {"batch_id": fixture["batch_id"], "records": fixture["flows"]}
        headers = {**AGENT_HEADERS, "Content-Type": "application/json"}
        if self.origin:
            payload["delivery"] = {**self.origin, "sequence": 1}
            origin = json.dumps(payload["delivery"], separators=(",", ":")).encode()
            payload["batch_id"] = hashlib.sha256(
                b"c2hunter/flow-batch-custody-v1\0" + origin + b"\0" + fixture["batch_id"].encode()
            ).hexdigest()
        body = json.dumps(payload, separators=(",", ":")).encode()
        if self.origin:
            headers[WIRE] = hashlib.sha256(body).hexdigest()
        response = self.client.post(SENSOR + "/flow-batches", headers=headers, content=body)
        assert response.status_code == 202 and response.json()["accepted"], response.text

    def freeze(self):
        self.now = self.end
        assert self.app.state.process_due_live_jobs_once()
        self.now += timedelta(seconds=13)
        assert self.app.state.process_due_live_jobs_once()
        return self.repo.get_job(self.job)

    def finish(self, job_id):
        return finish_analysis(self.app, self.client, self.queue, job_id, self.monkeypatch)


@pytest.fixture(params=["memory", "sqlite"])
def capture(request, tmp_path, monkeypatch):
    repo = MemoryRepository() if request.param == "memory" else SQLiteRepository(tmp_path / "jobs")
    with closing(repo):
        session = AggregateCapture(repo, monkeypatch)
        with closing(session.client):
            yield session


def assert_capped(job):
    assert job["capture_limit"] == {
        "configured_max_packets": 3,
        "observed_packets": 4,
        "retained_packets": 3,
        "discarded_packets": 1,
    }
    assert job["packet_count"] == 3
    first, boundary = map(FlowRecord.model_validate, job["flow_records"])
    assert first == FlowRecord.model_validate(GO["micro_rollover"]["flows"][0])
    assert (boundary.packet_count, boundary.total_bytes) == (1, 60)
    assert boundary.ddos_packet_evidence is None
    assert not boundary.packet_evidence_complete and not boundary.packet_sizes
    assert boundary.transport_payload_packet_count is None
    assert boundary.payload_hash is None and boundary.last_payload_hash is None
    assert not boundary.tcp_flags


@pytest.mark.parametrize("late", [False, True], ids=["ordinary", "refresh"])
def test_reanalysis_of_packet_cap_across_two_boots(capture, late):
    capture.create(limit=3)
    capture.open(1, BASE.isoformat())
    capture.send("micro_rollover")
    capture.close_stream(reason="ERROR", at="2026-07-20T10:40:00.1Z")
    capture.open(2, "2026-07-20T10:40:00.2Z")
    capture.close_stream()
    if not late:
        capture.send("second_rollover")
    capture.freeze()
    capture.finish(capture.job)
    parent = deepcopy(capture.repo.get_job(capture.job))
    if late:
        assert parent["packet_count"] == 2
        capture.send("second_rollover")
        assert capture.client.get(capture.path).json()["late_delivery"]["refresh_available"]
    request = {"idempotency_key": "replay", "refresh_live_delivery": late}
    response = capture.client.post(capture.path + "/reanalyze", json=request)
    assert response.status_code == 201, response.text
    child = capture.repo.get_job(response.json()["id"])
    assert (child["dataset_id"] != parent["dataset_id"]) is late
    if not late:
        assert_capped(parent)
    assert_capped(child)
    assert capture.finish(child["id"])["packet_count"] == 3
    assert capture.repo.get_job(capture.job) == parent


@pytest.mark.parametrize("retained", [1, 2])
def test_partial_aggregate_never_claims_samples_even_if_some_would_fit(retained):
    record = dict(GO["second_rollover"]["flows"][0], packet_count=3)
    FlowRecord.model_validate(record)
    before = deepcopy(record)
    (trimmed,), _ = limit_flow_records([record], retained)
    assert trimmed.get("ddos_packet_evidence") is None
    assert FlowRecord.model_validate(trimmed).packet_count == retained
    assert record == before
    assert limit_flow_records([record], 3)[0] == [before]


def test_partial_aggregate_does_not_invent_an_out_of_range_average():
    row = dict(GO["micro"]["flows"][0], total_bytes=131072, average_packet_size=None)
    FlowRecord.model_validate(row)
    (trimmed,), _ = limit_flow_records([row], 1)
    assert trimmed["average_packet_size"] is None
    assert FlowRecord.model_validate(trimmed).total_bytes == 65536


@pytest.mark.parametrize("legacy", [True, False], ids=["legacy", "custody"])
@pytest.mark.parametrize("case", ["micro", "nano_short", "micro_rollover", "second_rollover"])
def test_go_flow_must_fit_the_inclusive_window(capture, case, legacy):
    start = BASE + timedelta(microseconds=1) if case == "micro_rollover" else BASE
    capture.create(start=start, seconds=1, legacy=legacy)
    if not legacy:
        capture.open(1, start.isoformat())
    capture.send(case)
    if not legacy:
        capture.close_stream()
    frozen = capture.freeze()
    contained = case == "micro"
    assert frozen["packet_count"] == (2 if contained else 0)
    if legacy:
        (coverage,) = frozen["capture_sensor_coverage"]
        assert coverage["legacy_overlap"] is not contained
    else:
        delivery = frozen["capture_delivery"]
        assert delivery["status"] == ("COMPLETE" if contained else "PARTIAL")
        (stream,) = delivery["sensors"][0]["streams"]
        assert stream["excluded_records"] == int(not contained)


@pytest.mark.parametrize(
    "opened,ended,expected",
    [
        ("2026-07-20T10:40:00.000000900Z", True, "PARTIAL"),
        ("2026-07-20T10:40:00.000000001+00:00", False, "PARTIAL"),
        ("2026-07-20T10:40:02Z", False, "PARTIAL"),
        ("2026-07-20T10:40:00.000000000Z", False, "UNCONFIRMED"),
        ("2026-07-20T10:39:59.999999999Z", True, "COMPLETE"),
    ],
)
def test_known_start_gap_precedes_missing_end(capture, opened, ended, expected):
    capture.create()
    capture.open(1, opened)
    if ended:
        capture.send("second_rollover")
        capture.close_stream()
    delivery = capture.freeze()["capture_delivery"]
    (stream,) = delivery["sensors"][0]["streams"]
    assert stream["started_at"] == opened
    assert stream["status"] == delivery["status"] == expected
