"""Sensor-authenticated LIVE custody through the actual API, dispatch and worker."""

import hashlib
import json
from contextlib import closing
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from test_c2_capture_completeness import finish_analysis
from test_capture_delivery_store import private_rows
from test_clickhouse_delivery import MeteredResponse, frame, truncated_insert_reply
from test_durable_pipeline import AGENT_HEADERS, flow, job_payload, register_sensor

from c2hunter_controller import app as application
from c2hunter_controller.config import Settings
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from c2hunter_controller.storage import ClickHouseFlowStore, MemoryFlowStore

VERSION = "flow-batch-custody-v1"
CONFIG = "/api/v1/sensors/s1/agent-config"
BATCH = "/api/v1/sensors/s1/flow-batches"
JOBS = "/api/v1/analysis-jobs"
WIRE = "X-C2Hunter-Flow-Wire-SHA256"
CONTROL = "X-C2Hunter-Flow-Control"
START = datetime(2026, 12, 18, 7, tzinfo=UTC)
END = START + timedelta(seconds=10)


class Session:
    def __init__(self, repo, monkeypatch):
        self.repo = repo
        self.now = START
        monkeypatch.setattr(application, "_now", lambda: self.now)
        self.queue = MemoryControllerQueue()
        self.flows = MemoryFlowStore()
        settings = Settings(
            environment="test",
            _env_file=None,
            inline_flow_records_enabled=False,
            flow_ingestion_grace_seconds=3,
        )
        self.app = application.create_app(settings, repo, queue=self.queue, flow_store=self.flows)
        self.client = TestClient(self.app)
        register_sensor(self.client)
        self.configure("eth0")
        self.job = self.create()
        self.origin = {
            "version": VERSION,
            "capture_id": self.job,
            "boot_id": str(uuid4()),
            "stream_epoch": str(uuid4()),
        }

    def configure(self, *interfaces):
        sensor = self.repo.get_sensor("s1")
        sensor.update(
            config_version=sensor.get("config_version", 0) + 1,
            internal_networks=["10.0.0.0/8"],
            capture_sources=[
                {"interface": i, "enabled": True, "direction": "BIDIRECTIONAL"} for i in interfaces
            ],
        )
        self.repo.upsert_sensor(sensor)
        self.version = sensor["config_version"]

    def create(self, **updates):
        body = job_payload()
        body.update(mode="LIVE", start_time=START.isoformat(), end_time=END.isoformat())
        body.update(updates)
        res = self.client.post(JOBS, json=body)
        assert res.status_code == 201, res.text
        return res.json()["id"]

    def negotiate(self):
        response = self.client.get(
            CONFIG, headers={**AGENT_HEADERS, "X-C2Hunter-Delivery": VERSION}
        )
        assert response.status_code == 200, response.text
        return response.json()["capture_jobs"]

    def control(self, kind, **values):
        return self.client.post(
            BATCH, headers={**AGENT_HEADERS, CONTROL: kind}, json={**self.origin, **values}
        )

    def open(self, **changes):
        values = dict(interface="eth0", config_version=self.version, started_at=START.isoformat())
        return self.control("open", **{**values, **changes})

    def end(self, sequence, **changes):
        values = dict(
            final_sequence=sequence,
            ended_at=END.isoformat(),
            stop_reason="END_TIME",
            kernel_drops=0,
            pcap_drops=0,
            queue_losses=0,
            spool_losses=0,
        )
        return self.control("end", **{**values, **changes})

    def body(self, sequence, **record):
        row = {**flow(), "timestamp": (START + timedelta(seconds=sequence)).isoformat(), **record}
        return json.dumps(
            {
                "batch_id": f"{sequence:064x}",
                "records": [row],
                "delivery": {**self.origin, "sequence": sequence},
            }
        ).encode()

    def send(self, raw, **headers):
        return self.client.post(
            BATCH,
            content=raw,
            headers={
                **AGENT_HEADERS,
                "Content-Type": "application/json",
                WIRE: hashlib.sha256(raw).hexdigest(),
                **headers,
            },
        )

    def due(self, seconds):
        self.now = END + timedelta(seconds=seconds)
        return self.app.state.process_due_live_jobs_once()


@pytest.fixture(params=["memory", "sqlite"])
def live(request, tmp_path, monkeypatch):
    repo = MemoryRepository() if request.param == "memory" else SQLiteRepository(tmp_path / "jobs")
    with closing(repo):
        session = Session(repo, monkeypatch)
        with closing(session.client):
            yield session


def test_custody_requires_negotiation_and_exact_ack(live):
    assert live.client.get(CONFIG, headers={"X-C2Hunter-Delivery": VERSION}).status_code == 401
    (legacy,) = live.client.get(CONFIG, headers=AGENT_HEADERS).json()["capture_jobs"]
    assert "capture_id" not in legacy
    assert live.open().status_code == 409
    assert live.negotiate() == [{**legacy, "delivery_version": VERSION, "capture_id": live.job}]
    assert live.negotiate()[0]["capture_id"] == live.job
    raw = live.body(1)
    assert live.send(raw).status_code == 409
    assert live.open().json() == {
        "accepted": True,
        "stream_epoch": live.origin["stream_epoch"],
        "control": "open",
    }
    assert live.send(raw, **{WIRE: "0" * 64}).status_code == 422
    for duplicate in (False, True):
        res = live.send(raw)
        assert res.status_code == 202, res.text
        assert res.json() == {
            "accepted": not duplicate,
            "duplicate": duplicate,
            "record_count": 1,
            "batch_id": f"{1:064x}",
            "custody": {"version": VERSION, "wire_sha256": hashlib.sha256(raw).hexdigest()},
        }
    assert live.flows.snapshot(["s1"], START, END).records == ()
    assert live.send(raw + b" ").status_code == 409
    assert live.flows.record_count == 1


def test_interrupted_insert_is_pending_until_verified_retry(live, monkeypatch):
    live.negotiate()
    assert live.open().status_code == 202
    raw = live.body(1)
    store = ClickHouseFlowStore("http://localhost:8123")
    store._initialized = True
    inserts = []

    def reply(query, data=b""):
        if query.startswith("INSERT INTO flow_records"):
            inserts.append(json.loads(data))
            return truncated_insert_reply()
        assert query.startswith("SELECT DISTINCT record_index")
        return MeteredResponse(frame(0, inserts[0]["data"]) if inserts else b"")

    def slots():
        rows = private_rows(live.repo, live.job)
        return [v["state"] for k, v in rows.items() if k.startswith("slot/")]

    monkeypatch.setattr(store, "_delivery_response", reply)
    monkeypatch.setattr(live.flows, "put_delivery", store.put_delivery)
    monkeypatch.setattr(live.flows, "read_delivery", store.read_delivery)
    with closing(TestClient(live.app, raise_server_exceptions=False)) as client:
        monkeypatch.setattr(live, "client", client)
        pending = live.send(raw)
        assert len(inserts) == 1 and slots() == ["RESERVED"]
        assert pending.status_code == 503
        assert pending.json()["error"]["code"] == "DELIVERY_PENDING"
        assert "custody" not in pending.json()
        retry = live.send(raw)
        assert retry.status_code == 202 and retry.json()["accepted"]
        assert retry.json()["custody"]["wire_sha256"] == hashlib.sha256(raw).hexdigest()
        assert live.send(raw).json()["duplicate"]
        assert slots() == ["VERIFIED"] and len(inserts) == 1


def test_end_is_a_declaration_not_a_delivery_ack(live):
    live.negotiate()
    assert live.open(started_at="2026-12-18").status_code == 422
    assert live.open().status_code == 202
    assert live.end(1, kernel_drops=False).status_code == 422
    assert live.end(1, spool_losses=-1).status_code == 422
    assert live.end(1, ended_at="yesterday").status_code == 422
    assert live.end(True).status_code == 422
    assert live.end(1, extra="unsupported").status_code == 422
    assert live.end(1, ended_at=(START - timedelta(seconds=1)).isoformat()).status_code == 409
    for _ in range(2):
        response = live.end(1)
        assert response.status_code == 202, response.text
        assert response.json() == {
            "accepted": True,
            "stream_epoch": live.origin["stream_epoch"],
            "control": "end",
        }
    assert live.queue.jobs == []
    assert live.end(1, kernel_drops=8).status_code == 409
    assert live.send(live.body(2)).status_code == 409
    assert live.send(live.body(1)).status_code == 202
    assert live.flows.record_count == 1


def test_control_and_exact_batch_fail_closed_before_custody(live, monkeypatch):
    from c2hunter_controller import capture_ingress

    live.negotiate()
    assert live.client.post(BATCH, headers={CONTROL: "open"}, content=b"{}").status_code == 401
    headers = {**AGENT_HEADERS, CONTROL: "open"}
    assert live.client.post(BATCH, headers=headers, content=b" " * 4097).status_code == 413
    assert live.client.post(BATCH, headers=headers, content=b'{"x":0,"x":0}').status_code == 422
    assert live.open().status_code == 202
    raw = live.body(1)
    assert live.client.post(BATCH, headers=AGENT_HEADERS, content=raw).status_code == 422
    assert live.send(raw, **{CONTROL: "end"}).status_code == 422
    assert live.send(live.body(1, sensor_id="s2")).status_code == 422
    monkeypatch.setattr(capture_ingress, "MAX_WIRE_BYTES", len(raw) - 1)
    assert live.send(raw).status_code == 413
    assert live.flows.record_count == 0


def test_duplicate_sensor_membership_rejected_before_new_job(live):
    body = job_payload()
    body.update(sensor_ids=["s1", "s1"], mode="LIVE", idempotency_key="dup")
    response = live.client.post(JOBS, json=body)
    assert response.status_code == 422 and "sensor_ids must be unique" in response.text
    assert [x["id"] for x in live.repo.list_active_live_jobs()] == [live.job]


def preview(live):
    from c2hunter_controller.capture_snapshot import select_capture

    return select_capture(live.repo, live.repo.get_job(live.job), live.flows)


def test_exact_range_restores_records_without_another_jobs_identical_flow(live):
    other = live.create(idempotency_key="other")
    assert len(live.negotiate()) == 2
    assert live.open().status_code == 202
    assert live.send(live.body(2)).status_code == 202
    assert live.send(live.body(1)).status_code == 202
    assert live.end(2).status_code == 202
    live.origin.update(capture_id=other, stream_epoch=str(uuid4()))
    assert live.open().status_code == 202
    assert live.send(live.body(1)).status_code == 202
    assert live.due(0)
    view = preview(live)
    assert view.delivery["status"] == "COMPLETE"
    assert view.delivery["revision"] == view.revision
    assert view.delivery["dataset_id"] == view.snapshot.dataset_id
    assert view.delivery["sensors"][0]["verified_records"] == 2
    assert len(view.snapshot.records) == 2
    assert [datetime.fromisoformat(r["timestamp"]).second for r in view.snapshot.records] == [1, 2]
    assert live.flows.record_count == 3


@pytest.mark.parametrize("fault", ["kernel_drops", "pcap_drops", "queue_losses", "spool_losses"])
def test_loss_is_not_an_empty_success(live, fault):
    live.negotiate()
    assert live.open().status_code == 202
    assert live.end(0, **{fault: 2}).status_code == 202
    assert live.due(0)
    view = preview(live)
    assert view.delivery["status"] == "PARTIAL"
    (sensor,) = view.delivery["sensors"]
    assert sensor["streams"][0][fault] == 2
    assert sensor["streams"][0]["boot_id"] == live.origin["boot_id"]
    assert sensor["streams"][0]["missing_sequences"] == 0
    assert sensor["verified_records"] == 0 and view.snapshot.records == ()


def test_unregistered_interface_and_missing_receipt_are_unknown_not_zero(live):
    live.configure("eth0", "eth1")
    live.negotiate()
    assert live.open().status_code == 202
    assert live.due(0)
    (sensor,) = preview(live).delivery["sensors"]
    assert sensor["missing_interfaces"] == ["eth1"]
    assert sensor["status"] == "UNCONFIRMED"
    assert sensor["streams"][0]["missing_sequences"] is None
    assert sensor["streams"][0]["kernel_drops"] is None


def test_new_boot_cannot_mask_old_epoch_gap(live):
    live.negotiate()
    assert live.open().status_code == 202
    assert live.end(2).status_code == 202
    assert live.send(live.body(2)).status_code == 202
    live.origin.update(boot_id=str(uuid4()), stream_epoch=str(uuid4()))
    assert live.open().status_code == 202
    assert live.send(live.body(1)).status_code == 202
    assert live.end(1).status_code == 202
    assert live.due(0)
    view = preview(live)
    assert view.delivery["status"] == "PARTIAL"
    (sensor,) = view.delivery["sensors"]
    assert sorted(row["missing_sequences"] for row in sensor["streams"]) == [0, 1]
    assert sensor["verified_records"] == 2
    assert len(view.snapshot.records) == 2


def test_legacy_flow_straddling_each_edge_is_not_an_exact_window_count(live):
    for number, offset in enumerate([-2, 2, 8]):
        record = {
            **flow(),
            "timestamp": (START + timedelta(seconds=offset)).isoformat(),
            "duration_seconds": 4,
            "packet_count": 4,
        }
        assert (
            live.client.post(
                BATCH, headers=AGENT_HEADERS, json={"batch_id": str(number), "records": [record]}
            ).status_code
            == 202
        )
    assert live.due(0)
    view = preview(live)
    assert [r["packet_count"] for r in view.snapshot.records] == [4]
    assert view.delivery["status"] == "UNCONFIRMED"
    assert view.delivery["sensors"][0]["legacy_overlap"] is True


def test_missing_middle_gets_only_one_bounded_extension(live):
    live.negotiate()
    assert live.open().status_code == 202
    assert live.send(live.body(2)).status_code == 202
    assert live.end(2).status_code == 202
    assert live.due(0)
    assert not live.due(3)
    assert not live.due(12)
    assert not live.queue.jobs
    assert live.due(13)
    frozen = live.repo.get_job(live.job)
    assert frozen["capture_delivery"]["status"] == "PARTIAL"
    assert frozen["capture_delivery"]["timed_out"] is True
    assert frozen["capture_incomplete"] is True
    assert frozen["flow_count"] == 1
    assert not live.due(20)
    assert len(live.queue.jobs) == 1


def test_delivery_after_old_grace_can_close_gap_before_deadline(live, monkeypatch):
    live.negotiate()
    assert live.open().status_code == 202
    assert live.end(1).status_code == 202
    assert live.due(0)
    assert not live.due(4)
    assert live.send(live.body(1)).status_code == 202
    assert live.due(5)
    saved = live.repo.get_job(live.job)
    assert saved["capture_delivery"]["status"] == "COMPLETE"
    assert not saved.get("capture_incomplete") and saved["flow_count"] == 1
    assert saved["capture_delivery"]["sensors"][0]["streams"][0]["declared_range_verified"]
    assert not live.send(live.body(1)).json()["accepted"]
    assert live.repo.get_job(live.job) == saved
    finished = finish_analysis(live.app, live.client, live.queue, live.job, monkeypatch)
    assert finished["capture_delivery"] == saved["capture_delivery"]


def test_verified_storage_loss_never_publishes_success(live, monkeypatch):
    live.negotiate()
    assert live.open().status_code == 202
    assert live.send(live.body(1)).status_code == 202
    assert live.end(1).status_code == 202
    assert live.due(0)
    monkeypatch.setattr(live.flows, "read_delivery", lambda ref: None)
    assert live.due(13)
    saved = live.repo.get_job(live.job)
    assert saved["capture_delivery"]["status"] == "PARTIAL"
    assert saved["capture_delivery"]["sensors"][0]["streams"][0]["unavailable_records"] == 1
    assert saved["flow_count"] == 0 and saved["capture_incomplete"]


def test_only_requested_refresh_uses_verified_late_delivery(live, monkeypatch):
    live.negotiate()
    assert live.open().status_code == 202
    assert live.end(2).status_code == 202
    assert live.send(live.body(2)).status_code == 202
    assert live.due(0) and live.due(13)
    finished = finish_analysis(live.app, live.client, live.queue, live.job, monkeypatch)
    original = deepcopy(live.repo.get_job(live.job))
    path = f"{JOBS}/{live.job}/reanalyze"
    refresh = {"idempotency_key": "refreshed", "refresh_live_delivery": True}
    assert live.client.post(path, json=refresh).status_code == 409
    assert not finished["late_delivery"]["refresh_available"]
    assert live.send(live.body(1)).json()["accepted"]
    assert live.send(live.body(1)).json()["duplicate"]
    assert live.repo.get_job(live.job) == original
    public = live.client.get(f"{JOBS}/{live.job}").json()
    assert public["late_delivery"] == {"refresh_available": True, "verified_records": 1}
    assert public["capture_delivery"] == finished["capture_delivery"]
    standard = live.client.post(path, json={"idempotency_key": "standard"}).json()
    assert standard["dataset_id"] == original["dataset_id"] and standard["flow_count"] == 1
    assert standard["capture_delivery"] == original["capture_delivery"]
    child = live.client.post(path, json=refresh)
    assert child.status_code == 201, child.text
    saved = live.repo.get_job(child.json()["id"])
    assert saved["dataset_id"] != original["dataset_id"]
    assert saved["capture_delivery"]["dataset_id"] == saved["dataset_id"]
    assert saved["flow_count"] == 2 and saved["capture_delivery"]["status"] == "COMPLETE"
    assert not saved.get("capture_incomplete")
    assert live.client.post(path, json=refresh).json()["id"] == saved["id"]
    assert live.client.post(path, json={"idempotency_key": "refreshed"}).status_code == 409
    assert live.repo.get_job(live.job) == original


def test_refresh_request_never_silently_replays_legacy_intent(live):
    path = f"{JOBS}/{live.job}/reanalyze"
    res = live.client.post(path, json={"idempotency_key": "f", "refresh_live_delivery": True})
    assert res.status_code == 409 and res.json()["error"]["code"] == "LIVE_REFRESH_UNAVAILABLE"
    assert not live.queue.jobs


def test_seal_rejects_pending_writer_and_keeps_recoverable_slot(live, monkeypatch):
    from c2hunter_controller.capture_snapshot import drain_due

    live.negotiate()
    assert live.open().status_code == 202
    assert live.end(1).status_code == 202
    assert live.due(0)
    job = live.repo.get_job(live.job)
    read = live.flows.read_delivery

    def intervene(ref):
        data = read(ref)
        assert not drain_due(live.repo, job, END + timedelta(seconds=12), 3)
        assert drain_due(live.repo, job, END + timedelta(seconds=13), 3)
        return data

    with monkeypatch.context() as changes:
        changes.setattr(live.flows, "read_delivery", intervene)
        assert live.send(live.body(1)).status_code == 409
    view = preview(live)
    assert view.delivery["status"] == "PARTIAL"
    assert view.delivery["sensors"][0]["streams"][0]["reserved_slots"] == 1
    assert view.snapshot.records == ()


def test_cancellation_between_selection_and_publication_wins(live, monkeypatch):
    from c2hunter_controller import analysis_dispatch

    live.negotiate()
    assert live.open().status_code == 202
    assert live.end(0).status_code == 202
    assert live.due(0)
    select = analysis_dispatch.select_capture
    cancelled = []

    def cancel_after_selection(*args, **kwargs):
        selected = select(*args, **kwargs)
        job = live.repo.get_job(live.job)
        job["status"] = "CANCELLED"
        assert live.repo.transition_job_terminal(job)
        cancelled.append(live.repo.get_job(live.job))
        return selected

    monkeypatch.setattr(analysis_dispatch, "select_capture", cancel_after_selection)
    live.due(3)
    assert cancelled == [live.repo.get_job(live.job)]
    assert not live.queue.jobs


def test_deadline_cannot_overwrite_concurrent_cancellation(live, monkeypatch):
    read = live.repo.get_job
    cancelled = []

    def read_before_cancel(job_id):
        job = read(job_id)
        if not cancelled:
            assert live.repo.transition_job_terminal({**job, "status": "CANCELLED"})
            cancelled.append(read(job_id))
        return job

    monkeypatch.setattr(live.repo, "get_job", read_before_cancel)
    live.due(0)
    assert cancelled == [read(live.job)]
    assert not live.queue.jobs


def test_cancel_during_flow_readback_does_not_block_next_job(live, monkeypatch):
    live.negotiate()
    assert live.open().status_code == 202
    assert live.send(live.body(1)).status_code == 202
    assert live.end(1).status_code == 202
    sibling = live.create(idempotency_key="still-due")
    assert live.due(0)
    read = live.flows.read_delivery
    cancelled = []

    def cancel_and_read(ref):
        job = live.repo.get_job(live.job)
        assert live.repo.transition_job_terminal({**job, "status": "CANCELLED"})
        cancelled.append(live.repo.get_job(live.job))
        return read(ref)

    monkeypatch.setattr(live.flows, "read_delivery", cancel_and_read)
    assert live.due(3)
    assert cancelled == [live.repo.get_job(live.job)]
    assert [row["id"] for row in live.queue.jobs] == [sibling]
