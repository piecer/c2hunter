"""Schedules at initial LIVE visibility and controller-owned limit stops."""

import hashlib
import json
from contextlib import closing
from datetime import timedelta
from uuid import uuid4

import publication_fixtures
import pytest
from fastapi.testclient import TestClient
from test_c2_capture_completeness import finish_analysis
from test_capture_delivery_store import live_job
from test_capture_publication import snapshot, stop
from test_durable_pipeline import AGENT_HEADERS, flow
from test_live_capture_scope import ScopedSession
from test_live_delivery_http import BATCH, CONFIG, CONTROL, END, JOBS, START, VERSION, WIRE
from test_live_lifecycle_fences import after_first_summary, heartbeat

from c2hunter_controller.capture_publication import publish_capture, transition_capture
from c2hunter_controller.jobs import JobState, StateMachine

adapter = publication_fixtures.publication_adapter


@pytest.fixture
def live(adapter, monkeypatch):
    session = ScopedSession(adapter, monkeypatch)
    with closing(session.client):
        # Isolate the next admission, including the queue and the agent's assignment.
        assert session.client.post(f"{JOBS}/{session.job}/cancel", json={}).status_code == 200
        yield session


def edit_visible_job(peer, job_id, action):
    listing = peer.get(JOBS)
    assert listing.status_code == 200
    visible = next(item for item in listing.json()["items"] if item["id"] == job_id)
    path = f"{JOBS}/{job_id}"
    if action == "rename":
        changed = peer.patch(path, json={"name": "reviewed"})
        assert changed.status_code == 200 and changed.json()["name"] == "reviewed"
    else:
        cancelled = peer.post(path + "/cancel", json={"reason": "analyst stop"})
        assert cancelled.status_code == 200 and cancelled.json()["status"] == "CANCELLED"
        if action == "delete":
            assert peer.delete(path).status_code == 204
            assert peer.get(path).status_code == 404
    return visible["status"]


def assert_admission_result(live, job_id, action):
    current = live.client.get(f"{JOBS}/{job_id}")
    with closing(live.repo.for_background_worker()) as reader:
        saved = reader.get_job(job_id)
        binding = reader.get_job_by_idempotency("admission")
    if action == "delete":
        assert current.status_code == 404
        assert (saved, binding) == (None, None)
        return
    assert current.status_code == 200
    assert binding["id"] == saved["id"] == job_id
    assert live.create(idempotency_key="admission") == job_id
    assert live.repo.get_job(job_id) == saved
    if action == "rename":
        assert current.json()["name"] == saved["name"] == "reviewed"
        assert saved["metadata_updates"][0]["changes"]["name"]["to"] == "reviewed"
    else:
        assert current.json()["status"] == saved["status"] == "CANCELLED"
        assert saved["transitions"][-1]["reason"] == "analyst stop"


def assert_assignment_and_queue(live, job_id, action):
    config = live.client.get(CONFIG, headers=AGENT_HEADERS)
    assert config.status_code == 200
    assignments = [job["job_id"] for job in config.json()["capture_jobs"]]
    if action == "rename":
        assert assignments == [job_id]
        assert live.due(0) and live.due(3)
        (envelope,) = live.queue.jobs
        assert envelope["payload"]["name"] == "reviewed"
    else:
        assert not assignments
        assert not live.due(0) and not live.due(3) and not live.queue.jobs


@pytest.mark.parametrize("action", ["rename", "cancel", "delete"])
def test_live_admission_never_overwrites_a_visible_peer_action(live, monkeypatch, action):
    reserve = live.repo.create_job
    seen = []

    def pause_after_commit(job, **kwargs):
        saved, created = reserve(job, **kwargs)
        assert created
        with closing(TestClient(live.app)) as peer:
            seen.append(edit_visible_job(peer, saved["id"], action))
        return saved, created

    with monkeypatch.context() as patch:
        patch.setattr(live.repo, "create_job", pause_after_commit)
        job_id = live.create(idempotency_key="admission")
    assert_admission_result(live, job_id, action)
    assert_assignment_and_queue(live, job_id, action)
    assert seen == ["CAPTURING"]


def test_failed_activation_leaves_no_reserved_placeholder(live, monkeypatch):
    transition = StateMachine.transition
    failed = []

    def interrupt(machine, job, state, reason):
        if state == JobState.CAPTURING:
            failed.append(job["id"])
            raise RuntimeError("activation failed")
        transition(machine, job, state, reason)

    with monkeypatch.context() as patch:
        patch.setattr(StateMachine, "transition", interrupt)
        with pytest.raises(RuntimeError, match="activation failed"):
            live.create(idempotency_key="retry")
    (job_id,) = failed
    with closing(live.repo.for_background_worker()) as reader:
        assert reader.get_job(job_id) is None
        assert reader.get_job_by_idempotency("retry") is None
    replacement = live.create(idempotency_key="retry")
    assert replacement != job_id
    saved = live.repo.get_job(replacement)
    assert [step["to_status"] for step in saved["transitions"]] == [
        "CREATED",
        "WAITING_FOR_SENSOR",
        "CAPTURING",
    ]


def complete(live, sid, reported_at, reason="MAX_PACKETS"):
    response = live.client.post(
        f"/api/v1/sensors/{sid}/heartbeat",
        headers=AGENT_HEADERS,
        json={
            "reported_at": reported_at.isoformat(),
            "status": "ONLINE",
            "cpu_percent": 0,
            "memory_percent": 0,
            "disk_percent": 0,
            "active_job_ids": [],
            "completed_capture_jobs": [{"job_id": live.job, "stop_reason": reason}],
            "received_packets": 1,
            "dropped_packets": 0,
            "pending_bytes": 0,
        },
    )
    assert response.status_code == 200, response.text


def exact_stream(live, sid):
    config = live.client.get(
        CONFIG.replace("s1", sid), headers={**AGENT_HEADERS, "X-C2Hunter-Delivery": VERSION}
    )
    (assignment,) = config.json()["capture_jobs"]
    assert assignment["capture_id"] == live.job and assignment["max_packets"] == 1
    origin = {
        "version": VERSION,
        "capture_id": live.job,
        "boot_id": str(uuid4()),
        "stream_epoch": str(uuid4()),
    }
    path = BATCH.replace("s1", sid)

    def control(kind, **fields):
        response = live.client.post(
            path, headers={**AGENT_HEADERS, CONTROL: kind}, json={**origin, **fields}
        )
        assert response.status_code == 202, response.text

    control("open", interface="eth0", config_version=live.version, started_at=START.isoformat())

    def deliver(timestamp):
        body = json.dumps(
            {
                "batch_id": hashlib.sha256(sid.encode()).hexdigest(),
                "delivery": {**origin, "sequence": 1},
                "records": [{**flow(), "sensor_id": sid, "timestamp": timestamp.isoformat()}],
            }
        ).encode()
        response = live.client.post(
            path,
            content=body,
            headers={
                **AGENT_HEADERS,
                "Content-Type": "application/json",
                WIRE: hashlib.sha256(body).hexdigest(),
            },
        )
        assert response.status_code == 202 and response.json()["accepted"]
        control(
            "end",
            final_sequence=1,
            ended_at=timestamp.isoformat(),
            stop_reason="MAX_PACKETS",
            kernel_drops=0,
            pcap_drops=0,
            queue_losses=0,
            spool_losses=0,
        )

    return deliver


def assert_frozen(live, expected_sensors, expected_end, monkeypatch):
    assert live.due(13)
    (envelope,) = live.queue.jobs
    with closing(live.repo.for_background_worker()) as reader:
        saved = reader.get_job(live.job)
    assert sorted(row["sensor_id"] for row in saved["flow_records"]) == expected_sensors
    assert saved["packet_count"] == len(expected_sensors)
    assert saved["flow_records"] == envelope["payload"]["flow_records"]
    assert saved["capture"]["requested_end_time"] == END.isoformat()
    assert saved["end_time"] == saved["capture_stopped_at"] == expected_end.isoformat()
    public = finish_analysis(live.app, live.client, live.queue, live.job, monkeypatch)
    assert public["end_time"] == envelope["payload"]["end_time"] == saved["end_time"]
    assert public["packet_count"] == len(expected_sensors)
    return saved


@pytest.mark.parametrize("exact", [False, True], ids=["legacy", "verified"])
@pytest.mark.parametrize("schedule", ["serial", "cas-retry", "clock-regression"])
def test_merged_stop_retains_the_later_peers_packet(live, monkeypatch, schedule, exact):
    live.add_peer("s2")
    live.job = live.create(
        idempotency_key="two",
        sensor_ids=["s1", "s2"],
        capture={"directions": ["OUTBOUND"], "max_packets": 2},
    )
    streams = {sid: exact_stream(live, sid) for sid in ("s1", "s2")} if exact else {}

    def send(sid, at):
        if exact:
            streams[sid](at)
        else:
            live.legacy(sid, {"timestamp": at.isoformat()}, batch=sid)

    earlier = START + timedelta(seconds=2)
    later = earlier + timedelta(milliseconds=1)
    live.now = earlier
    send("s1", START + timedelta(seconds=1))

    def peer():
        live.now = later
        send("s2", earlier + timedelta(microseconds=500))
        complete(live, "s2", START)
        if schedule == "clock-regression":
            live.now = earlier

    if schedule == "serial":
        complete(live, "s1", END + timedelta(days=1))
        peer()
    else:
        with monkeypatch.context() as patch:
            seen = after_first_summary(live, patch, peer)
            complete(live, "s1", END + timedelta(days=1))
        assert seen == ["CAPTURING"]
    assert live.repo.get_job_summary(live.job)["status"] == "UPLOADING"
    saved = assert_frozen(live, ["s1", "s2"], later, monkeypatch)
    assert set(saved["capture_completions"]) == {"s1", "s2"}
    if exact:
        sensors = saved["capture_delivery"]["sensors"]
        assert [
            (s["sensor_id"], s["verified_records"], s["streams"][0]["excluded_records"])
            for s in sensors
        ] == [("s1", 1, 0), ("s2", 1, 0)]


@pytest.mark.parametrize("reason", ["MAX_PACKETS", "MAX_BYTES"])
def test_delayed_heartbeat_never_extends_the_requested_range(live, monkeypatch, reason):
    live.job = live.create(
        idempotency_key="late",
        capture={"directions": ["OUTBOUND"], "max_packets": 3, "max_bytes": 60},
    )
    live.legacy(
        "s1",
        {"timestamp": END.isoformat()},
        {"timestamp": (END + timedelta(seconds=1)).isoformat()},
    )
    live.now = END + timedelta(seconds=2)
    reported = END - timedelta(milliseconds=1)
    complete(live, "s1", reported, reason)
    assert live.repo.get_job_summary(live.job)["status"] == "UPLOADING"
    saved = assert_frozen(live, ["s1"], END, monkeypatch)
    assert saved["capture_completions"]["s1"]["reported_at"] == reported.isoformat()
    assert saved["capture_completion_received_at"] == (END + timedelta(seconds=2)).isoformat()


@pytest.mark.parametrize("phase", ["transition", "publication"])
@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-12-18T06:59:59.999999999Z",
        "2026-12-18T07:01:00.000000001Z",
        "2026-12-18T06:01:01-01:00",
        "2026-12-18T07:00:30",
        "invalid",
    ],
)
def test_limit_stop_requires_a_real_in_range_instant(adapter, phase, timestamp):
    capturing = live_job(adapter, max_packets=2)
    stopped = stop(capturing)
    stopped["end_time"] = stopped["capture_stopped_at"] = timestamp
    if phase == "transition":
        assert transition_capture(adapter, capturing, stopped) is None
        expected = capturing
    else:
        # A prior release may have persisted a matching but overlong UPLOADING image.
        adapter.save_job_metadata(stopped)
        expected = adapter.get_job(capturing["id"])
        assert publish_capture(adapter, expected, snapshot(expected), None) is None
    with closing(adapter.for_background_worker()) as reader:
        assert reader.get_job(capturing["id"]) == expected


def test_partial_receipt_cannot_regress_or_be_ignored_at_publication(adapter):
    job = live_job(adapter, sensors=["sensor-a", "sensor-b"], max_packets=2)
    later = (START + timedelta(seconds=30)).isoformat()
    received = "capture_completion_received_at"
    report = {"stop_reason": "MAX_PACKETS", "reported_at": START.isoformat()}
    job["capture_completions"] = {"sensor-b": report}
    job[received] = later
    adapter.save_job(job)
    job = adapter.get_job(job["id"])
    stopped = stop(job)  # This helper closes five seconds before the peer's receipt.
    stopped["capture_completions"]["sensor-a"] = report
    regressed = {**stopped, received: stopped["end_time"]}
    omitted = {k: v for k, v in stopped.items() if k != received}
    for candidate in (stopped, regressed, omitted):
        assert transition_capture(adapter, job, candidate) is None
    assert adapter.get_job(job["id"]) == job
    adapter.save_job_metadata(stopped)
    uploading = adapter.get_job(job["id"])
    assert publish_capture(adapter, uploading, snapshot(uploading), None) is None
    assert adapter.get_job(job["id"]) == uploading


@pytest.mark.parametrize("naive", [False, True], ids=["premature", "naive"])
def test_invalid_window_refuses_completion_without_a_partial_write(live, naive):
    live.job = live.create(
        idempotency_key="invalid-window",
        start_time=(START.replace(tzinfo=None) if naive else START).isoformat(),
        end_time=(END.replace(tzinfo=None) if naive else END).isoformat(),
        capture={"max_packets": 1},
    )
    before = live.repo.get_job(live.job)
    live.now = START + timedelta(seconds=1 if naive else -1)
    response = heartbeat(live, "s1")
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "CAPTURE_CHANGED"
    assert live.repo.get_job(live.job) == before
    assert not live.queue.jobs
