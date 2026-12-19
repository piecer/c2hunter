"""Private capture admission against the real job and exact batch stores."""

import hashlib
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import pytest

from c2hunter_controller.capture_census import StreamIdentity
from c2hunter_controller.capture_delivery_store import CaptureDeliveryStore
from c2hunter_controller.flow_batch_delivery import BatchIntegrityError, decode_delivery_batch
from c2hunter_controller.jobs import JobState, StateMachine, build_job
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from c2hunter_controller.schemas import AnalysisJobCreate
from c2hunter_controller.storage import MemoryFlowStore

FIXTURE = Path(__file__).parent / "fixtures/flow_batch_delivery/go-wire-v1.json"


def decoded(body):
    return decode_delivery_batch(
        body,
        hashlib.sha256(body).hexdigest(),
        expected_sensor_id="sensor-a",
        max_body_bytes=len(body),
    )


def live_job(repo, sensors=None, **capture):
    job = build_job(
        AnalysisJobCreate(
            name="delivery accounting",
            idempotency_key="delivery-accounting",
            sensor_ids=sensors or ["sensor-a"],
            mode="LIVE",
            start_time="2026-12-18T07:00:00+00:00",
            end_time="2026-12-18T07:01:00+00:00",
            capture=capture,
            analysis={},
            internal_networks=["10.0.0.0/8"],
        )
    )
    machine = StateMachine()
    machine.transition(job, JobState.WAITING_FOR_SENSOR, "selected")
    machine.transition(job, JobState.CAPTURING, "capturing")
    assert repo.create_job(job)[1]
    repo.upsert_sensor(
        {
            "sensor_id": "sensor-a",
            "config_version": 2,
            "capture_sources": [
                {"interface": "eth0", "direction": "BIDIRECTIONAL", "enabled": True}
            ],
            "internal_networks": ["10.0.0.0/8"],
        }
    )
    # Compare the backend's read model before and after admission. SQLite
    # materializes omitted payload_signatures as an empty list on get_job.
    return repo.get_job(job["id"])


@pytest.fixture(params=["memory", "sqlite"])
def repo(request):
    if request.param == "memory":
        repository = MemoryRepository()
    else:
        repository = SQLiteRepository(":memory:")
    try:
        yield repository
    finally:
        repository.close()


def issue(repo, job, batch):
    ledger = CaptureDeliveryStore(repo, job["id"])
    origin = batch.origin
    with patch(
        "c2hunter_controller.capture_delivery_store.uuid4", return_value=UUID(origin.capture_id)
    ):
        capture_id = ledger.issue()
    assert capture_id == origin.capture_id
    stream = StreamIdentity(batch.sensor_id, capture_id, origin.boot_id, origin.stream_epoch)
    return ledger, stream


def opened(repo):
    job = live_job(repo)
    batch = decoded(FIXTURE.read_bytes())
    ledger, stream = issue(repo, job, batch)
    ledger.open_stream(stream, interface="eth0", config_version=2)
    return job, ledger, stream, batch


def test_exact_go_body_replay_uses_committed_slot_without_changing_job(repo):
    job, ledger, stream, batch = opened(repo)
    flows = MemoryFlowStore()
    first = ledger.deliver(batch, flows)
    assert first.commitment == batch.commitment()
    assert first.duplicate is False
    assert flows.read_delivery(first.commitment) == batch.projected_records
    again = CaptureDeliveryStore(repo, job["id"])
    assert again.issue() == stream.capture_id
    again.open_stream(stream, interface="eth0", config_version=2)
    replay = again.deliver(batch, flows)
    assert replay.duplicate is True
    assert replay.revision == first.revision
    assert replay.commitment == first.commitment
    assert flows.record_count == 1
    assert repo.get_job(job["id"]) == job


@pytest.mark.parametrize("status", ["CREATED", "UPLOADING", "ANALYZING", "CANCELLED"])
def test_issue_requires_a_capturing_live_sensor_job(repo, status):
    job = live_job(repo)
    ledger = CaptureDeliveryStore(repo, job["id"])
    for changes in ({"status": status}, {"mode": "HISTORICAL"}, {"source_type": "PCAP_UPLOAD"}):
        repo.save_job_metadata({**job, **changes})
        with pytest.raises(ValueError):
            ledger.issue()
    with pytest.raises(ValueError):
        CaptureDeliveryStore(repo, "missing").issue()


def test_zero_quota_and_unassigned_sensors_cannot_register(repo):
    job = live_job(repo, ["other", "sensor-a"], max_packets=1)
    ledger, stream = issue(repo, job, decoded(FIXTURE.read_bytes()))
    for identity in (stream, replace(stream, sensor_id="unknown")):
        with pytest.raises(ValueError):
            ledger.open_stream(identity, interface="eth0", config_version=2)


def test_stream_admission_binds_enabled_configuration_and_epoch(repo):
    job = live_job(repo)
    batch = decoded(FIXTURE.read_bytes())
    ledger, stream = issue(repo, job, batch)
    for interface, version in (("eth1", 2), ("eth0", 3), ("eth0", 2.0)):
        with pytest.raises(ValueError):
            ledger.open_stream(stream, interface=interface, config_version=version)
    sensor = repo.get_sensor(stream.sensor_id)
    sensor["capture_sources"][0]["enabled"] = False
    repo.upsert_sensor(sensor)
    with pytest.raises(ValueError):
        ledger.open_stream(stream, interface="eth0", config_version=2)
    sensor["capture_sources"][0]["enabled"] = True
    repo.upsert_sensor(sensor)
    ledger.open_stream(stream, interface="eth0", config_version=2)
    with pytest.raises(ValueError):
        ledger.open_stream(
            replace(stream, boot_id=stream.capture_id), interface="eth0", config_version=2
        )
    sensor["capture_sources"][0]["direction"] = "INBOUND"
    repo.upsert_sensor(sensor)
    with pytest.raises(ValueError):
        ledger.open_stream(stream, interface="eth0", config_version=2)


def test_foreign_batch_must_not_touch_flow_store(repo):
    _, ledger, stream, batch = opened(repo)
    flows = MemoryFlowStore()
    for field in ("capture_id", "boot_id"):
        foreign = replace(batch.origin, **{field: stream.stream_epoch})
        with pytest.raises(ValueError):
            ledger.deliver(replace(batch, origin=foreign), flows)
    assert flows.record_count == 0


def test_stale_capture_or_different_job_configuration_before_reservation(repo):
    job, ledger, _, batch = opened(repo)
    flows = MemoryFlowStore()
    variants = [
        {"status": "CANCELLED"},
        {"dataset_id": job["id"]},
        {"start_time": job["end_time"]},
        {"sensor_ids": ["other"]},
        {"capture": {**job["capture"], "max_packets": 3}},
    ]
    for changes in variants:
        repo.save_job_metadata({**job, **changes})
        with pytest.raises(ValueError):
            ledger.deliver(batch, flows)
    assert flows.record_count == 0


def test_early_stop_allows_only_previously_bound_streams_to_drain(repo):
    job, ledger, stream, batch = opened(repo)
    job["capture"]["requested_end_time"] = job["end_time"]
    job["end_time"] = "2026-12-18T07:00:03+00:00"
    job["capture_stopped_at"] = job["end_time"]
    StateMachine().transition(job, JobState.UPLOADING, "limit")
    repo.save_job_metadata(job)
    with pytest.raises(ValueError):
        ledger.open_stream(
            replace(stream, stream_epoch=stream.boot_id), interface="eth0", config_version=2
        )
    assert not ledger.deliver(batch, MemoryFlowStore()).duplicate


def private_rows(repo, job_id):
    if isinstance(repo, MemoryRepository):
        return repo._capture_delivery.get(job_id, {})
    return {
        key: json.loads(value)
        for key, value in repo.connection.execute(
            "SELECT id,data FROM objects WHERE kind=?", ("capture-delivery-v1/" + job_id,)
        )
    }


@pytest.mark.parametrize("pending", [True, False])
def test_changed_wire_same_projection_records_sticky_conflict_without_second_write(repo, pending):
    job, ledger, stream, batch = opened(repo)
    flows = MemoryFlowStore()
    if pending:
        with patch.object(flows, "put_delivery", side_effect=OSError("before insert")):
            with pytest.raises(OSError, match="before insert"):
                ledger.deliver(batch, flows)
    else:
        ledger.deliver(batch, flows)
    before = private_rows(repo, job["id"])["capture"]["revision"]
    changed = decoded(FIXTURE.read_bytes() + b" ")
    assert changed.storage_sha256 == batch.storage_sha256
    assert changed.wire_sha256 != batch.wire_sha256
    with patch.object(flows, "put_delivery", wraps=flows.put_delivery) as put:
        for _ in range(2):
            with pytest.raises(BatchIntegrityError, match="conflict"):
                ledger.deliver(changed, flows)
        put.assert_not_called()
    rows = private_rows(repo, job["id"])
    assert rows["capture"]["revision"] == before + 1
    assert rows["stream/" + stream.stream_epoch]["conflicted"] is True
    assert ledger.deliver(batch, flows).duplicate is not pending
    assert flows.record_count == 1
    assert private_rows(repo, job["id"])["stream/" + stream.stream_epoch]["conflicted"] is True


def test_unreadable_or_changed_rows_never_complete_the_reservation(repo):
    job, ledger, _, batch = opened(repo)
    flows = MemoryFlowStore()
    for observed, error in ((None, OSError), (("{}",), BatchIntegrityError)):
        with patch.object(flows, "read_delivery", return_value=observed):
            with pytest.raises(error):
                ledger.deliver(batch, flows)
        rows = private_rows(repo, job["id"])
        assert [v["state"] for k, v in rows.items() if k.startswith("slot/")] == ["RESERVED"]
    assert not ledger.deliver(batch, flows).duplicate
    with patch.object(flows, "read_delivery", return_value=None):
        with pytest.raises(OSError):
            ledger.deliver(batch, flows)
    assert flows.record_count == 1


def test_invalid_projection_cannot_poison_the_slot_before_flow_validation(repo):
    job, ledger, _, batch = opened(repo)
    before = json.dumps(private_rows(repo, job["id"]), sort_keys=True)
    with pytest.raises(BatchIntegrityError):
        ledger.deliver(replace(batch, projected_records=("{}",)), MemoryFlowStore())
    assert json.dumps(private_rows(repo, job["id"]), sort_keys=True) == before


def test_verified_retry_survives_sqlite_reopen_and_never_persists_canonical_rows(tmp_path):
    path = tmp_path / "delivery.sqlite"
    flows = MemoryFlowStore()
    with closing(SQLiteRepository(path)) as writer:
        job, ledger, _, batch = opened(writer)
        first = ledger.deliver(batch, flows)
    with closing(SQLiteRepository(path)) as reader:
        again = CaptureDeliveryStore(reader, job["id"])
        assert again.deliver(batch, flows) == replace(first, duplicate=True)
        rows = private_rows(reader, job["id"])
        (slot,) = [v for k, v in rows.items() if k.startswith("slot/")]
        assert slot["key"] == first.commitment.physical_key
        assert slot["state"] == "VERIFIED"
        assert "projected_records" not in json.dumps(rows)
        assert "source_ip" not in json.dumps(rows)
        assert reader.get_job(job["id"]) == job


@pytest.mark.parametrize("change", ["cancel", "delete", "upload", "revision"])
def test_lifecycle_and_revision_are_rechecked_after_unlocked_io(repo, change):
    job, ledger, stream, batch = opened(repo)
    flows = MemoryFlowStore()
    original = flows.read_delivery
    changes = []

    def intervene():
        acquired = repo._lock.acquire(blocking=False)
        assert acquired
        repo._lock.release()
        if isinstance(repo, SQLiteRepository):
            assert not repo.connection.in_transaction
        if change == "cancel":
            assert repo.transition_job_terminal({**job, "status": "CANCELLED"})
        elif change == "delete":
            assert repo.delete_job(job["id"])
        elif change == "upload":
            repo.save_job_metadata({**job, "status": "UPLOADING"})
        else:
            other = replace(stream, stream_epoch=stream.boot_id)
            ledger.open_stream(other, interface="eth0", config_version=2)
        changes.append(change)

    def read(ref):
        records = original(ref)
        with ThreadPoolExecutor(1) as pool:
            pool.submit(intervene).result(timeout=5)
        return records

    with patch.object(flows, "read_delivery", side_effect=read):
        with pytest.raises(ValueError):
            ledger.deliver(batch, flows)
    assert changes == [change]
    assert flows.record_count == 1
    rows = private_rows(repo, job["id"])
    if change == "delete":
        assert not rows and repo.get_job(job["id"]) is None
    else:
        assert [v["state"] for k, v in rows.items() if k.startswith("slot/")] == ["RESERVED"]
    if change in ("upload", "revision"):
        assert not ledger.deliver(batch, flows).duplicate
        assert flows.record_count == 1


def test_deleted_job_does_not_leave_a_reusable_ledger_or_delete_another_job(repo):
    job, ledger, _, batch = opened(repo)
    flows = MemoryFlowStore()
    ledger.deliver(batch, flows)
    sibling = {**job, "id": "sibling", "idempotency_key": "another"}
    assert repo.create_job(sibling)[1]
    other = CaptureDeliveryStore(repo, sibling["id"])
    other_id = other.issue()
    assert repo.delete_job(job["id"])
    assert private_rows(repo, job["id"]) == {}
    assert other.issue() == other_id
    with pytest.raises(ValueError):
        ledger.deliver(batch, flows)


def test_verification_requires_readable_committed_slot(tmp_path):
    path = tmp_path / "lost-verification.sqlite"
    flows = MemoryFlowStore()
    with closing(SQLiteRepository(path)) as repo:
        job, ledger, _, batch = opened(repo)
        repo.connection.execute(
            "CREATE TEMP TRIGGER unreadable AFTER UPDATE ON objects "
            "WHEN NEW.id LIKE 'slot/%' AND json_extract(NEW.data,'$.state')='VERIFIED' "
            "BEGIN UPDATE objects SET data=OLD.data WHERE kind=NEW.kind AND id=NEW.id; END"
        )
        with pytest.raises(OSError, match="verification"):
            ledger.deliver(batch, flows)
        with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as observer:
            assert observer.execute(
                "SELECT json_extract(data,'$.state') FROM objects "
                "WHERE kind=? AND id LIKE 'slot/%'",
                ("capture-delivery-v1/" + job["id"],),
            ).fetchall() == [("RESERVED",)]
        assert not repo.connection.in_transaction
        repo.connection.execute("DROP TRIGGER unreadable")
        assert not ledger.deliver(batch, flows).duplicate
        assert flows.record_count == 1


def test_borrowed_sqlite_transaction_cannot_publish_a_receipt_or_be_finished():
    with closing(SQLiteRepository(":memory:")) as repo:
        _, ledger, _, batch = opened(repo)
        flows = MemoryFlowStore()
        repo.connection.execute("BEGIN IMMEDIATE")
        repo.connection.execute("UPDATE objects SET data=data WHERE kind='job'")
        with pytest.raises(RuntimeError, match="idle"):
            ledger.deliver(batch, flows)
        assert repo.connection.in_transaction and flows.record_count == 0
        repo.connection.rollback()
        assert not ledger.deliver(batch, flows).duplicate


class LostCommitReply(sqlite3.Connection):
    """Lose only the reply to the first verification transaction, after native commit."""

    commits = 0

    def __exit__(self, *args):
        outcome = super().__exit__(*args)
        if args[0] is None:
            self.commits += 1
            if self.commits == 2:
                raise OSError("verification reply lost")
        return outcome


@pytest.mark.parametrize("committed", [True, False])
def test_verification_commit_outcome_is_recovered_by_exact_retry(tmp_path, committed):
    path = tmp_path / "commit.sqlite"
    flows = MemoryFlowStore()
    with closing(SQLiteRepository(path)) as repo:
        job, ledger, _, batch = opened(repo)
        repo.connection.close()
        writer = sqlite3.connect(path, factory=LostCommitReply if committed else sqlite3.Connection)
        repo.connection = writer
        writer.execute("PRAGMA foreign_keys=ON")
        if not committed:
            writer.executescript("""
                CREATE TEMP TABLE parents (id INTEGER PRIMARY KEY);
                CREATE TEMP TABLE children (
                    parent INTEGER REFERENCES parents(id) DEFERRABLE INITIALLY DEFERRED
                );
                CREATE TEMP TRIGGER fail_commit AFTER UPDATE ON objects
                WHEN NEW.id LIKE 'slot/%' AND json_extract(NEW.data,'$.state')='VERIFIED'
                BEGIN INSERT INTO children VALUES(1); END;
            """)
        error = OSError if committed else sqlite3.IntegrityError
        message = "verification reply lost" if committed else "FOREIGN KEY"
        with pytest.raises(error, match=message):
            ledger.deliver(batch, flows)
        with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as observer:
            stored = observer.execute(
                "SELECT data FROM objects WHERE kind=? AND id LIKE 'slot/%'",
                ("capture-delivery-v1/" + job["id"],),
            ).fetchall()
            assert len(stored) == 1
            assert json.loads(stored[0][0])["state"] == ("VERIFIED" if committed else "RESERVED")
        assert not writer.in_transaction
        if committed:
            assert isinstance(writer, LostCommitReply)
            assert writer.commits == 2
        else:
            writer.execute("DROP TRIGGER fail_commit")
        assert ledger.deliver(batch, flows).duplicate is committed
        assert flows.record_count == 1
