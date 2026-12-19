"""Replay controls across the existing repository matrix, with a volatile flow store."""

import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from unittest.mock import patch

import pytest
from publication_fixtures import publication_adapter  # noqa: F401
from test_capture_delivery_store import FIXTURE, decoded, live_job

from c2hunter_controller.capture_census import StreamIdentity
from c2hunter_controller.capture_delivery_store import CaptureDeliveryStore
from c2hunter_controller.flow_batch_delivery import BatchIntegrityError
from c2hunter_controller.production import PostgresRepository
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.storage import MemoryFlowStore


def issued_stream(adapter):
    job = live_job(adapter)
    ledger = CaptureDeliveryStore(adapter, job["id"])
    capture_id = ledger.issue()
    # Bind a synthetic envelope to the real issued ID, not the fixture's fixed ID.
    payload = json.loads(FIXTURE.read_bytes())
    payload["delivery"].update(capture_id=capture_id, sequence=2)
    body = json.dumps(payload, separators=(",", ":")).encode()
    batch = decoded(body)
    stream = StreamIdentity(
        batch.sensor_id, capture_id, batch.origin.boot_id, batch.origin.stream_epoch
    )
    ledger.open_stream(stream, interface="eth0", config_version=2)
    return ledger, stream, body, batch


def observed_rows(adapter, job_id):
    """Observe SQL commits independently, without initializing another repository."""
    if isinstance(adapter, MemoryRepository):
        return json.loads(json.dumps(adapter._capture_delivery.get(job_id, {})))
    kind = "capture-delivery-v1/" + job_id
    if isinstance(adapter, PostgresRepository):
        import psycopg

        with psycopg.connect(adapter.database_url, autocommit=True) as observer:
            return dict(
                observer.execute(
                    "SELECT id,data FROM controller_objects WHERE kind=%s", (kind,)
                ).fetchall()
            )
    path = adapter.local_runtime_database_path
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
        return {
            key: json.loads(data)
            for key, data in db.execute("SELECT id,data FROM objects WHERE kind=?", (kind,))
        }


def test_bound_replay_survives_configuration_change_without_epoch_reassignment(adapter):
    ledger, stream, _, batch = issued_stream(adapter)
    flows = MemoryFlowStore()
    first = ledger.deliver(batch, flows)
    sensor = adapter.get_sensor(stream.sensor_id)
    sensor["config_version"] = 3
    sensor["capture_sources"][0]["enabled"] = False
    sensor["capture_sources"].append({"interface": "eth1", "direction": "INBOUND", "enabled": True})
    adapter.upsert_sensor(sensor)
    with pytest.raises(ValueError, match="unassigned"):
        ledger.open_stream(stream, interface="eth0", config_version=3)
    with pytest.raises(ValueError, match="binding changed"):
        ledger.open_stream(stream, interface="eth1", config_version=3)
    assert ledger.deliver(batch, flows) == replace(first, duplicate=True)
    assert flows.read_delivery(first.commitment) == batch.projected_records
    assert flows.record_count == batch.record_count


def test_changed_wire_before_first_verification_fences_writer_and_preserves_winner(adapter):
    ledger, stream, body, batch = issued_stream(adapter)
    other = decoded(body + b" ")
    assert other.wire_sha256 != batch.wire_sha256 and other.storage_sha256 == batch.storage_sha256
    flows = MemoryFlowStore()
    read = flows.read_delivery
    key = "slot/" + stream.stream_epoch + "/0000000000000002"
    member = "stream/" + stream.stream_epoch
    changes = []

    def conflict_before_verification(ref):
        observed = read(ref)
        before = observed_rows(adapter, ledger.job_id)
        assert before[key]["state"] == "RESERVED" and before[key]["key"] == ref.physical_key
        with closing(adapter.for_background_worker()) as contender:
            other_ledger = CaptureDeliveryStore(contender, ledger.job_id)
            with pytest.raises(BatchIntegrityError, match="conflict"):
                other_ledger.deliver(other, flows)
        after = observed_rows(adapter, ledger.job_id)
        assert after[key] == before[key] and after[member]["conflicted"] is True
        assert after["capture"]["revision"] == before["capture"]["revision"] + 1
        changes.append(after)
        return observed

    with patch.object(flows, "read_delivery", side_effect=conflict_before_verification):
        with pytest.raises(ValueError, match="stale reservation"):
            ledger.deliver(batch, flows)
    assert changes == [observed_rows(adapter, ledger.job_id)]
    assert read(other.commitment()) is None
    with closing(adapter.for_background_worker()) as reopened:
        retry = CaptureDeliveryStore(reopened, ledger.job_id)
        first = retry.deliver(batch, flows)
        assert not first.duplicate and first.commitment == batch.commitment()
        assert retry.deliver(batch, flows) == replace(first, duplicate=True)
    verified = observed_rows(adapter, ledger.job_id)
    assert verified[key]["state"] == "VERIFIED" and verified[member]["conflicted"] is True
    assert verified["capture"]["revision"] == first.revision
    assert flows.record_count == batch.record_count
    assert adapter.delete_job(ledger.job_id)
    assert not observed_rows(adapter, ledger.job_id)
