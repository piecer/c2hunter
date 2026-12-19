"""Batch-specific storage checks, independent of transport acknowledgements."""

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from threading import Barrier

import pytest

from c2hunter_controller.flow_batch_delivery import BatchIntegrityError, decode_delivery_batch
from c2hunter_controller.schemas import FlowBatchCreate
from c2hunter_controller.storage import MemoryFlowStore

FIXTURE = Path(__file__).parent / "fixtures/flow_batch_delivery/go-wire-v1.json"


def decoded(body: bytes):
    return decode_delivery_batch(
        body,
        hashlib.sha256(body).hexdigest(),
        expected_sensor_id="sensor-a",
        max_body_bytes=len(body),
    )


def test_go_commitment_is_row_free_and_outside_legacy_id_space():
    batch = decoded(FIXTURE.read_bytes())
    assert batch.sensor_id == "sensor-a"
    ref = batch.commitment()
    assert ref.sensor_id == batch.sensor_id
    assert ref.origin == batch.origin
    assert ref.batch_id == batch.batch_id
    assert ref.storage_sha256 == "f0b2c870d37ccc2a41024b6c860465cac90ba6d57c09d856b057477c305fca3c"
    assert ref.projected_bytes == len(batch.projected_records[0].encode())
    assert not hasattr(ref, "projected_records")
    row = json.loads(batch.projected_records[0])
    with pytest.raises(ValueError, match="batch_id"):
        FlowBatchCreate.model_validate({"batch_id": ref.physical_key, "records": [row]})


def test_memory_stores_exact_go_projection_separately_from_legacy_batches():
    body = FIXTURE.read_bytes()
    batch = decoded(body)
    ref = batch.commitment()
    row = json.loads(batch.projected_records[0])
    store = MemoryFlowStore()
    at = datetime.fromisoformat(row["timestamp"])
    assert store.read_delivery(ref) is None
    store.put_delivery(ref, batch)
    assert store.read_delivery(ref) == batch.projected_records
    store.put_delivery(ref, decoded(body))
    assert store.record_count == 1
    assert store.snapshot([ref.sensor_id], at, at).records == ()
    assert store.ingest_batch(ref.sensor_id, ref.batch_id, [row]) == (True, 1)
    assert store.snapshot([ref.sensor_id], at, at).records == (row,)
    assert store.read_delivery(ref) == batch.projected_records
    assert store.record_count == 2


def repeated_batch():
    raw = json.loads(FIXTURE.read_bytes())
    row = raw["records"][0]
    raw["records"] = [row, row, {**row, "total_bytes": 122}]
    return decoded(json.dumps(raw).encode())


def test_changed_wire_cannot_satisfy_a_reservation_even_when_projection_matches():
    body = FIXTURE.read_bytes()
    first, other = decoded(body), decoded(body + b" ")
    ref = first.commitment()
    assert other.storage_sha256 == ref.storage_sha256
    assert other.batch_id == ref.batch_id
    assert other.commitment().physical_key != ref.physical_key
    store = MemoryFlowStore()
    with pytest.raises(BatchIntegrityError, match="commitment"):
        store.put_delivery(ref, other)
    assert store.record_count == 0
    store.put_delivery(ref, first)
    with pytest.raises(BatchIntegrityError, match="commitment"):
        store.put_delivery(ref, other)
    assert store.read_delivery(ref) == first.projected_records
    assert store.read_delivery(other.commitment()) is None


@pytest.mark.parametrize(
    "mutate",
    [
        lambda rows: rows[:-1],
        lambda rows: rows + rows[:1],
        lambda rows: rows[::-1],
        lambda rows: (rows[0], rows[2], rows[2]),
        lambda rows: (rows[0] + " ", *rows[1:]),
        list,
    ],
    ids=["missing", "extra", "order", "same-size-content", "bytes", "mutable"],
)
def test_memory_checks_rows_on_write_read_and_retry(mutate):
    batch = repeated_batch()
    ref = batch.commitment()
    store = MemoryFlowStore()
    damaged = mutate(batch.projected_records)
    with pytest.raises(BatchIntegrityError, match="projection"):
        store.put_delivery(ref, replace(batch, projected_records=damaged))
    assert store.read_delivery(ref) is None
    store.put_delivery(ref, batch)
    assert store.read_delivery(ref) == batch.projected_records
    assert store.record_count == 3
    # Simulate a damaged backend, not a valid second delivery.
    key = (ref.sensor_id, ref.physical_key)
    store._delivery_rows[key] = damaged
    with pytest.raises(BatchIntegrityError, match="projection"):
        store.read_delivery(ref)
    with pytest.raises(BatchIntegrityError, match="projection"):
        store.put_delivery(ref, batch)
    assert store._delivery_rows[key] is damaged


def test_sensor_in_stored_projection_must_match_the_reference():
    batch = replace(decoded(FIXTURE.read_bytes()), sensor_id="sensor-b")
    store = MemoryFlowStore()
    with pytest.raises(BatchIntegrityError, match="sensor"):
        store.put_delivery(batch.commitment(), batch)
    assert store.record_count == 0


@pytest.mark.parametrize(
    "field,bad",
    [
        ("sensor_id", ""),
        ("sensor_id", None),
        ("record_count", True),
        ("record_count", 0),
        ("record_count", 100001),
        ("projected_bytes", False),
        ("projected_bytes", 0),
        ("projected_bytes", 1.0),
        ("projection_version", "unknown"),
        ("batch_id", "legacy"),
        ("wire_sha256", None),
        ("storage_sha256", "A" * 64),
        ("origin", None),
    ],
)
def test_corrupt_reference_rejected_before_backend_lookup(field, bad):
    ref = decoded(FIXTURE.read_bytes()).commitment()
    with pytest.raises(BatchIntegrityError):
        replace(ref, **{field: bad})


@pytest.mark.parametrize(
    "field,bad",
    [("version", "unknown"), ("sequence", True), ("sequence", 0), ("boot_id", "other")],
)
def test_corrupt_stored_origin_rejected(field, bad):
    ref = decoded(FIXTURE.read_bytes()).commitment()
    with pytest.raises(BatchIntegrityError):
        replace(ref, origin=replace(ref.origin, **{field: bad}))


def test_each_binding_changes_the_physical_key():
    ref = decoded(FIXTURE.read_bytes()).commitment()
    origin = ref.origin
    for variant in [
        replace(ref, sensor_id="sensor-b"),
        replace(ref, batch_id="0" * 64),
        replace(ref, origin=replace(origin, capture_id=origin.boot_id)),
        replace(ref, origin=replace(origin, boot_id=origin.capture_id)),
        replace(ref, origin=replace(origin, stream_epoch=origin.boot_id)),
        replace(ref, origin=replace(origin, sequence=1)),
        replace(ref, wire_sha256="0" * 64),
        replace(ref, storage_sha256="0" * 64),
        replace(ref, record_count=2),
        replace(ref, projected_bytes=ref.projected_bytes + 1),
    ]:
        assert variant.physical_key != ref.physical_key


def test_concurrent_memory_retry_keeps_one_immutable_batch():
    store = MemoryFlowStore()
    batch = repeated_batch()
    ref = batch.commitment()
    barrier = Barrier(4, timeout=5)

    def replay():
        barrier.wait()
        store.put_delivery(ref, batch)
        return store.read_delivery(ref)

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = [pool.submit(replay) for _ in range(4)]
        assert all(future.result(timeout=5) == batch.projected_records for future in results)
    assert store.record_count == 3
