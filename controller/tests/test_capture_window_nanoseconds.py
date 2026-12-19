"""Exact UTC window decisions with Go-style fractional seconds and offsets."""

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
import test_live_delivery_http as delivery
from test_clickhouse_storage import RecordingClickHouseFlowStore
from test_flow_batch_delivery import FIXTURE, decode

from c2hunter_controller.capture_snapshot import _inside
from c2hunter_controller.flow_batch_delivery import BatchIntegrityError, decode_delivery_batch
from c2hunter_controller.storage import MemoryFlowStore

live = delivery.live
EDGE = datetime(2026, 12, 18, 7, tzinfo=UTC)


@pytest.mark.parametrize(
    "stamp,seconds,within",
    [
        ("2026-12-18T00:00:00.000000001-07:00", 0, False),
        ("2026-12-18T12:29:59.999999999+05:30", 1e-9, True),
        ("2026-12-18T06:59:59.999999999Z", 2e-9, False),
        ("2026-12-18T06:59:59.0000009Z", 0.9999991, True),
        ("2026-12-18T06:59:59.0000009Z", 0.999999101, False),
        ("2026-12-18T07:00:00.000000000Z", 0, True),
        (EDGE, 0, True),
    ],
)
def test_inclusive_end_does_not_round_down(stamp, seconds, within):
    row = {"timestamp": stamp, "duration_seconds": seconds}
    assert _inside(row, EDGE - timedelta(seconds=1), EDGE) is within


def test_snapshot_post_filters_microsecond_index_candidates():
    inside = {"sensor_id": "s1", "timestamp": "2026-12-18T00:00:00.000000000-07:00"}
    outside = dict(inside, timestamp="2026-12-18T12:30:00.000000001+05:30")
    memory = MemoryFlowStore()
    memory.ingest_batch("s1", "batch", [inside, outside])
    rows = [json.dumps({"data": json.dumps(r)}) for r in (inside, outside)]
    recorded = RecordingClickHouseFlowStore(["\n".join(rows).encode()])
    recorded._initialized = True
    assert recorded.snapshot(["s1"], EDGE, EDGE).records == (inside,)
    assert memory.snapshot(["s1"], EDGE, EDGE).records == (inside,)


@pytest.mark.parametrize(
    "stamp,duration,crosses",
    [
        ("2026-12-18T06:59:59.9999999Z", 9.9e-8, False),
        ("2026-12-18T06:59:59.9999999Z", 1e-7, True),
        ("2026-12-17T23:59:59.99999999-07:00", 1e-8, True),
        ("2026-12-18T12:29:59.999999999+05:30", 1e-9, True),
        ("2026-12-18T07:00:00.000000001Z", 0, False),
    ],
)
def test_overlap_compares_elapsed_nanoseconds(stamp, duration, crosses):
    memory = MemoryFlowStore()
    row = {"sensor_id": "s1", "timestamp": stamp, "duration_seconds": duration}
    memory.ingest_batch("s1", "batch", [row])
    assert memory.overlapping_sensors(["s1"], EDGE) == ({"s1"} if crosses else set())


def test_verified_offset_timestamp_survives_readback_before_window_selection(live):
    live.negotiate()
    assert live.open().status_code == 202
    stamp = "2026-12-18T00:00:09.999999999-07:00"
    for sequence, duration in enumerate((1e-9, 2e-9), start=1):
        body = live.body(sequence, timestamp=stamp, duration_seconds=duration)
        assert live.send(body).json()["accepted"]
        assert live.send(body).json()["duplicate"]
    assert live.end(2).status_code == 202
    assert live.due(0) and live.due(3)
    job = live.repo.get_job(live.job)
    assert job["capture_delivery"]["status"] == "PARTIAL"
    assert job["capture_delivery"]["sensors"][0]["streams"][0]["excluded_records"] == 1
    (row,) = job["flow_records"]
    assert row["timestamp"] == stamp and row["duration_seconds"] == 1e-9


def test_capture_precision_is_committed_without_redefining_the_v1_projection():
    witness = FIXTURE.read_bytes()
    projected = decode(witness)
    assert projected.storage_sha256 == (
        "f0b2c870d37ccc2a41024b6c860465cac90ba6d57c09d856b057477c305fca3c"
    )
    values = json.loads(witness)
    (original,) = values["records"]
    exact = dict(original, timestamp="2026-12-18T00:00:00.123456-07:00")
    values["records"] = [exact, original, exact]
    body = json.dumps(values).encode()
    source = decode_delivery_batch(
        body,
        hashlib.sha256(body).hexdigest(),
        expected_sensor_id="sensor-a",
        max_body_bytes=len(body),
        preserve_capture_time=True,
    )
    first, middle, last = source.projected_records
    assert first == last == projected.projected_records[0]
    assert json.loads(middle) == {**json.loads(first), "timestamp": original["timestamp"]}
    ref = source.commitment()
    ref.verify_projection(source.projected_records)
    with pytest.raises(BatchIntegrityError):
        ref.verify_projection((first, middle.replace("456789-07", "456788-07"), last))
    with pytest.raises(BatchIntegrityError):
        replace(ref, projection_version=projected.projection_version).verify_projection(
            source.projected_records
        )
