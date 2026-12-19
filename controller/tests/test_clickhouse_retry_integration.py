"""Opt-in native regression against an externally provisioned, owned test container."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import subprocess
import uuid
from collections.abc import Iterator
from contextlib import closing
from datetime import UTC, datetime, timedelta
from http.client import IncompleteRead
from pathlib import Path
from typing import Any

import pytest
from test_capture_delivery_store import FIXTURE, decoded, opened, private_rows

from c2hunter_controller.capture_delivery_store import CaptureDeliveryStore
from c2hunter_controller.flow_batch_delivery import (
    BatchIntegrityError,
    DecodedDeliveryBatch,
    decode_delivery_batch,
)
from c2hunter_controller.live_capture_scope import CaptureScope
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from c2hunter_controller.storage import ClickHouseFlowStore, MemoryFlowStore

pytestmark = pytest.mark.skipif(
    os.getenv("C2HUNTER_RUN_CLICKHOUSE_RETRY_INTEGRATION") != "1",
    reason="requires an invocation-owned isolated ClickHouse container",
)


class NativeClickHouseFlowStore(ClickHouseFlowStore):
    """Run production SQL against ClickHouse; this does not exercise HTTP transport."""

    def __init__(self, container_id: str, database: str) -> None:
        super().__init__("http://127.0.0.1:8123", database=database)
        self.container_id = container_id

    def _request(self, query: str, data: bytes = b"") -> bytes:
        database = "default" if query.startswith("CREATE DATABASE") else self.database
        result = subprocess.run(
            [
                "docker",
                "exec",
                "-i",
                self.container_id,
                "clickhouse-client",
                "--host",
                "127.0.0.1",
                "--database",
                database,
                "--query",
                query,
            ],
            input=data,
            capture_output=True,
            timeout=15,
            check=True,
        )
        return result.stdout

    def _delivery_response(self, query: str, data: bytes = b"") -> io.BytesIO:
        return io.BytesIO(self._request(query, data))


def owned_container() -> str:
    container_id = os.environ["C2HUNTER_CLICKHOUSE_TEST_CONTAINER"]
    owner = os.environ["C2HUNTER_CLICKHOUSE_TEST_OWNER"]
    assert re.fullmatch(r"[0-9a-f]{64}", container_id)
    assert re.fullmatch(r"[0-9a-f]{48}", owner)
    projection = subprocess.run(
        [
            "docker",
            "inspect",
            "--type",
            "container",
            "--format",
            "{{json .Id}} {{json .HostConfig.NetworkMode}} "
            '{{json (index .Config.Labels "io.hermes.s02.owner")}}',
            container_id,
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    ).stdout.strip()
    assert projection == f'"{container_id}" "none" "{owner}"'
    return container_id


@pytest.fixture
def store() -> Iterator[NativeClickHouseFlowStore]:
    database = "s02_retry_" + uuid.uuid4().hex
    flow_store = NativeClickHouseFlowStore(owned_container(), database)
    try:
        assert flow_store.ready()
        flow_store._request(f"SYSTEM STOP MERGES {database}.flow_records")
        yield flow_store
    finally:
        assert owned_container() == flow_store.container_id
        flow_store._request(f"DROP DATABASE IF EXISTS {database} SYNC")


def record(sensor_id: str = "sensor-1") -> dict[str, Any]:
    return {
        "sensor_id": sensor_id,
        "timestamp": datetime.now(UTC).isoformat(),
        "source_ip": "10.0.0.1",
        "destination_ip": "203.0.113.10",
        "protocol": "TCP",
        "direction": "OUTBOUND",
        "packet_count": 1,
        "total_bytes": 60,
    }


def snapshot_records(store: ClickHouseFlowStore, *sensors: str) -> list[str]:
    now = datetime.now(UTC)
    snapshot = store.snapshot(list(sensors), now - timedelta(minutes=1), now + timedelta(minutes=1))
    return sorted(json.dumps(item, sort_keys=True) for item in snapshot.records)


def test_records_committed_before_ledger_failure_replay_once(
    store: NativeClickHouseFlowStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = record()
    records = [item, dict(item)]  # Equal contents at different indices are distinct observations.
    request = store._request
    injected = []

    def fail_ledger(query: str, data: bytes = b"") -> bytes:
        if query.startswith("INSERT INTO flow_batch_ledger"):
            injected.append(True)
            raise OSError("injected ledger failure after records commit")
        return request(query, data)

    with monkeypatch.context() as patch:
        patch.setattr(store, "_request", fail_ledger)
        with pytest.raises(OSError, match="injected ledger failure"):
            store.ingest_batch("sensor-1", "batch-1", records)
    assert injected == [True]
    assert request("SELECT count() FROM flow_records").strip() == b"2"
    assert request("SELECT count() FROM flow_batch_ledger").strip() == b"0"
    assert store.ingest_batch("sensor-1", "batch-1", records) == (True, 2)
    assert request("SELECT count() FROM flow_records").strip() == b"4"
    assert snapshot_records(store, "sensor-1") == [json.dumps(item, sort_keys=True)] * 2


def test_equal_records_from_different_batches_remain_distinct(
    store: NativeClickHouseFlowStore,
) -> None:
    item = record()
    for batch_id in ("batch-1", "batch-2"):
        assert store.ingest_batch("sensor-1", batch_id, [item]) == (True, 1)
    assert snapshot_records(store, "sensor-1") == [json.dumps(item, sort_keys=True)] * 2


def test_lost_ledger_reply_retries_as_duplicate_without_new_records(
    store: NativeClickHouseFlowStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = record()
    request = store._request
    injected = []

    def lose_reply(query: str, data: bytes = b"") -> bytes:
        output = request(query, data)
        if query.startswith("INSERT INTO flow_batch_ledger"):
            injected.append(True)
            raise OSError("injected reply loss after ledger commit")
        return output

    with monkeypatch.context() as patch:
        patch.setattr(store, "_request", lose_reply)
        with pytest.raises(OSError, match="injected reply loss"):
            store.ingest_batch("sensor-1", "batch-1", [item])
    assert injected == [True]
    assert request("SELECT count() FROM flow_batch_ledger").strip() == b"1"
    assert store.ingest_batch("sensor-1", "batch-1", [item]) == (False, 1)
    assert request("SELECT count() FROM flow_records").strip() == b"1"
    assert snapshot_records(store, "sensor-1") == [json.dumps(item, sort_keys=True)]


def test_snapshot_is_invariant_across_background_merge_and_late_data(
    store: NativeClickHouseFlowStore,
) -> None:
    item = record()
    store.ingest_batch("sensor-1", "batch-1", [item])
    store._request("TRUNCATE TABLE flow_batch_ledger")
    store.ingest_batch("sensor-1", "batch-1", [item])
    before = snapshot_records(store, "sensor-1")
    assert before == [json.dumps(item, sort_keys=True)]
    store._request(f"SYSTEM START MERGES {store.database}.flow_records")
    store._request("OPTIMIZE TABLE flow_records FINAL")
    assert snapshot_records(store, "sensor-1") == before
    now = datetime.now(UTC)
    frozen = store.snapshot(["sensor-1"], now - timedelta(minutes=1), now + timedelta(minutes=1))
    store.ingest_batch("sensor-1", "batch-2", [item])
    assert frozen.records == (item,)
    assert snapshot_records(store, "sensor-1") == before * 2


def test_conflicting_payload_is_not_silently_collapsed_before_merge(
    store: NativeClickHouseFlowStore,
) -> None:
    item = record()
    changed = dict(item, total_bytes=120)
    store.ingest_batch("sensor-1", "batch-1", [item])
    store._request("TRUNCATE TABLE flow_batch_ledger")
    store.ingest_batch("sensor-1", "batch-1", [changed])
    assert snapshot_records(store, "sensor-1") == sorted(
        json.dumps(value, sort_keys=True) for value in (item, changed)
    )


def test_snapshot_keeps_sensor_and_time_bounds_with_escaped_keys(
    store: NativeClickHouseFlowStore,
) -> None:
    sensor = "sensor'\\snow-雪"
    item = record(sensor)
    foreign = dict(item, sensor_id=sensor + "-foreign")
    outside = dict(item, timestamp=(datetime.now(UTC) - timedelta(days=1)).isoformat())
    store.ingest_batch(sensor, "batch'\\key", [item, outside])
    store.ingest_batch(foreign["sensor_id"], "batch'\\key", [foreign])
    assert snapshot_records(store, sensor) == [json.dumps(item, sort_keys=True)]
    assert snapshot_records(store, foreign["sensor_id"]) == [json.dumps(foreign, sort_keys=True)]
    assert snapshot_records(store) == []


def test_distinct_capacity_failure_does_not_return_partial_snapshot(
    store: NativeClickHouseFlowStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = record()
    store.ingest_batch("sensor-1", "batch-1", [item, item])
    request = store._request
    injected = []

    def constrained_query(query: str, data: bytes = b"") -> bytes:
        if query.startswith("SELECT data FROM"):
            injected.append(True)
            query = query.replace("SETTINGS ", "SETTINGS max_rows_in_distinct=1, ", 1)
        return request(query, data)

    monkeypatch.setattr(store, "_request", constrained_query)
    with pytest.raises(subprocess.CalledProcessError) as failure:
        snapshot_records(store, "sensor-1")
    assert injected == [True]
    assert b"SET_SIZE_LIMIT_EXCEEDED" in failure.value.stderr


def delivery_batch(*, repeated: bool = False) -> DecodedDeliveryBatch:
    body = (Path(__file__).parent / "fixtures/flow_batch_delivery/go-wire-v1.json").read_bytes()
    sensor = "sensor-a"
    if repeated:
        # Synthetic equal records in different slots, inside the test table's TTL.
        raw = json.loads(body)
        sensor = "sensor'\\snow-雪"
        raw["records"][0].update(sensor_id=sensor, timestamp=datetime.now(UTC).isoformat())
        raw["records"] *= 3
        body = json.dumps(raw).encode()
    return decode_delivery_batch(
        body,
        hashlib.sha256(body).hexdigest(),
        expected_sensor_id=sensor,
        max_body_bytes=len(body),
    )


def test_exact_go_delivery_does_not_enter_legacy_window(store: NativeClickHouseFlowStore):
    batch = delivery_batch()
    ref = batch.commitment()
    row = json.loads(batch.projected_records[0])
    at = datetime.fromisoformat(row["timestamp"])
    assert store.read_delivery(ref) is None
    store.put_delivery(ref, batch)
    assert store.read_delivery(ref) == batch.projected_records
    assert store.snapshot([ref.sensor_id], at, at).records == ()
    assert store.ingest_batch(ref.sensor_id, ref.batch_id, [row]) == (True, 1)
    assert store.snapshot([ref.sensor_id], at, at).records == (row,)
    assert store.read_delivery(ref) == batch.projected_records


def test_overlap_reports_only_legacy_sensors_crossing_start(store: NativeClickHouseFlowStore):
    at = datetime.now(UTC).replace(microsecond=123456)
    prior = at - timedelta(seconds=2)
    for backend in (MemoryFlowStore(), store):
        for sensor, duration in (("one", 2.0), ("two", 1.999999), ("other", 4.0)):
            row = dict(
                record(), sensor_id=sensor, timestamp=prior.isoformat(), duration_seconds=duration
            )
            assert backend.ingest_batch(sensor, "span", [row]) == (True, 1)
        assert backend.overlapping_sensors(["one", "two"], at) == {"one"}
        assert backend.snapshot(["one", "two"], at, at).records == ()


def test_scoped_legacy_overlap_matches_memory(store: NativeClickHouseFlowStore) -> None:
    edge = datetime(2100, 1, 1, tzinfo=UTC)
    labels = {
        "selected": [("OUTBOUND", "TcP")],
        "split": [("INBOUND", "TCP"), ("OUTBOUND", "UDP")],
        "other": [("BIDIRECTIONAL", "UDP")],
        "custom": [("UNKNOWN", "sCtP")],
        "unicode": [("OUTBOUND", "ß")],
    }
    cases = [
        ({"directions": ["OUTBOUND"], "protocols": ["tcp"]}, {"selected"}),
        ({"directions": ["INBOUND"]}, {"split"}),
        ({"protocols": ["sctp", "SS"]}, {"custom", "unicode"}),
        ({"protocols": ["unsupported"]}, set()),
        ({"directions": [], "protocols": []}, set(labels)),
    ]
    for backend in (MemoryFlowStore(), store):
        for sensor, pairs in labels.items():
            rows = [
                dict(
                    record(sensor),
                    timestamp="2099-12-31T23:59:59.999999999Z",
                    duration_seconds=1e-9,
                    direction=direction,
                    protocol=protocol,
                )
                for direction, protocol in pairs
            ]
            assert backend.ingest_batch(sensor, "scope", rows) == (True, len(rows))
        assert backend.overlapping_sensors(list(labels), edge) == set(labels)
        for capture, expected in cases:
            scope = CaptureScope.from_capture(capture)
            assert backend.overlapping_sensors(list(labels), edge, scope=scope) == expected


def test_snapshot_matches_memory_at_each_microsecond_boundary(store: NativeClickHouseFlowStore):
    at = datetime.now(UTC).replace(microsecond=123456)
    edge = at + timedelta(microseconds=1)
    times = [at - timedelta(microseconds=1), at, edge, edge + timedelta(microseconds=1)]
    rows = [dict(record(), timestamp=stamp.isoformat()) for stamp in times]
    memory = MemoryFlowStore()
    for backend in (memory, store):
        assert backend.ingest_batch("sensor-1", "microsecond-boundary", rows) == (True, 4)
    expected = memory.snapshot(["sensor-1"], at, edge).records
    assert expected == tuple(rows[1:3])
    actual = store.snapshot(["sensor-1"], at, edge).records
    assert sorted(actual, key=lambda item: item["timestamp"]) == list(expected)


def test_legacy_nanosecond_edges_match_memory(store: NativeClickHouseFlowStore):
    # Use a fixed future partition inside the TTL and DateTime ranges.
    edge = datetime(2100, 1, 1, tzinfo=UTC)
    rows = {
        "touch": ("2099-12-31T16:59:59.999999999-07:00", 1e-9),
        "short": ("2099-12-31T23:59:59.9999999Z", 99e-9),
        "cross": ("2100-01-01T05:29:59.99999999+05:30", 11e-9),
        "long_short": ("2099-09-07T06:13:19.999999999Z", 10000000.0),
        "long_touch": ("2099-09-07T06:13:20.000000000Z", 10000000.0),
        "exact": ("2100-01-01T00:00:00Z", 0.0),
        "after": ("2100-01-01T00:00:00.000000001Z", 0.0),
    }
    for backend in (MemoryFlowStore(), store):
        for sensor, (stamp, duration) in rows.items():
            row = dict(record(sensor), timestamp=stamp, duration_seconds=duration)
            assert backend.ingest_batch(sensor, "nano", [row]) == (True, 1)
        assert backend.overlapping_sensors(list(rows), edge) == {"touch", "cross", "long_touch"}
        (item,) = backend.snapshot(list(rows), edge, edge).records
        assert item["sensor_id"] == "exact"


def test_exact_capture_time_survives_clickhouse_readback(store: NativeClickHouseFlowStore):
    raw = json.loads(FIXTURE.read_bytes())
    stamp = "2099-12-31T16:59:59.999999999-07:00"
    raw["records"][0].update(timestamp=stamp)
    body = json.dumps(raw).encode()
    batch = decode_delivery_batch(
        body,
        hashlib.sha256(body).hexdigest(),
        expected_sensor_id="sensor-a",
        max_body_bytes=len(body),
        preserve_capture_time=True,
    )
    ref = batch.commitment()
    assert json.loads(batch.projected_records[0])["timestamp"] == stamp
    for backend in (MemoryFlowStore(), store):
        backend.put_delivery(ref, batch)
        assert backend.read_delivery(ref) == batch.projected_records
        assert not backend.overlapping_sensors([ref.sensor_id], datetime(2100, 1, 1, tzinfo=UTC))


def test_exact_retry_restores_only_missing_rows_after_lost_reply(
    store: NativeClickHouseFlowStore, monkeypatch: pytest.MonkeyPatch
):
    batch = delivery_batch(repeated=True)
    ref = batch.commitment()
    request = store._request
    writes = []

    def partial_write(query: str, data: bytes = b"") -> bytes:
        if not query.startswith("INSERT INTO flow_records"):
            return request(query, data)
        writes.append(data)
        if len(writes) == 1:
            first, _, last = data.splitlines(keepends=True)
            request(query, first + last)
            raise OSError("interrupted delivery")
        request(query, data)
        raise OSError("lost insert response")

    with monkeypatch.context() as patch:
        patch.setattr(store, "_request", partial_write)
        with pytest.raises(OSError, match="interrupted delivery"):
            store.put_delivery(ref, batch)
        with pytest.raises(BatchIntegrityError):
            store.read_delivery(ref)
        with pytest.raises(OSError, match="lost insert response"):
            store.put_delivery(ref, batch)
        store.put_delivery(ref, batch)
    assert len(writes) == 2
    assert json.loads(writes[1])["record_index"] == 1
    assert request("SELECT count() FROM flow_records").strip() == b"3"
    assert request("SELECT count() FROM flow_batch_ledger").strip() == b"0"
    assert store.read_delivery(ref) == batch.projected_records
    # Another writer saw the same absence before insert: duplicate physical rows.
    request("INSERT INTO flow_records FORMAT JSONEachRow", writes[0])
    assert request("SELECT count() FROM flow_records").strip() == b"6"
    assert store.read_delivery(ref) == batch.projected_records
    request(f"SYSTEM START MERGES {store.database}.flow_records")
    request("OPTIMIZE TABLE flow_records FINAL")
    assert store.read_delivery(ref) == batch.projected_records


def test_interrupted_response_after_native_commit_retries_without_reinserting(
    store: NativeClickHouseFlowStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    batch = delivery_batch(repeated=True)
    ref = batch.commitment()
    request = store._request
    interrupted = IncompleteRead(b"")

    def lose_insert_reply(query: str, data: bytes = b"") -> bytes:
        result = request(query, data)
        if query.startswith("INSERT INTO flow_records"):
            raise interrupted
        return result

    monkeypatch.setattr(store, "_request", lose_insert_reply)
    with pytest.raises(OSError) as failure:
        store.put_delivery(ref, batch)
    assert failure.value.__cause__ is interrupted
    store.put_delivery(ref, batch)
    assert store.read_delivery(ref) == batch.projected_records
    assert request("SELECT count() FROM flow_records").strip() == b"3"


def test_exact_conflict_before_merge_is_never_repaired(store: NativeClickHouseFlowStore):
    batch = delivery_batch(repeated=True)
    ref = batch.commitment()
    store.put_delivery(ref, batch)
    store._request(
        "INSERT INTO flow_records SELECT sensor_id, batch_id, record_index, timestamp, "
        "concat(data, ' '), ingested_at FROM flow_records WHERE record_index=1"
    )
    with pytest.raises(BatchIntegrityError):
        store.read_delivery(ref)
    with pytest.raises(BatchIntegrityError):
        store.put_delivery(ref, batch)
    assert store._request("SELECT count() FROM flow_records").strip() == b"4"


@pytest.mark.parametrize("backend", ["memory", "sqlite"])
def test_reserved_batch_recovers_after_native_commit_without_insert_reply(
    store: NativeClickHouseFlowStore, backend: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = MemoryRepository() if backend == "memory" else SQLiteRepository(tmp_path / "jobs.db")
    request = store._request
    writes = []

    def lose_reply(query: str, data: bytes = b"") -> bytes:
        result = request(query, data)
        if query.startswith("INSERT INTO flow_records"):
            writes.append(query)
            raise OSError("reply lost after native insert")
        return result

    with closing(repo):
        job, ledger, stream, batch = opened(repo)
        with monkeypatch.context() as patch:
            patch.setattr(store, "_request", lose_reply)
            with pytest.raises(OSError, match="reply lost after native insert"):
                ledger.deliver(batch, store)
        assert len(writes) == 1
        assert store.read_delivery(batch.commitment()) == batch.projected_records
        pending = private_rows(repo, job["id"])
        assert [v["state"] for k, v in pending.items() if k.startswith("slot/")] == ["RESERVED"]
        with closing(repo.for_background_worker()) as recovery:
            retry = CaptureDeliveryStore(recovery, job["id"])
            assert not retry.deliver(batch, store).duplicate
            assert retry.deliver(batch, store).duplicate
            with pytest.raises(BatchIntegrityError, match="conflict"):
                retry.deliver(decoded(FIXTURE.read_bytes() + b" "), store)
        verified = private_rows(repo, job["id"])
        assert verified["stream/" + stream.stream_epoch]["conflicted"] is True
        assert [v["state"] for k, v in verified.items() if k.startswith("slot/")] == ["VERIFIED"]
        assert request("SELECT count() FROM flow_records").strip() == b"1"
        assert request("SELECT count() FROM flow_batch_ledger").strip() == b"0"
        assert repo.get_job(job["id"]) == job
