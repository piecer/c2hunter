"""Transport-level contract for exact ClickHouse batch storage; no external DB."""

import base64
import hashlib
import io
import json
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime
from http.client import HTTPException, HTTPResponse, IncompleteRead
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

import pytest

from c2hunter_controller.flow_batch_delivery import BatchIntegrityError, decode_delivery_batch
from c2hunter_controller.storage import ClickHouseFlowStore

FIXTURE = Path(__file__).parent / "fixtures/flow_batch_delivery/go-wire-v1.json"


def decoded(body):
    return decode_delivery_batch(
        body,
        hashlib.sha256(body).hexdigest(),
        expected_sensor_id="sensor-a",
        max_body_bytes=len(body),
    )


def go_batch():
    return decoded(FIXTURE.read_bytes())


def repeated_batch():
    raw = json.loads(FIXTURE.read_bytes())
    raw["records"] *= 3
    return decoded(json.dumps(raw).encode())


def frame(index, row):
    return str(index).encode() + b"\t" + base64.b64encode(row.encode("ascii")) + b"\n"


class DeliveryStore(ClickHouseFlowStore):
    def __init__(self, *responses):
        super().__init__("http://localhost:8123", snapshot_max_threads=2)
        self._initialized = True
        self.requests = []
        self.responses = iter(responses)

    def _delivery_response(self, query, data=b""):
        self.requests.append((query, data))
        response = next(self.responses)
        if isinstance(response, BaseException):
            raise response
        return io.BytesIO(response)

    def _request(self, query, data=b""):
        self.requests.append((query, data))
        assert query.startswith("SELECT data FROM")
        return b""


def test_exact_read_and_new_write_use_original_projection_not_legacy_ledger():
    batch = go_batch()
    ref = batch.commitment()
    row = batch.projected_records[0]
    store = DeliveryStore(b"", b"", b"", frame(0, row), frame(0, row))
    assert store.read_delivery(ref) is None
    store.put_delivery(ref, batch)
    assert store.read_delivery(ref) == (row,)
    store.put_delivery(ref, batch)
    assert len(store.requests) == 5
    query = store.requests[0][0]
    assert ref.physical_key in query and "sensor-a" in query
    assert "DISTINCT" in query and "ORDER BY record_index" in query
    assert "LIMIT 2" in query and "max_threads=2" in query
    assert "timestamp" not in query
    assert_delivery_insert(store.requests[2], ref, row)


def assert_delivery_insert(request, ref, row):
    insert, data = request
    assert insert.startswith("INSERT INTO flow_records")
    saved = json.loads(data)
    assert saved["batch_id"] == ref.physical_key
    assert saved["record_index"] == 0 and saved["sensor_id"] == ref.sensor_id
    assert saved["data"] == row
    assert saved["timestamp"] == "2026-12-18 07:00:00.123456"


def test_legacy_snapshot_excludes_unverified_delivery_namespace():
    store = DeliveryStore()
    at = datetime.fromisoformat("2026-12-18T00:00:00+00:00")
    store.snapshot(["sensor-a"], at, at)
    assert "NOT startsWith(batch_id, 'delivery/v1/')" in store.requests[0][0]


def test_partial_projection_needs_replay_and_only_missing_index_is_inserted():
    batch = repeated_batch()
    ref = batch.commitment()
    row = batch.projected_records[0]
    partial = frame(0, row) + frame(2, row)
    store = DeliveryStore(partial, partial, b"", b"".join(frame(i, row) for i in range(3)))
    with pytest.raises(BatchIntegrityError):
        store.read_delivery(ref)
    store.put_delivery(ref, batch)
    assert json.loads(store.requests[2][1])["record_index"] == 1
    assert store.read_delivery(ref) == batch.projected_records


def test_conflicting_same_size_data_is_not_replaced():
    batch = go_batch()
    ref = batch.commitment()
    changed = batch.projected_records[0].replace('"total_bytes":121', '"total_bytes":122')
    store = DeliveryStore(frame(0, changed), frame(0, changed))
    with pytest.raises(BatchIntegrityError):
        store.read_delivery(ref)
    with pytest.raises(BatchIntegrityError):
        store.put_delivery(ref, batch)
    assert all(query.startswith("SELECT") for query, _ in store.requests)


def test_wrong_commitment_cannot_touch_backend():
    batch = go_batch()
    store = DeliveryStore()
    with pytest.raises(BatchIntegrityError):
        store.put_delivery(replace(batch.commitment(), wire_sha256="0" * 64), batch)
    assert not store.requests


def test_lost_insert_reply_needs_exact_readback_not_another_insert():
    batch = go_batch()
    ref = batch.commitment()
    existing = frame(0, batch.projected_records[0])
    store = DeliveryStore(b"", OSError("lost reply"), existing, existing)
    with pytest.raises(OSError, match="lost reply"):
        store.put_delivery(ref, batch)
    store.put_delivery(ref, batch)
    assert store.read_delivery(ref) == batch.projected_records
    assert sum(query.startswith("INSERT") for query, _ in store.requests) == 1


@pytest.mark.parametrize("bad", [b"0\t***\n", b"0\tYWJj", b"00\tYWJj\n", b"1\tYQ==\n"])
def test_invalid_frame_never_triggers_a_repair_write(bad):
    batch = go_batch()
    store = DeliveryStore(bad)
    with pytest.raises(BatchIntegrityError):
        store.put_delivery(batch.commitment(), batch)
    assert len(store.requests) == 1


def test_duplicate_index_and_wrong_order_are_rejected_even_for_identical_rows():
    batch = repeated_batch()
    row = batch.projected_records[0]
    for order in [(0, 0, 2), (0, 2, 1)]:
        store = DeliveryStore(b"".join(frame(i, row) for i in order))
        with pytest.raises(BatchIntegrityError, match="index"):
            store.read_delivery(batch.commitment())


class MeteredResponse(io.BytesIO):
    status = 200

    def __init__(self, data, missing=0):
        super().__init__(data)
        self.length = len(data) + missing
        self.limits = []

    def readline(self, limit=-1):
        assert limit > 0
        self.limits.append(limit)
        line = super().readline(limit)
        self.length -= len(line)
        return line

    def read(self, size=-1):
        assert size > 0
        data = super().read(size)
        self.length -= len(data)
        return data


def test_http_read_is_byte_limited_checks_eof_and_closes_stream():
    batch = go_batch()
    ref = batch.commitment()
    response = MeteredResponse(frame(0, batch.projected_records[0]))
    store = ClickHouseFlowStore("http://localhost:8123", timeout=4.0)
    store._initialized = True
    with patch("urllib.request.build_opener") as build:
        build.return_value.open.return_value = response
        assert store.read_delivery(ref) == batch.projected_records
    request = build.return_value.open.call_args.args[0]
    params = parse_qs(urlsplit(request.full_url).query)
    assert params["wait_end_of_query"] == ["1"]
    assert "max_execution_time=4" in params["query"][0]
    assert response.closed
    assert response.limits == [4 * ((ref.projected_bytes + 2) // 3) + 12, 12]


@pytest.mark.parametrize("present", [True, False])
def test_incomplete_http_reply_is_neither_missing_nor_verified(present):
    batch = go_batch()
    response = MeteredResponse(frame(0, batch.projected_records[0]) if present else b"", missing=5)
    store = ClickHouseFlowStore("http://localhost:8123")
    store._initialized = True
    with patch("urllib.request.build_opener") as build:
        build.return_value.open.return_value = response
        with pytest.raises(OSError, match="incomplete"):
            store.read_delivery(batch.commitment())
    assert response.closed


@contextmanager
def delivery_http_reply(body, missing=0):
    headers = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body) + missing}\r\n\r\n"
    stream = io.BytesIO(headers.encode("ascii") + body)
    sock = Mock()
    sock.makefile.return_value = stream
    response = HTTPResponse(sock)
    response.begin()
    store = ClickHouseFlowStore("http://localhost:8123")
    store._initialized = True
    with patch("urllib.request.build_opener") as build:
        build.return_value.open.return_value = response
        yield store, response
    build.return_value.open.assert_called_once()
    request = build.return_value.open.call_args.args[0]
    assert parse_qs(urlsplit(request.full_url).query)["query"][0].startswith("SELECT")
    assert response.closed and stream.closed


@pytest.mark.parametrize("operation", ["read", "put"])
@pytest.mark.parametrize(
    ("missing", "error", "message"),
    [(1, OSError, "incomplete"), (0, BatchIntegrityError, "framing")],
)
def test_http_delivery_missing_lf(operation, missing, error, message):
    batch = go_batch()
    body = frame(0, batch.projected_records[0])[:-1]
    with delivery_http_reply(body, missing) as (store, response):
        with pytest.raises(error, match=message):
            if operation == "read":
                store.read_delivery(batch.commitment())
            else:
                store.put_delivery(batch.commitment(), batch)
        assert response.length == missing


def test_http_delivery_line_limit_is_not_premature_eof():
    batch = go_batch()
    ref = batch.commitment()
    limit = 4 * ((ref.projected_bytes + 2) // 3) + 12
    body = frame(0, batch.projected_records[0])[:-1].ljust(limit, b"A") + b"\n"
    with delivery_http_reply(body) as (store, response):
        with pytest.raises(BatchIntegrityError, match="framing"):
            store.read_delivery(ref)
        assert response.length == 1


@pytest.mark.parametrize("present", [True, False])
def test_http_delivery_complete_response(present):
    batch = go_batch()
    body = frame(0, batch.projected_records[0]) if present else b""
    with delivery_http_reply(body) as (store, response):
        expected = batch.projected_records if present else None
        assert store.read_delivery(batch.commitment()) == expected
        assert response.length == 0


def test_exact_read_respects_existing_memory_ceiling_before_query():
    ref = go_batch().commitment()
    store = DeliveryStore(b"")
    store.snapshot_max_memory_bytes = ref.projected_bytes - 1
    with pytest.raises(BatchIntegrityError, match="budget"):
        store.read_delivery(ref)
    assert not store.requests


def test_write_blocks_preserve_indices_without_joining_the_whole_batch():
    batch = repeated_batch()
    ref = batch.commitment()
    store = DeliveryStore(b"", b"", b"", b"")
    store.snapshot_max_memory_bytes = ref.projected_bytes
    store.put_delivery(ref, batch)
    blocks = [data for query, data in store.requests if query.startswith("INSERT")]
    assert len(blocks) > 1
    assert all(len(block) <= ref.projected_bytes for block in blocks)
    items = [json.loads(line) for block in blocks for line in block.splitlines()]
    assert [item["record_index"] for item in items] == [0, 1, 2]
    assert tuple(item["data"] for item in items) == batch.projected_records


def test_expired_read_is_not_an_empty_batch():
    store = DeliveryStore(b"")
    ref = go_batch().commitment()
    with patch("c2hunter_controller.storage.time.monotonic", side_effect=[1.0, 6.0]):
        with pytest.raises(TimeoutError):
            store.read_delivery(ref)


def test_oversize_row_refuses_instead_of_returning_a_prefix():
    batch = go_batch()
    store = DeliveryStore(frame(0, batch.projected_records[0] + " " * 32))
    with pytest.raises(BatchIntegrityError):
        store.read_delivery(batch.commitment())


def test_incomplete_insert_response_is_propagated_and_both_streams_close():
    batch = go_batch()
    first, second = MeteredResponse(b""), MeteredResponse(b"", missing=1)
    store = ClickHouseFlowStore("http://localhost:8123")
    store._initialized = True
    with patch("urllib.request.build_opener") as build:
        build.return_value.open.side_effect = [first, second]
        with pytest.raises(OSError, match="incomplete"):
            store.put_delivery(batch.commitment(), batch)
    assert first.closed and second.closed


def truncated_insert_reply():
    sock = Mock()
    sock.makefile.return_value = io.BufferedReader(
        io.BytesIO(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n")
    )
    response = HTTPResponse(sock)
    response.begin()
    return response


def test_chunked_insert_interruption_preserves_cause_and_closes_both_responses():
    batch = go_batch()
    first, second = MeteredResponse(b""), truncated_insert_reply()
    store = ClickHouseFlowStore("http://localhost:8123")
    store._initialized = True
    with patch("urllib.request.build_opener") as build:
        build.return_value.open.side_effect = [first, second]
        with pytest.raises(OSError) as failure:
            store.put_delivery(batch.commitment(), batch)
    assert isinstance(failure.value.__cause__, IncompleteRead)
    assert first.closed and second.closed
    request = build.return_value.open.call_args.args[0]
    assert parse_qs(urlsplit(request.full_url).query)["query"][0].startswith("INSERT")


@pytest.mark.parametrize("phase", ["open", "read", "close"])
@pytest.mark.parametrize("error_type", [HTTPException, RuntimeError])
def test_insert_wraps_only_http_transport_failures(phase, error_type):
    batch = go_batch()
    error = error_type("interrupted")
    response = MeteredResponse(b"")
    if phase == "open":
        response = error
    else:
        setattr(response, phase, Mock(side_effect=error))
    store = ClickHouseFlowStore("http://localhost:8123")
    store._initialized = True
    with patch("urllib.request.build_opener") as build:
        build.return_value.open.side_effect = [MeteredResponse(b""), response]
        with pytest.raises(OSError if error_type is HTTPException else RuntimeError) as failure:
            store.put_delivery(batch.commitment(), batch)
    if error_type is HTTPException:
        assert failure.value.__cause__ is error
    else:
        assert failure.value is error


def test_http_error_status_does_not_signal_absence():
    response = MeteredResponse(b"")
    response.status = 204
    store = ClickHouseFlowStore("http://localhost:8123")
    store._initialized = True
    with patch("urllib.request.build_opener") as build:
        build.return_value.open.return_value = response
        with pytest.raises(OSError, match="status"):
            store.read_delivery(go_batch().commitment())
    assert response.closed
