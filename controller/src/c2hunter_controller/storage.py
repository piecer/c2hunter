from __future__ import annotations

import base64
import json
import math
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Iterator
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from http.client import HTTPException
from typing import Any, BinaryIO, Protocol, cast

from ._capture_time import crosses_start, within_window
from .flow_batch_delivery import (
    DELIVERY_KEY_PREFIX,
    BatchCommitment,
    BatchIntegrityError,
    DecodedDeliveryBatch,
)
from .live_capture_scope import CaptureScope


@dataclass(frozen=True)
class FlowSnapshot:
    dataset_id: str
    records: tuple[dict[str, Any], ...]


class FlowStore(Protocol):
    def ready(self) -> bool: ...

    def ingest_batch(
        self, sensor_id: str, batch_id: str, records: list[dict[str, Any]]
    ) -> tuple[bool, int]: ...

    def snapshot(self, sensor_ids: list[str], start: datetime, end: datetime) -> FlowSnapshot: ...


class MemoryFlowStore:
    """Explicit test/compatibility adapter."""

    def __init__(self) -> None:
        self.continuity_id = str(uuid.uuid4())
        self._records: list[dict[str, Any]] = []
        self._batches: dict[tuple[str, str], int] = {}
        self._delivery_rows: dict[tuple[str, str], tuple[str, ...]] = {}
        self._delivery_count = 0
        self._lock = threading.RLock()

    @property
    def record_count(self) -> int:
        with self._lock:
            return len(self._records) + self._delivery_count

    def put_delivery(self, ref: BatchCommitment, batch: DecodedDeliveryBatch) -> None:
        batch.verify_for(ref)
        key = (ref.sensor_id, ref.physical_key)
        with self._lock:
            if key not in self._delivery_rows:
                self._delivery_rows[key] = batch.projected_records
                self._delivery_count += len(batch.projected_records)
                return
            existing = self._delivery_rows[key]
        ref.verify_projection(existing)

    def read_delivery(self, ref: BatchCommitment) -> tuple[str, ...] | None:
        with self._lock:
            key = (ref.sensor_id, ref.physical_key)
            if key not in self._delivery_rows:
                return None
            rows = self._delivery_rows[key]
        # The tuple and its entries are immutable; hashing need not block ingestion.
        ref.verify_projection(rows)
        return rows

    def ready(self) -> bool:
        return True

    def ingest_batch(
        self, sensor_id: str, batch_id: str, records: list[dict[str, Any]]
    ) -> tuple[bool, int]:
        key = (sensor_id, batch_id)
        with self._lock:
            if key in self._batches:
                return False, self._batches[key]
            copied = deepcopy(records)
            self._records.extend(copied)
            self._batches[key] = len(copied)
            return True, len(copied)

    def overlapping_sensors(
        self, sensor_ids: list[str], start: datetime, scope: CaptureScope | None = None
    ) -> set[str]:
        """Presence only: an earlier aggregate cannot supply an in-window count."""
        crossing = (
            row
            for row in self._records
            if row["sensor_id"] in sensor_ids
            and crosses_start(row["timestamp"], start, row.get("duration_seconds", 0))
        )
        return _overlap_ids(crossing, scope)

    def snapshot(self, sensor_ids: list[str], start: datetime, end: datetime) -> FlowSnapshot:
        selected = []
        for record in self._records:
            if record["sensor_id"] in sensor_ids and within_window(record["timestamp"], start, end):
                selected.append(deepcopy(record))
        return FlowSnapshot(str(uuid.uuid4()), tuple(selected))


class _NoDeliveryRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class ClickHouseFlowStore:
    """HTTP ClickHouse adapter with a durable batch ledger and logical record deduplication."""

    def __init__(
        self,
        url: str,
        *,
        database: str = "c2hunter",
        username: str = "default",
        password: str = "",
        timeout: float = 5.0,
        snapshot_max_threads: int = 4,
        snapshot_max_memory_bytes: int = 2 * 1024 * 1024 * 1024,
        flow_retention_days: int = 30,
    ) -> None:
        self.url = url.rstrip("/")
        parsed_url = urllib.parse.urlsplit(self.url)
        if parsed_url.scheme not in {"http", "https"} or parsed_url.hostname is None:
            raise ValueError("ClickHouse URL must use HTTP or HTTPS")
        self.database = database
        self.username = username
        self.password = password
        self.timeout = timeout
        self.snapshot_max_threads = max(1, int(snapshot_max_threads))
        self.snapshot_max_memory_bytes = max(1, int(snapshot_max_memory_bytes))
        self.flow_retention_days = max(1, int(flow_retention_days))
        self._initialized = False

    def _prepare_request(self, query: str, data: bytes, *, wait: bool) -> urllib.request.Request:
        params = {"database": self.database, "query": query}
        if wait:
            params["wait_end_of_query"] = "1"
        parameters = urllib.parse.urlencode(params)
        request = urllib.request.Request(  # noqa: S310 -- base URL validated at construction
            f"{self.url}/?{parameters}", data=data, method="POST"
        )
        if self.username:
            request.add_header("X-ClickHouse-User", self.username)
            request.add_header("X-ClickHouse-Key", self.password)
        return request

    def _request(self, query: str, data: bytes = b"") -> bytes:
        request = self._prepare_request(query, data, wait=False)
        with urllib.request.urlopen(  # noqa: S310 -- request URL uses validated base URL
            request, timeout=self.timeout
        ) as response:
            return cast(bytes, response.read())

    def _delivery_response(self, query: str, data: bytes = b"") -> BinaryIO:
        request = self._prepare_request(query, data, wait=True)
        opener = urllib.request.build_opener(_NoDeliveryRedirect())
        try:
            response = opener.open(request, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            exc.close()
            raise
        if response.status != 200:
            response.close()
            raise OSError("unexpected ClickHouse delivery status")
        return cast(BinaryIO, response)

    def _initialize(self) -> None:
        self._request(f"CREATE DATABASE IF NOT EXISTS {self.database}")
        self._request(
            "CREATE TABLE IF NOT EXISTS flow_batch_ledger ("
            "sensor_id String, batch_id String, record_count UInt32, "
            "ingested_at DateTime64(6, 'UTC') "
            ") ENGINE=ReplacingMergeTree(ingested_at) "
            "PARTITION BY toYYYYMM(ingested_at) "
            "ORDER BY (sensor_id,batch_id) "
            f"TTL toDateTime(ingested_at) + INTERVAL {self.flow_retention_days} DAY DELETE"
        )
        self._request(
            "CREATE TABLE IF NOT EXISTS flow_records ("
            "sensor_id String, batch_id String, record_index UInt32, "
            "timestamp DateTime64(6, 'UTC'), "
            "data String, ingested_at DateTime64(6, 'UTC')"
            ") ENGINE=ReplacingMergeTree(ingested_at) "
            "PARTITION BY toYYYYMM(timestamp) "
            "ORDER BY (sensor_id,timestamp,batch_id,record_index) "
            f"TTL toDateTime(timestamp) + INTERVAL {self.flow_retention_days} DAY DELETE"
        )
        self._initialized = True

    def _ensure_initialized(self) -> None:
        if not self._initialized:
            self._initialize()

    def ready(self) -> bool:
        try:
            self._ensure_initialized()
            return self._request("SELECT 1").strip() == b"1"
        except OSError:
            return False

    def ingest_batch(
        self, sensor_id: str, batch_id: str, records: list[dict[str, Any]]
    ) -> tuple[bool, int]:
        self._ensure_initialized()
        escaped_sensor = _clickhouse_literal(sensor_id)
        escaped_batch = _clickhouse_literal(batch_id)
        existing = self._request(
            "SELECT record_count FROM flow_batch_ledger "  # noqa: S608 -- escaped literals only
            f"WHERE sensor_id={escaped_sensor} AND batch_id={escaped_batch} "
            "ORDER BY ingested_at DESC LIMIT 1"
        ).strip()
        if existing:
            return False, int(existing)
        now = _clickhouse_datetime(datetime.now(UTC))
        rows = []
        for index, record in enumerate(records):
            normalized = deepcopy(record)
            timestamp = normalized["timestamp"]
            if isinstance(timestamp, datetime):
                normalized["timestamp"] = timestamp.isoformat()
            rows.append(
                json.dumps(
                    {
                        "sensor_id": sensor_id,
                        "batch_id": batch_id,
                        "record_index": index,
                        "timestamp": _clickhouse_datetime(timestamp),
                        "data": json.dumps(normalized, separators=(",", ":")),
                        "ingested_at": now,
                    },
                    separators=(",", ":"),
                )
            )
        if rows:
            self._request(
                "INSERT INTO flow_records FORMAT JSONEachRow", ("\n".join(rows) + "\n").encode()
            )
        ledger = json.dumps(
            {
                "sensor_id": sensor_id,
                "batch_id": batch_id,
                "record_count": len(records),
                "ingested_at": now,
            },
            separators=(",", ":"),
        ).encode()
        self._request("INSERT INTO flow_batch_ledger FORMAT JSONEachRow", ledger)
        return True, len(records)

    def _delivery_rows(self, ref: BatchCommitment) -> dict[int, str]:
        try:
            return self._fetch_delivery_rows(ref)
        except HTTPException as exc:
            raise OSError("ClickHouse delivery read failed") from exc

    def _fetch_delivery_rows(self, ref: BatchCommitment) -> dict[int, str]:
        if ref.projected_bytes > self.snapshot_max_memory_bytes:
            raise BatchIntegrityError("delivery exceeds snapshot byte budget")
        timeout = float(self.timeout)
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("invalid delivery timeout")
        self._ensure_initialized()
        deadline = time.monotonic() + timeout
        # Only escaped strings and bounded numeric settings enter this query.
        query = (
            "SELECT DISTINCT record_index,base64Encode(data) FROM flow_records "  # noqa: S608
            f"PREWHERE sensor_id={_clickhouse_literal(ref.sensor_id)} "
            f"AND batch_id={_clickhouse_literal(ref.physical_key)} "
            f"ORDER BY record_index LIMIT {ref.record_count + 1} "
            f"SETTINGS max_threads={self.snapshot_max_threads}, "
            f"max_memory_usage={self.snapshot_max_memory_bytes}, "
            f"max_execution_time={timeout},timeout_overflow_mode='throw',"
            "distinct_overflow_mode='throw',sort_overflow_mode='throw',"
            "result_overflow_mode='throw',read_overflow_mode='throw' FORMAT TabSeparated"
        )
        with self._delivery_response(query) as response:
            return _read_delivery_rows(response, ref, deadline)

    def read_delivery(self, ref: BatchCommitment) -> tuple[str, ...] | None:
        indexed = self._delivery_rows(ref)
        if not indexed:
            return None
        rows = tuple(indexed.values())
        ref.verify_projection(rows)
        return rows

    def put_delivery(self, ref: BatchCommitment, batch: DecodedDeliveryBatch) -> None:
        """Restore missing indices only. A put is not a verified receipt."""
        batch.verify_for(ref)
        existing = self._delivery_rows(ref)
        rows = batch.projected_records
        if any(rows[i] != row for i, row in existing.items()):
            raise BatchIntegrityError("conflicting delivery projection")
        if len(existing) == ref.record_count:
            return
        target = min(self.snapshot_max_memory_bytes, 1 << 20)
        for data in _delivery_blocks(ref, rows, existing, target):
            self._insert_delivery_block(data)

    def _insert_delivery_block(self, data: bytes) -> None:
        query = "INSERT INTO flow_records FORMAT JSONEachRow"
        try:
            with self._delivery_response(query, data) as reply:
                if reply.read(1):
                    raise OSError("unexpected ClickHouse delivery write response")
                _check_delivery_eof(reply)
        except HTTPException as exc:
            # A commit may have succeeded. Leave the reservation pending for readback.
            raise OSError("ClickHouse delivery write failed") from exc

    def overlapping_sensors(
        self, sensor_ids: list[str], start: datetime, scope: CaptureScope | None = None
    ) -> set[str]:
        if not sensor_ids:
            return set()
        self._ensure_initialized()
        sensors = ",".join(_clickhouse_literal(item) for item in sensor_ids)
        projection, limits = _overlap_projection(scope, self.snapshot_max_memory_bytes)
        # FlowRecord bounds duration at one year. Do not hydrate pre-window records.
        lower = _clickhouse_literal((start - timedelta(days=365)).isoformat())
        edge = _clickhouse_literal(start.isoformat())
        # The UTC index is floored to microseconds; data keeps the offset and
        # the remaining 1-3 digits. Subtract in integers before comparing seconds.
        remainder = (
            "toInt64(rightPad(extract(JSONExtractString(data,'timestamp'),"
            "'[.,][0-9]{6}([0-9]{1,3})'),3,'0'))"
        )
        gap_ns = (
            f"(dateDiff('microsecond',timestamp,parseDateTime64BestEffort({edge}, 6, 'UTC')) "
            f"* 1000 - {remainder})"
        )
        # Subsecond durations may use exponent notation. Longer normalized
        # durations use plain decimal, and a year in ns exceeds Float64 precision.
        duration = "JSONExtractFloat(data,'duration_seconds')"
        duration_ns = "toDecimal128OrZero(JSONExtractRaw(data,'duration_seconds'),9) * 1000000000"
        query = (
            f"SELECT DISTINCT {projection} FROM flow_records "  # noqa: S608 -- fixed columns
            f"PREWHERE sensor_id IN ({sensors}) "
            f"AND NOT startsWith(batch_id, '{DELIVERY_KEY_PREFIX}') "
            f"AND timestamp >= parseDateTime64BestEffort({lower}, 6, 'UTC') "
            f"AND timestamp < parseDateTime64BestEffort({edge}, 6, 'UTC') "
            f"WHERE if({duration} < 1, {gap_ns} / 1000000000 <= {duration}, "
            f"{gap_ns} <= {duration_ns}) "
            f"SETTINGS max_threads={self.snapshot_max_threads}, "
            f"max_memory_usage={self.snapshot_max_memory_bytes}, {limits}"
            "distinct_overflow_mode='throw' FORMAT JSONEachRow"
        )
        crossing = (json.loads(line) for line in self._request(query).splitlines() if line)
        return _overlap_ids(crossing, scope)

    def snapshot(self, sensor_ids: list[str], start: datetime, end: datetime) -> FlowSnapshot:
        self._ensure_initialized()
        if not sensor_ids:
            return FlowSnapshot(str(uuid.uuid4()), ())
        sensors = ",".join(_clickhouse_literal(item) for item in sensor_ids)
        # Both inclusive bounds must match flow_records.timestamp, not the
        # parser's default millisecond precision.
        lower = _clickhouse_literal(start.isoformat())
        upper = _clickhouse_literal(end.isoformat())
        query = (
            "SELECT data FROM (SELECT DISTINCT "  # noqa: S608 -- escaped literals only
            "sensor_id,timestamp,batch_id,record_index,data "
            "FROM flow_records PREWHERE sensor_id IN ("
            f"{sensors}) AND NOT startsWith(batch_id, '{DELIVERY_KEY_PREFIX}') AND timestamp >= "
            f"parseDateTime64BestEffort({lower}, 6, 'UTC') "
            f"AND timestamp <= parseDateTime64BestEffort({upper}, 6, 'UTC')) "
            f"SETTINGS max_threads={self.snapshot_max_threads}, "
            f"max_memory_usage={self.snapshot_max_memory_bytes}, "
            "distinct_overflow_mode='throw' FORMAT JSONEachRow"
        )
        raw = self._request(query).decode()
        # An indexed row equal to the upper bound may actually start just after it.
        records = _snapshot_records(raw, start, end)
        return FlowSnapshot(str(uuid.uuid4()), records)


def _overlap_ids(rows: Iterator[dict[str, Any]], scope: CaptureScope | None) -> set[str]:
    return {row["sensor_id"] for row in rows if scope is None or scope.matches(row)}


def _overlap_projection(scope: CaptureScope | None, max_bytes: int) -> tuple[str, str]:
    if scope is None:
        return "sensor_id", ""
    # Keep the same literal and Unicode matching as the upper edge. Neither the
    # protocol vocabulary nor the request list is bounded by the Go wire labels.
    columns = "sensor_id,JSONExtractString(data,'direction') AS direction"
    if scope.requested_protocols:
        columns += ",JSONExtractString(data,'protocol') AS protocol"
    # Reject excessive distinct labels instead of silently qualifying a prefix.
    limits = (
        f"max_result_rows=65536, max_result_bytes={min(max_bytes, 16 << 20)}, "
        "result_overflow_mode='throw', "
    )
    return columns, limits


def _snapshot_records(raw: str, start: datetime, end: datetime) -> tuple[dict[str, Any], ...]:
    candidates = (json.loads(json.loads(line)["data"]) for line in raw.splitlines() if line)
    return tuple(row for row in candidates if within_window(row["timestamp"], start, end))


def _delivery_blocks(
    ref: BatchCommitment, rows: tuple[str, ...], existing: dict[int, str], target: int
) -> Iterator[bytes]:
    """Bound write buffering by a block or one complete, already admitted row."""
    now = _clickhouse_datetime(datetime.now(UTC))
    key = ref.physical_key
    block = bytearray()
    for index, row in enumerate(rows):
        if index in existing:
            continue
        line = _delivery_line(ref.sensor_id, key, index, row, now)
        if block and len(block) + len(line) > target:
            yield bytes(block)
            block.clear()
        if len(line) > target:
            yield line
        else:
            block.extend(line)
    if block:
        yield bytes(block)


def _delivery_line(sensor: str, key: str, index: int, row: str, now: str) -> bytes:
    item = {
        "sensor_id": sensor,
        "batch_id": key,
        "record_index": index,
        "timestamp": _clickhouse_datetime(json.loads(row)["timestamp"]),
        "data": row,
        "ingested_at": now,
    }
    return json.dumps(item, separators=(",", ":")).encode("ascii") + b"\n"


def _check_delivery_eof(response: BinaryIO) -> None:
    # HTTPResponse.readline can reach EOF before the advertised Content-Length.
    if getattr(response, "length", None) not in (None, 0):
        raise OSError("incomplete ClickHouse delivery response")


def _read_delivery_rows(
    response: BinaryIO, ref: BatchCommitment, deadline: float
) -> dict[int, str]:
    # Base64 keeps backend data inside a single frame even if a row is damaged.
    remaining = ref.projected_bytes
    rows: dict[int, str] = {}
    last = -1
    while True:
        # Base64 plus UInt32 decimal index (at most ten digits), TAB and LF.
        limit = 4 * ((remaining + 2) // 3) + 12
        line = response.readline(limit)
        if time.monotonic() >= deadline:
            raise TimeoutError("ClickHouse delivery read expired")
        # A short unterminated line signals EOF; a full buffer may just hit the limit.
        if len(line) < limit and not line.endswith(b"\n"):
            _check_delivery_eof(response)
        if not line:
            return rows
        raw_index, _, payload = line.partition(b"\t")
        if not raw_index.isdigit() or len(raw_index) > 10 or not payload.endswith(b"\n"):
            raise BatchIntegrityError("invalid delivery framing")
        index = int(raw_index)
        if raw_index != str(index).encode("ascii") or not last < index < ref.record_count:
            raise BatchIntegrityError("invalid delivery index")
        try:
            raw = base64.b64decode(payload[:-1], validate=True)
            rows[index] = raw.decode("ascii")
        except ValueError as exc:
            raise BatchIntegrityError("invalid delivery encoding") from exc
        remaining -= len(raw)
        if remaining < 0:
            raise BatchIntegrityError("delivery exceeds projected bytes")
        last = index


def _clickhouse_literal(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _clickhouse_datetime(value: str | datetime) -> str:
    parsed = datetime.fromisoformat(value) if isinstance(value, str) else value
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S.%f")
