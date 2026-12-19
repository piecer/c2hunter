"""Internal opt-in custody decoding; not authentication, persistence or ACKs.

Batch IDs remain producer-asserted identities, never recalculated from Python's
normalized records. Memory is linear in the batch; a 64 MiB whole-pipeline bound
is not established. A storage reference is not a repository reservation.
"""

import hashlib
import json
import math
import re
from dataclasses import dataclass, fields
from typing import Any, NoReturn, cast

from c2hunter_analysis.protocol_observations import ObservationBudget

from ._capture_time import capture_record, submicrosecond_ns
from .schemas import FlowBatchCreate

PROJECTION_VERSION = "flow-records-projection-v1"
_CAPTURE_PROJECTION = "flow-records-projection-ns-v1"
DELIVERY_KEY_PREFIX = "delivery/v1/"  # '/' is outside the legacy public batch ID alphabet.
_HEX64 = re.compile(r"[0-9a-f]{64}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ORIGIN_KEYS = {"version", "capture_id", "boot_id", "stream_epoch", "sequence"}
_ROOT_KEYS = {"batch_id", "records", "delivery"}
_WHITESPACE = re.compile(r"[ \t\r\n]*")


@dataclass(frozen=True, slots=True)
class DeliveryOrigin:
    version: str
    capture_id: str
    boot_id: str
    stream_epoch: str
    sequence: int


class BatchIntegrityError(ValueError):
    """The records do not match the independently retained batch reference."""


@dataclass(frozen=True, slots=True)
class BatchCommitment:
    """Row-free identity to retain separately from the canonical FlowStore records."""

    sensor_id: str
    batch_id: str
    origin: DeliveryOrigin
    wire_sha256: str
    storage_sha256: str
    projection_version: str
    record_count: int
    projected_bytes: int

    def __post_init__(self) -> None:
        if type(self.sensor_id) is not str or not self.sensor_id:
            raise BatchIntegrityError("invalid commitment sensor")
        if (
            self.projection_version not in (PROJECTION_VERSION, _CAPTURE_PROJECTION)
            or type(self.origin) is not DeliveryOrigin
        ):
            raise BatchIntegrityError("unsupported commitment metadata")
        for value in (self.batch_id, self.wire_sha256, self.storage_sha256):
            if type(value) is not str or not _HEX64.fullmatch(value):
                raise BatchIntegrityError("invalid commitment identifier")
        # Match FlowBatchCreate.records; a count is not a byte budget.
        if type(self.record_count) is not int or not 1 <= self.record_count <= 100_000:
            raise BatchIntegrityError("invalid commitment record count")
        if type(self.projected_bytes) is not int or self.projected_bytes < self.record_count:
            raise BatchIntegrityError("invalid commitment byte count")
        try:
            _origin({f.name: getattr(self.origin, f.name) for f in fields(DeliveryOrigin)})
        except ValueError as exc:
            raise BatchIntegrityError("invalid commitment origin") from exc

    @property
    def physical_key(self) -> str:
        identity = (
            self.sensor_id,
            self.batch_id,
            self.origin.version,
            self.origin.capture_id,
            self.origin.boot_id,
            self.origin.stream_epoch,
            self.origin.sequence,
            self.wire_sha256,
            self.storage_sha256,
            self.projection_version,
            self.record_count,
            self.projected_bytes,
        )
        encoded = json.dumps(identity, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        digest = hashlib.sha256(b"c2hunter/flow-key-v1\x00" + encoded).hexdigest()
        return DELIVERY_KEY_PREFIX + digest

    def verify_projection(self, rows: tuple[str, ...]) -> None:
        if type(rows) is not tuple or len(rows) != self.record_count:
            raise BatchIntegrityError("invalid projection shape or count")
        if any(type(row) is not str or not row.isascii() for row in rows):
            raise BatchIntegrityError("invalid projection encoding")
        if (
            sum(map(len, rows)) != self.projected_bytes
            or _projection_hash(rows, self.projection_version) != self.storage_sha256
        ):
            raise BatchIntegrityError("projection does not match commitment")
        for row in rows:
            record = json.loads(row)
            if not isinstance(record, dict) or record.get("sensor_id") != self.sensor_id:
                raise BatchIntegrityError("projection sensor mismatch")


@dataclass(frozen=True, slots=True)
class DecodedDeliveryBatch:
    """Immutable commitments; none authenticates a sender or promises durability."""

    sensor_id: str
    batch_id: str
    origin: DeliveryOrigin
    wire_sha256: str
    storage_sha256: str
    projection_version: str
    record_count: int
    projected_records: tuple[str, ...]

    def commitment(self) -> BatchCommitment:
        return BatchCommitment(
            sensor_id=self.sensor_id,
            batch_id=self.batch_id,
            origin=self.origin,
            wire_sha256=self.wire_sha256,
            storage_sha256=self.storage_sha256,
            projection_version=self.projection_version,
            record_count=self.record_count,
            projected_bytes=sum(map(len, self.projected_records)),  # ASCII projection
        )

    def verify_for(self, ref: BatchCommitment) -> None:
        ref.verify_projection(self.projected_records)
        if self.commitment() != ref:
            raise BatchIntegrityError("delivery does not match commitment")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _nonfinite(token: str) -> NoReturn:
    raise ValueError("JSON numbers must be finite")


def _finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        _nonfinite(token)
    return value


def _uuid(value: object) -> str:
    if not isinstance(value, str) or not _UUID.fullmatch(value):
        raise ValueError("delivery ID must be lowercase UUID text")
    return value


def _origin(value: object) -> DeliveryOrigin:
    if not isinstance(value, dict) or value.keys() != _ORIGIN_KEYS:
        raise ValueError("delivery requires exact origin keys")
    if value["version"] != "flow-batch-custody-v1":
        raise ValueError("unsupported delivery version")
    sequence = value["sequence"]
    if type(sequence) is not int or not 1 <= sequence <= 9007199254740991:
        raise ValueError("delivery sequence must be an unsigned safe positive integer token")
    return DeliveryOrigin(
        version=value["version"],
        capture_id=_uuid(value["capture_id"]),
        boot_id=_uuid(value["boot_id"]),
        stream_epoch=_uuid(value["stream_epoch"]),
        sequence=sequence,
    )


def _project(
    batch: FlowBatchCreate, sources: list[dict[str, Any]] | None
) -> tuple[tuple[str, ...], str]:
    # The original v1 projection is a committed microsecond representation.
    # Use a separate internal hash domain only when capture needs finer time.
    version = PROJECTION_VERSION
    rows = []
    for index, record in enumerate(batch.records):
        tail = submicrosecond_ns(sources[index]["timestamp"]) if sources is not None else 0
        if tail:
            version = _CAPTURE_PROJECTION
        row = capture_record(record, tail)
        rows.append(
            json.dumps(
                row, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
            )
        )
    return tuple(rows), version


def _projection_hash(rows: tuple[str, ...], version: str) -> str:
    digest = hashlib.sha256(f"c2hunter/{version}\x00".encode("ascii"))
    digest.update(len(rows).to_bytes(8, "big"))
    for row in rows:
        encoded = row.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    return digest.hexdigest()


def _check_body(body: bytes, wire_sha256: str, max_body_bytes: int) -> None:
    if type(max_body_bytes) is not int or max_body_bytes <= 0:
        raise ValueError("body budget must be a positive integer")
    if type(body) is not bytes:
        raise ValueError("body must be immutable bytes")
    if len(body) > max_body_bytes:
        raise ValueError("body exceeds caller budget")
    if not isinstance(wire_sha256, str) or not _HEX64.fullmatch(wire_sha256):
        raise ValueError("invalid wire SHA256 token")
    if hashlib.sha256(body).hexdigest() != wire_sha256:
        raise ValueError("wire SHA256 mismatch")


def _skip_space(text: str, position: int) -> int:
    match = _WHITESPACE.match(text, position)
    if match is None:
        raise ValueError("invalid JSON cursor")
    return match.end()


def _after(text: str, position: int, token: str) -> int:
    position = _skip_space(text, position)
    if text[position : position + 1] != token:
        raise ValueError("invalid JSON root punctuation")
    return _skip_space(text, position + 1)


def _check_origin_span(text: str, start: int, end: int) -> None:
    # Opening through closing brace, excluding colon/outer whitespace, like Go.
    # Cap characters first so the temporary UTF-8 encoding is at most 16 KiB.
    if end - start > 4096 or len(text[start:end].encode("utf-8")) > 4096:
        raise ValueError("delivery wire object exceeds 4096 bytes")


def _decode_root(text: str) -> dict[str, object]:
    """Decode each of three root values once, retaining one generic record graph."""
    decoder = json.JSONDecoder(
        object_pairs_hook=_unique_object,
        parse_constant=_nonfinite,
        parse_float=_finite_float,
    )
    position = _after(text, 0, "{")
    root: dict[str, object] = {}
    for _ in range(3):
        key, end = decoder.raw_decode(text, position)
        if not isinstance(key, str) or key not in _ROOT_KEYS:
            raise ValueError("unknown JSON root member")
        if key in root:
            raise ValueError("duplicate JSON root member")
        start = _after(text, end, ":")
        value, end = decoder.raw_decode(text, start)
        if key == "delivery":
            _check_origin_span(text, start, end)
        root[key] = value
        position = _skip_space(text, end)
        if text[position : position + 1] == "}":
            break
        position = _after(text, position, ",")
    else:
        raise ValueError("batch requires exactly three root members")
    if _after(text, position, "}") != len(text):
        raise ValueError("trailing JSON data")
    if root.keys() != _ROOT_KEYS:
        raise ValueError("batch requires exact root keys")
    return root


def _check_capture_observations(records: object) -> None:
    budget = ObservationBudget()
    if isinstance(records, list):
        for row in records:
            if isinstance(row, dict) and "c2_observation" in row:
                if budget.admit(row).kind != "AGGREGATE":
                    raise ValueError("LIVE observations require AGGREGATE")


def decode_delivery_batch(
    body: bytes,
    wire_sha256: str,
    *,
    expected_sensor_id: str,
    max_body_bytes: int,
    preserve_capture_time: bool = False,
) -> DecodedDeliveryBatch:
    """Decode custody requests, not legacy batches.

    The original model projection is stable for v1 verification. LIVE ingestion
    opts into an exact time source before any window decisions are made.
    """
    _check_body(body, wire_sha256, max_body_bytes)
    try:
        raw = _decode_root(body.decode("utf-8"))
    except RecursionError as exc:
        raise ValueError("JSON nesting exceeds the parser limit") from exc
    if not isinstance(raw["batch_id"], str) or not _HEX64.fullmatch(raw["batch_id"]):
        raise ValueError("invalid batch ID")
    origin = _origin(raw["delivery"])
    del raw["delivery"]
    _check_capture_observations(raw["records"])
    batch = FlowBatchCreate.model_validate(raw)
    if not isinstance(expected_sensor_id, str) or not expected_sensor_id:
        raise ValueError("expected sensor ID must be nonempty text")
    if any(record.sensor_id != expected_sensor_id for record in batch.records):
        raise ValueError("record sensor ID does not match caller")
    sources = cast(list[dict[str, Any]], raw["records"]) if preserve_capture_time else None
    rows, version = _project(batch, sources)
    return DecodedDeliveryBatch(
        sensor_id=expected_sensor_id,
        batch_id=batch.batch_id,
        origin=origin,
        wire_sha256=wire_sha256,
        storage_sha256=_projection_hash(rows, version),
        projection_version=version,
        record_count=len(rows),
        projected_records=rows,
    )
