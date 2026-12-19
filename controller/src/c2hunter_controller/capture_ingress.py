"""Authenticated sensor data plane. Hash the original bytes before projection."""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Annotated, Any, Literal, cast

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError

from ._capture_time import capture_record, submicrosecond_ns
from .api_errors import ApiError
from .capture_census import StreamIdentity
from .capture_delivery_store import OBSERVATION_VERSION, CaptureDeliveryStore, ExactFlowStore
from .flow_batch_delivery import _unique_object, _uuid, decode_delivery_batch
from .schemas import FlowBatchCreate
from .storage import FlowStore

VERSION = "flow-batch-custody-v1"
CONTROL = "X-C2Hunter-Flow-Control"
WIRE = "X-C2Hunter-Flow-Wire-SHA256"
MAX_WIRE_BYTES = 64 * 1024 * 1024
Count = Annotated[int, Field(ge=0, le=9_007_199_254_740_991)]


def _timestamp(value: str) -> str:
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|\+00:00)", value):
        raise ValueError("UTC timestamp required")
    datetime.fromisoformat(value)
    return value


Instant = Annotated[str, Field(max_length=48), AfterValidator(_timestamp)]


class StreamControl(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    version: Literal["flow-batch-custody-v1"]
    capture_id: str
    boot_id: str
    stream_epoch: str


class StreamOpen(StreamControl):
    interface: str = Field(min_length=1, max_length=15)
    config_version: int = Field(gt=0)
    started_at: Instant


class StreamEnd(StreamControl):
    final_sequence: Count
    ended_at: Instant
    stop_reason: Literal["END_TIME", "MAX_PACKETS", "MAX_BYTES", "CANCELLED", "ERROR"]
    kernel_drops: Count | None
    pcap_drops: Count | None
    queue_losses: Count | None
    spool_losses: Count | None


def batch_schema() -> dict[str, Any]:
    legacy = FlowBatchCreate.model_json_schema(ref_template="#/components/schemas/{model}")
    legacy.pop("$defs", None)
    origin = StreamControl.model_json_schema()
    origin["properties"]["sequence"] = {"type": "integer", "minimum": 1, "maximum": 2**53 - 1}
    origin["required"].append("sequence")
    custody = {
        **legacy,
        "title": "DeliveryBatch",
        "required": [*legacy["required"], "delivery"],
        "properties": {
            **legacy["properties"],
            "delivery": origin,
            "batch_id": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
        },
    }
    bodies = [legacy, custody, StreamOpen.model_json_schema(), StreamEnd.model_json_schema()]
    return {
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {"schema": {"oneOf": bodies}},
            },
        }
    }


def observation_boot(request: Request) -> str | None:
    headers = request.headers
    boots = headers.getlist("X-C2Hunter-Observation-Boot")
    if (
        len(boots) != 1
        or len(headers.getlist("X-Sensor-Token")) != 1
        or headers.getlist("X-C2Hunter-Delivery") != [VERSION]
        or headers.getlist("X-C2Hunter-Observation") != [OBSERVATION_VERSION]
    ):
        return None
    try:
        return _uuid(boots[0])
    except ValueError:
        return None


def negotiate(
    repo: Any,
    sensor: dict[str, Any],
    jobs: list[dict[str, Any]],
    version: str | None,
    *,
    observation_boot: str | None = None,
) -> dict[str, Any]:
    if version != VERSION:
        return {}
    try:
        return _assign(repo, sensor, jobs, observation_boot)
    except ValueError as exc:
        raise ApiError(409, "CAPTURE_CHANGED", "Capture assignment changed") from exc


def _assign(
    repo: Any, sensor: dict[str, Any], jobs: list[dict[str, Any]], boot: str | None
) -> dict[str, Any]:
    # Keep both established capture_jobs shapes exact. Bind selectors by the
    # offered capture identity, never by the order of concurrent assignments.
    scopes = {}
    grants = {}
    for job in jobs:
        ledger = CaptureDeliveryStore(repo, job["job_id"])
        capture_id, grant = ledger.offer_assignment(
            sensor["sensor_id"], sensor["config_version"], boot
        )
        scopes[capture_id] = job.pop("scope")
        if grant is not None:
            grants[capture_id] = grant
        job.update(capture_id=capture_id, delivery_version=VERSION)
    return {"capture_scopes": scopes, **({"observation_grants": grants} if grants else {})}


async def read_batch(request: Request) -> bytes:
    for header in (CONTROL, WIRE, "X-Sensor-Token"):
        if len(request.headers.getlist(header)) > 1:
            raise ApiError(422, "INVALID_FLOW_HEADER", "Ambiguous sensor header")
    if CONTROL in request.headers and WIRE in request.headers:
        raise ApiError(422, "INVALID_FLOW_HEADER", "Ambiguous delivery type")
    limit = 4096 if CONTROL in request.headers else MAX_WIRE_BYTES
    if CONTROL not in request.headers and WIRE not in request.headers:
        return await request.body()
    body = bytearray()
    async for part in request.stream():
        if len(part) > limit - len(body):
            raise ApiError(413, "FLOW_TOO_LARGE", "Delivery body exceeds byte budget")
        body.extend(part)
    return bytes(body)


def _legacy_payload(body: bytes) -> Any:
    raw = json.loads(body)
    records = raw.get("records") if isinstance(raw, dict) else None
    # Reject even null on flow records, not a counter name in the open tcp_flags map.
    if isinstance(records, list) and any(
        isinstance(row, dict) and "c2_observation" in row for row in records
    ):
        raise ApiError(422, "INVALID_DELIVERY", "Observations require negotiated delivery")
    return raw


def _legacy(flows: FlowStore, sensor_id: str, body: bytes) -> dict[str, Any]:
    try:
        raw = _legacy_payload(body)
        payload = FlowBatchCreate.model_validate(raw)
    except ValidationError as exc:
        raise RequestValidationError(
            [{**e, "loc": ("body", *e["loc"])} for e in exc.errors(include_url=False)]
        ) from exc
    except (ValueError, RecursionError) as exc:
        raise ApiError(422, "VALIDATION_ERROR", "Invalid JSON") from exc
    if any(record.sensor_id != sensor_id for record in payload.records):
        raise ApiError(422, "SENSOR_ID_MISMATCH", "flow record sensor_id가 경로와 다릅니다")
    records = [
        capture_record(record, submicrosecond_ns(source["timestamp"]))
        for record, source in zip(payload.records, raw["records"], strict=True)
    ]
    accepted, count = flows.ingest_batch(sensor_id, payload.batch_id, records)
    return {
        "batch_id": payload.batch_id,
        "accepted": accepted,
        "duplicate": not accepted,
        "record_count": count,
    }


def _control(kind: str, body: bytes) -> StreamOpen | StreamEnd:
    try:
        values = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_object)
    except RecursionError as exc:
        raise ValueError("invalid control JSON") from exc
    if kind == "open":
        return StreamOpen.model_validate(values)
    if kind == "end":
        return StreamEnd.model_validate(values)
    raise ValueError("unsupported control")


def _record_control(repo: Any, stream: StreamIdentity, report: StreamOpen | StreamEnd) -> None:
    ledger = CaptureDeliveryStore(repo, stream.capture_id)
    if isinstance(report, StreamOpen):
        ledger.open_stream(
            stream,
            interface=report.interface,
            config_version=report.config_version,
            started_at=report.started_at,
        )
    else:
        ledger.declare_end(stream, report.final_sequence, report=report.model_dump(mode="json"))


def ingest(
    repo: Any, flows: FlowStore, sensor_id: str, body: bytes, control: str | None, wire: str | None
) -> dict[str, Any]:
    if wire is None and control is None:
        return _legacy(flows, sensor_id, body)
    try:
        if control is not None:
            report = _control(control, body)
            stream = StreamIdentity(
                sensor_id, report.capture_id, report.boot_id, report.stream_epoch
            )
        else:
            batch = decode_delivery_batch(
                body,
                wire or "",
                expected_sensor_id=sensor_id,
                max_body_bytes=MAX_WIRE_BYTES,
                preserve_capture_time=True,
            )
    except ValueError as exc:
        raise ApiError(422, "INVALID_DELIVERY", "Invalid capture delivery") from exc
    try:
        if control is not None:
            _record_control(repo, stream, report)
            return {"accepted": True, "stream_epoch": stream.stream_epoch, "control": control}
        verified = CaptureDeliveryStore(repo, batch.origin.capture_id).deliver(
            batch, cast(ExactFlowStore, flows)
        )
    except ValueError as exc:
        raise ApiError(409, "DELIVERY_CONFLICT", "Capture or delivery conflict") from exc
    except OSError as exc:
        raise ApiError(503, "DELIVERY_PENDING", "Delivery not confirmed") from exc
    return {
        "batch_id": batch.batch_id,
        "accepted": not verified.duplicate,
        "duplicate": verified.duplicate,
        "record_count": batch.record_count,
        "custody": {"version": VERSION, "wire_sha256": batch.wire_sha256},
    }
