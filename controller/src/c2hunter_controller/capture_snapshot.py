"""Select verified rows for one LIVE job. Final publication still needs a repository CAS."""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from http.client import HTTPException
from typing import Any, cast
from uuid import uuid4

from ._capture_delivery_rows import PAGE_SIZE, DeliveryRows, transaction
from ._capture_time import instant, within_window
from .api_errors import ApiError
from .capture_census import CensusSlot, StreamIdentity, summarize_stream
from .capture_delivery_store import (
    CaptureChanged,
    CaptureDeliveryStore,
    ExactFlowStore,
    _Fence,
    _head,
    _job,
)
from .capture_limits import _record_packets, limit_flow_records
from .flow_batch_delivery import BatchIntegrityError
from .live_capture_policy import capture_participant_sensor_ids
from .live_capture_scope import CaptureScope
from .storage import ClickHouseFlowStore, FlowSnapshot, FlowStore, MemoryFlowStore

Row = dict[str, Any]
LOSSES = ("kernel_drops", "pcap_drops", "queue_losses", "spool_losses")


@dataclass(frozen=True, slots=True)
class CaptureDataset:
    revision: int | None
    snapshot: FlowSnapshot
    delivery: Row
    inherited_legacy_loss: int = 0


def _revision(rows: DeliveryRows, job: Row) -> int | None:
    current = _job(rows, job["id"], draining=True)
    if any(current[k] != job[k] for k in ("status", "dataset_id", "end_time", "sensor_ids")):
        raise CaptureChanged("stale capture lifecycle")
    if rows.get("capture") is None:
        return None
    return int(_head(rows, current, job["id"])["revision"])


def _members(ledger: CaptureDeliveryStore, job: Row, revision: int) -> Iterator[Row]:
    after = "stream/"
    while True:
        with transaction(ledger.repository, ledger.job_id) as rows:
            if _revision(rows, job) != revision:
                raise CaptureChanged("stale stream membership")
            page = rows.page(after, "stream/~")
        for key, member in page:
            if key != "stream/" + member["binding"]["identity"]["stream_epoch"]:
                raise BatchIntegrityError("invalid stream key")
            yield member
            after = key
        if len(page) < PAGE_SIZE:
            return


def _inside(record: Row, start: datetime, end: datetime) -> bool:
    return within_window(record["timestamp"], start, end, record.get("duration_seconds", 0))


@dataclass(slots=True)
class _Selection:
    flows: FlowStore
    start: datetime
    end: datetime
    records: list[Row]
    scope: CaptureScope
    legacy_packets: int = 0

    def accepts(self, record: Row) -> bool:
        return self.scope.matches(record) and _inside(record, self.start, self.end)

    def collect(self, slots: Iterator[CensusSlot], detail: Row) -> Iterator[CensusSlot]:
        for slot in slots:
            if slot.state == "VERIFIED":
                ref = slot.commitment
                try:
                    data = cast(ExactFlowStore, self.flows).read_delivery(ref)
                    if data is None:
                        raise BatchIntegrityError("verified batch no longer available")
                    ref.verify_projection(data)
                except (OSError, BatchIntegrityError):
                    detail["unavailable_records"] += ref.record_count
                    yield slot
                    continue
                for line in data:
                    record = json.loads(line)
                    if self.accepts(record):
                        self.records.append(record)
                    else:
                        detail["excluded_records"] += 1
            yield slot

    def stream(self, ledger: CaptureDeliveryStore, fence: _Fence, member: Row) -> Row:
        binding = member["binding"]
        identity = StreamIdentity(**binding["identity"])
        report = member.get("report", {})
        detail = {
            "interface": binding["interface"],
            "boot_id": identity.boot_id,
            "stream_epoch": identity.stream_epoch,
            "started_at": binding.get("started_at"),
            "ended_at": report.get("ended_at"),
            "stop_reason": report.get("stop_reason"),
            "config_version": binding["version"],
            "conflict": member["conflicted"],
            "final_sequence": member.get("final_sequence"),
            "excluded_records": 0,
            "unavailable_records": 0,
            **{field: report.get(field) for field in LOSSES},
        }
        slots = self.collect(ledger._slots(identity, fence), detail)
        stats = summarize_stream(
            identity, slots, final_sequence=detail["final_sequence"], conflicted=detail["conflict"]
        )
        detail.update(asdict(stats))
        detail["status"] = _stream_status(detail, self.start, self.end)
        return detail

    def legacy(self, sensors: dict[str, Row], job: Row, offers: dict[str, Row | None]) -> None:
        # An offer without an open is missing delivery, not an ambient source.
        legacy = {sid for sid, offer in offers.items() if offer is None}
        if not legacy:
            return
        if job["status"] in {"COMPLETED", "PARTIALLY_COMPLETED"}:
            self.frozen_legacy(sensors, job, legacy)
            return
        ids = sorted(legacy)
        snap = self.flows.snapshot(ids, self.start, self.end)
        if isinstance(self.flows, MemoryFlowStore | ClickHouseFlowStore):
            for sid in self.flows.overlapping_sensors(ids, self.start, scope=self.scope):
                sensors[sid]["legacy_overlap"] = True
        for row in snap.records:
            if not self.scope.matches(row):
                continue
            if _inside(row, self.start, self.end):
                self._append_legacy(row)
            else:
                sensors[row["sensor_id"]]["legacy_overlap"] = True

    def _append_legacy(self, row: Row) -> None:
        self.records.append(row)
        self.legacy_packets += _record_packets(row)

    def frozen_legacy(self, sensors: dict[str, Row], job: Row, legacy: set[str]) -> None:
        # Never requery ambient data when refreshing an exact peer.
        for row in job["flow_records"]:
            if row["sensor_id"] in legacy and self.scope.matches(row):
                self._append_legacy(dict(row))
        for prior in job["capture_delivery"]["sensors"]:
            if prior["sensor_id"] in legacy:
                sensors[prior["sensor_id"]]["legacy_overlap"] = prior["legacy_overlap"]


def _account_legacy(job: Row, offers: dict[str, Row | None], delivery: Row, available: int) -> int:
    """Freeze the scoped legacy count before the cap; only its lost tail is inherited."""
    if (
        delivery["revision"] is None
        or None not in offers.values()
        or not job.get("capture", {}).get("max_packets")
    ):
        return 0
    prior = job.get("capture_delivery", {})
    limit = job.get("capture_limit", {})
    discarded = limit.get("discarded_packets", 0) if isinstance(limit, dict) else None
    if type(discarded) is not int or discarded < 0:
        raise ValueError("invalid frozen packet loss")
    # Exact rows precede legacy rows. A surviving legacy row proves all loss
    # was legacy. Without one, an older freeze may have no recoverable split.
    maximum = available + discarded
    minimum = maximum if available else 0
    if "legacy_observed_packets" not in prior and minimum != maximum:
        raise ValueError("missing legacy packet accounting")
    observed = prior.get("legacy_observed_packets", maximum)
    if type(observed) is not int or not minimum <= observed <= maximum:
        raise ValueError("inconsistent legacy packet accounting")
    delivery["legacy_observed_packets"] = observed
    return observed - available


def _stream_status(detail: Row, start: datetime, end: datetime) -> str:
    gaps = (
        "conflict",
        "excluded_records",
        "unavailable_records",
        "missing_sequences",
        "reserved_slots",
    )
    if any(detail[k] for k in (*gaps, *LOSSES)):
        return "PARTIAL"
    opened, closed = detail["started_at"], detail["ended_at"]
    if opened and instant(opened) > (start, 0):
        return "PARTIAL"
    if closed and (instant(closed) < (end, 0) or detail["stop_reason"] != "END_TIME"):
        return "PARTIAL"
    if not opened or not closed:
        return "UNCONFIRMED"
    if not detail["declared_range_verified"] or any(detail[k] is None for k in LOSSES):
        return "UNCONFIRMED"
    return "COMPLETE"


def _combine(statuses: list[str]) -> str:
    if "PARTIAL" in statuses:
        return "PARTIAL"
    if not statuses or "UNCONFIRMED" in statuses:
        return "UNCONFIRMED"
    return "COMPLETE"


def _summarize(sensor: Row, assignment: Row | None) -> None:
    streams = sensor["streams"]
    interfaces = {row["interface"] for row in streams}
    expected = set(assignment["interfaces"]) if assignment else set()
    sensor["missing_interfaces"] = sorted(expected - interfaces)
    sensor["verified_records"] = (
        sum(row["verified_records"] for row in streams) if streams else None
    )
    statuses = [row["status"] for row in streams]
    if not assignment or expected != interfaces:
        statuses.append("UNCONFIRMED")
    if assignment and (assignment.get("changed") or len(interfaces) != len(streams)):
        statuses.append("PARTIAL")
    sensor["status"] = _combine(statuses)


def _settled(ledger: CaptureDeliveryStore, job: Row, revision: int) -> bool:
    with transaction(ledger.repository, ledger.job_id) as rows:
        expected = {
            (sid, interface)
            for sid in capture_participant_sensor_ids(job)
            if (offer := rows.get("offer/" + sid)) is not None
            for interface in offer["interfaces"]
        }
    # The count is only a scheduling hint. Publication verifies every sequence and row.
    for member in _members(ledger, job, revision):
        binding = member["binding"]
        if not member.get("report") or member["final_sequence"] != member.get("verified_count", 0):
            return False
        expected.discard((binding["identity"]["sensor_id"], binding["interface"]))
    return not expected


def drain_due(repo: Any, job: Row, now: datetime, grace: int) -> bool:
    """Never restart a drain clock on retries or a controller restart."""
    boundary = datetime.fromisoformat(job["end_time"]) + timedelta(seconds=grace)
    if now < boundary:
        return False
    ledger = CaptureDeliveryStore(repo, job["id"])
    with transaction(repo, ledger.job_id) as rows:
        revision = _revision(rows, job)
        if revision is None:
            return True
        head = rows.get("capture")
        if head and head.get("sealed"):
            return True
    expired = now >= boundary + timedelta(seconds=10)
    if not expired and not _settled(ledger, job, revision):
        return False
    with transaction(repo, ledger.job_id) as rows:
        current = _revision(rows, job)
        if not expired and current != revision:
            return False
        head = rows.get("capture")
        if not head:
            return False
        if not head.get("sealed"):
            rows.put("capture", {**head, "sealed": True, "drain_expired": expired})
    return True


def select_capture(
    repo: Any, job: Row, flows: FlowStore, *, window: tuple[datetime, datetime] | None = None
) -> CaptureDataset:
    ledger = CaptureDeliveryStore(repo, job["id"])
    start, end = window or (
        datetime.fromisoformat(job["start_time"]),
        datetime.fromisoformat(job["end_time"]),
    )
    selection = _Selection(flows, start, end, [], CaptureScope.from_capture(job.get("capture", {})))
    ids = sorted(capture_participant_sensor_ids(job))
    sensors: dict[str, Row] = {
        sid: {"sensor_id": sid, "streams": [], "legacy_overlap": False} for sid in ids
    }
    with transaction(repo, ledger.job_id) as rows:
        revision = _revision(rows, job)
        expired = (rows.get("capture") or {}).get("drain_expired", False)
        offers = {sid: rows.get("offer/" + sid) for sid in ids}
    if revision is not None:
        fence = _Fence(revision, job["status"], job["end_time"])
        for member in _members(ledger, job, revision):
            binding = member["binding"]
            sid = binding["identity"]["sensor_id"]
            offer = offers[sid]
            if not offer:
                raise BatchIntegrityError("unassigned stream")
            if (
                binding["config_sha256"] != offer["config_sha256"]
                or binding["version"] != offer["version"]
            ):
                offers[sid] = {**offer, "changed": True}
            sensors[sid]["streams"].append(selection.stream(ledger, fence, member))
    selection.legacy(sensors, job, offers)
    for sid, sensor in sensors.items():
        _summarize(sensor, offers[sid])
    with transaction(repo, ledger.job_id) as rows:
        if _revision(rows, job) != revision:
            raise CaptureChanged("stale capture selection")
    snapshot = FlowSnapshot(str(uuid4()), tuple(selection.records))
    status = _combine([sensor["status"] for sensor in sensors.values()])
    delivery = {
        "version": "capture-delivery-v1",
        "scope": "FLOW_DATASET",
        "status": status,
        "timed_out": expired and status != "COMPLETE",
        "revision": revision,
        "dataset_id": snapshot.dataset_id,
        "sensors": list(sensors.values()),
    }
    inherited = _account_legacy(job, offers, delivery, selection.legacy_packets)
    return CaptureDataset(revision, snapshot, delivery, inherited)


def late_delivery(repo: Any, job: Row) -> Row | None:
    if (
        job.get("mode") != "LIVE"
        or job.get("status") not in {"COMPLETED", "PARTIALLY_COMPLETED"}
        or job.get("capture_delivery", {}).get("revision") is None
    ):
        return None
    with transaction(repo, job["id"]) as rows:
        head = rows.get("capture")
        if not head or head.get("frozen_revision") != job["capture_delivery"]["revision"]:
            return None
        count = head.get("late_records", 0)
    return {"verified_records": count, "refresh_available": count > 0}


def with_late_delivery(repo: Any, job: Row) -> Row:
    late = late_delivery(repo, job)
    return {**job, "late_delivery": late} if late is not None else job


def refresh_source(repo: Any, source: Row, flows: FlowStore | None) -> Row:
    available = late_delivery(repo, source)
    if flows is None or not available or not available["refresh_available"]:
        raise ApiError(409, "LIVE_REFRESH_UNAVAILABLE", "No verified late delivery")
    try:
        view = select_capture(repo, source, flows)
    except (ValueError, OSError, HTTPException) as exc:
        raise ApiError(409, "LIVE_REFRESH_UNAVAILABLE", "Capture changed during refresh") from exc
    if any(
        stream["unavailable_records"] for s in view.delivery["sensors"] for stream in s["streams"]
    ):
        raise ApiError(409, "LIVE_REFRESH_UNAVAILABLE", "Cannot verify every retained batch")
    records, limit = limit_flow_records(
        list(view.snapshot.records), source["capture"].get("max_packets")
    )
    # Verified peers were read in full. Only legacy packets already discarded
    # before this pass are absent from the input to the new cap.
    limit["observed_packets"] += view.inherited_legacy_loss
    limit["discarded_packets"] += view.inherited_legacy_loss
    refreshed = {
        **source,
        "flow_records": records,
        "dataset_id": view.snapshot.dataset_id,
        "flow_count": len(records),
        "packet_count": sum(r["packet_count"] for r in records),
        "capture_delivery": view.delivery,
        "capture_incomplete": view.delivery["status"] != "COMPLETE",
    }
    for key in ("ddos_coverage_context", "network_coverage_context", "capture_limit"):
        refreshed.pop(key, None)
    if limit["discarded_packets"]:
        refreshed["capture_limit"] = limit
        refreshed["capture_incomplete"] = True
    return refreshed
