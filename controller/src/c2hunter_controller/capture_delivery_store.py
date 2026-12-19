"""Internal LIVE delivery admission. No transport ACK or capture-completeness claim."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from typing import Any, Protocol
from uuid import uuid4

from ._capture_delivery_rows import PAGE_SIZE, DeliveryOwner, DeliveryRows, transaction
from ._capture_time import instant
from .capture_census import (
    CensusSlot,
    StreamCensus,
    StreamIdentity,
    _sequence_limit,
    summarize_stream,
)
from .flow_batch_delivery import (
    BatchCommitment,
    BatchIntegrityError,
    DecodedDeliveryBatch,
    DeliveryOrigin,
    _unique_object,
    _uuid,
)
from .live_capture_policy import capture_participant_sensor_ids
from .schemas import SensorConfiguration

OBSERVATION_VERSION = "c2-observation-v1"
_MAX_OBSERVATIONS = 4096
_MAX_OBSERVATION_BYTES = 1 << 20
_MAX_PAYLOAD_PACKETS = 2**53 - 1


class CaptureChanged(ValueError):
    """The lifecycle or observed revision no longer permits this operation."""


class ExactFlowStore(Protocol):
    def put_delivery(self, ref: BatchCommitment, batch: DecodedDeliveryBatch) -> None: ...
    def read_delivery(self, ref: BatchCommitment) -> tuple[str, ...] | None: ...


@dataclass(frozen=True, slots=True)
class VerifiedDelivery:
    commitment: BatchCommitment
    revision: int
    duplicate: bool


@dataclass(frozen=True, slots=True)
class CensusSnapshot:
    stream: StreamIdentity
    revision: int
    final_sequence: int | None
    conflicted: bool
    summary: StreamCensus


@dataclass(frozen=True, slots=True)
class _Fence:
    revision: int
    status: str
    end_time: str


def _fence(rows: DeliveryRows, revision: int) -> _Fence:
    if rows.job is None:
        raise ValueError("missing delivery job")
    return _Fence(revision, rows.job["status"], rows.job["end_time"])


def _digest(value: object) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def live_sensor_source(job: dict[str, Any]) -> bool:
    if job.get("mode") != "LIVE":
        return False
    if "source_type" in job:
        return bool(job["source_type"] == "SENSOR_CAPTURE")
    # Only pre-source-type LIVE jobs with an actual sensor assignment qualify.
    sensors = job.get("sensor_ids")
    return (
        isinstance(sensors, list)
        and bool(sensors)
        and all(isinstance(item, str) and item for item in sensors)
    )


def _job(rows: DeliveryRows, job_id: str, *, draining: bool = False) -> dict[str, Any]:
    job = rows.job
    statuses = {"CAPTURING"}
    if draining:
        statuses.update({"UPLOADING", "ANALYZING", "COMPLETED", "PARTIALLY_COMPLETED"})
    if (
        job is None
        or job.get("id") != job_id
        or not live_sensor_source(job)
        or job.get("status") not in statuses
    ):
        raise CaptureChanged("capture is not open")
    if job["status"] not in {"CAPTURING", "UPLOADING"}:
        head = rows.get("capture")
        delivery = job.get("capture_delivery", {})
        if (
            not head
            or "frozen_revision" not in head
            or delivery.get("revision") != head["frozen_revision"]
            or delivery.get("dataset_id") != job.get("dataset_id")
        ):
            raise CaptureChanged("capture is not open")
    return job


def _capture_identity(job: dict[str, Any]) -> list[Any]:
    fields = ("id", "created_at", "dataset_id", "sensor_ids", "start_time", "internal_networks")
    identity = [job[field] for field in fields]
    # Preserve the exact digest for captures created before this extension.
    if "c2_observation_version" in job:
        identity.extend(
            (
                job["c2_observation_version"],
                job.get("source_type"),
                job.get("analysis", {}).get("module"),
            )
        )
    return identity


def _binding(job: dict[str, Any]) -> str:
    capture = dict(job["capture"])
    end = job["end_time"]
    # The controller preserves the requested end when stopping early at a limit.
    if "requested_end_time" in capture:
        if job.get("capture_stopped_at") != end or job["status"] != "UPLOADING":
            raise ValueError("invalid capture stop")
        end = capture.pop("requested_end_time")
    return _digest((_capture_identity(job), capture, end))


def _observation_grant(
    job: dict[str, Any], participants: int, boot: str | None
) -> dict[str, Any] | None:
    if (
        boot is None
        or job.get("c2_observation_version") != OBSERVATION_VERSION
        or job.get("analysis", {}).get("module") != "c2"
        or job.get("source_type") != "SENSOR_CAPTURE"
    ):
        return None
    rows, size = _MAX_OBSERVATIONS // participants, _MAX_OBSERVATION_BYTES // participants
    if rows < 2 or size < 512:
        return None
    return {"boot_id": _uuid(boot), "version": OBSERVATION_VERSION, "rows": rows, "bytes": size}


def _save_offer(
    rows: DeliveryRows,
    head: dict[str, Any],
    sensor_id: str,
    assignment: dict[str, Any],
    requested: dict[str, Any] | None,
) -> dict[str, Any] | None:
    key = "offer/" + sensor_id
    prior = rows.get(key)
    offer = dict(prior) if prior is not None else assignment
    if any(offer.get(k) != v for k, v in assignment.items()):
        offer["changed"] = True
    if requested is not None:
        offer.setdefault("observation", requested)
    if offer != prior:
        rows.put(key, offer)
        _advance(rows, head)
    if requested is None or requested != offer.get("observation"):
        return None
    return {k: requested[k] for k in ("version", "rows", "bytes")}


def _new_member(
    binding: dict[str, Any], offer: dict[str, Any] | None, grant: dict[str, Any] | None
) -> dict[str, Any]:
    # Only the opening transaction can convey the grant. Retrying an older open
    # after a capable poll must not upgrade that stream or change its identity.
    member: dict[str, Any] = {"binding": binding, "conflicted": False}
    if grant is not None and offer and offer.get("observation") == grant:
        member["observation"] = grant
    return member


def _observation_values(records: tuple[str, ...]) -> Iterator[str]:
    for line in records:
        # Projections are canonical ASCII. Skip deserializing ordinary legacy rows.
        if '"c2_observation"' not in line and "\\u" not in line:
            continue
        row = json.loads(line)
        if "c2_observation" not in row:
            continue
        value = row["c2_observation"]
        if type(value) is not str or not value.isascii() or len(value) > 4000:
            raise ValueError("invalid observation projection")
        yield value


def _payload_packets(value: str) -> int:
    # The delivery decoder owns semantic validation. Meter only the bounded
    # aggregate projection, never a count or a budget asserted by the sender.
    try:
        observation = json.loads(value, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        raise ValueError("invalid observation JSON") from None
    if (
        not isinstance(observation, dict)
        or observation.get("kind") != "AGGREGATE"
        or "payload_packets" not in observation
    ):
        raise ValueError("invalid observation kind or count")
    count = observation["payload_packets"]
    if observation.get("state") in ("LIMIT", "UNSUPPORTED") and count is None:
        return 0
    if (
        observation.get("state") not in ("COMPLETE", "SAMPLED")
        or type(count) is not int
        or not 0 <= count <= _MAX_PAYLOAD_PACKETS
    ):
        raise ValueError("invalid observation payload count")
    return count


def _observation_usage(records: tuple[str, ...]) -> dict[str, int] | None:
    count = size = packets = 0
    for value in _observation_values(records):
        count += 1
        size += len(value) + 64
        packets += _payload_packets(value)
    if not count:
        return None
    return {"rows": count, "bytes": size, "payload_packets": packets}


def _observation_offer(
    rows: DeliveryRows, member: dict[str, Any], ref: BatchCommitment
) -> dict[str, Any]:
    offer = rows.get("offer/" + ref.sensor_id)
    grant = member.get("observation")
    if (
        not offer
        or not isinstance(grant, dict)
        or offer.get("observation") != grant
        or grant.get("version") != OBSERVATION_VERSION
        or grant.get("boot_id") != ref.origin.boot_id
        or type(grant.get("rows")) is not int
        or type(grant.get("bytes")) is not int
    ):
        raise ValueError("observation not granted for stream")
    return offer


def _charged(
    owner: dict[str, Any], usage: dict[str, int], max_rows: int, max_bytes: int
) -> dict[str, Any]:
    previous = owner.get("observation_usage", {"rows": 0, "bytes": 0, "payload_packets": 0})
    if not isinstance(previous, dict) or previous.keys() != usage.keys():
        raise ValueError("invalid observation accounting")
    limits = {"rows": max_rows, "bytes": max_bytes, "payload_packets": _MAX_PAYLOAD_PACKETS}
    total = {}
    for key, limit in limits.items():
        used = previous[key]
        if type(used) is not int or not 0 <= used <= limit - usage[key]:
            raise ValueError("observation budget exceeded")
        total[key] = used + usage[key]
    return {**owner, "observation_usage": total}


@dataclass(frozen=True, slots=True)
class _ObservationDebit:
    head: dict[str, Any]
    offer: dict[str, Any]
    member: dict[str, Any]
    usage: dict[str, int]


def _plan_debit(
    rows: DeliveryRows,
    head: dict[str, Any],
    member: dict[str, Any],
    ref: BatchCommitment,
    stored: dict[str, Any] | None,
    usage: dict[str, int] | None,
) -> _ObservationDebit | None:
    if usage is None:
        return None
    offer = _observation_offer(rows, member, ref)
    if stored is not None and stored.get("key") == ref.physical_key:
        saved = stored.get("observation_usage")
        if (
            not isinstance(saved, dict)
            or saved != usage
            or any(type(v) is not int for v in saved.values())
        ):
            raise ValueError("observation charge mismatch")
        return None
    # Validate the entire debit before any mutation, even a sticky conflict.
    grant = member["observation"]
    return _ObservationDebit(
        _charged(head, usage, _MAX_OBSERVATIONS, _MAX_OBSERVATION_BYTES),
        _charged(offer, usage, grant["rows"], grant["bytes"]),
        _charged(member, usage, grant["rows"], grant["bytes"]),
        usage,
    )


def _reserve_new(
    rows: DeliveryRows, head: dict[str, Any], ref: BatchCommitment, debit: _ObservationDebit | None
) -> _Fence:
    slot = {"commitment": asdict(ref), "key": ref.physical_key, "state": "RESERVED"}
    if debit is not None:
        # Pending slots own credits even across failed FlowStore writes.
        head = debit.head
        rows.put("offer/" + ref.sensor_id, debit.offer)
        rows.put("stream/" + ref.origin.stream_epoch, debit.member)
        slot["observation_usage"] = debit.usage
    rows.put(_slot_key(ref), slot)
    return _fence(rows, _advance(rows, head))


def _head(rows: DeliveryRows, job: dict[str, Any], capture_id: str) -> dict[str, Any]:
    head = rows.get("capture")
    if head and "frozen_revision" in head:
        # Late retries remain tied to the original capture, not its new dataset UUID.
        job = {**job, "status": "UPLOADING", "dataset_id": head["original_dataset_id"]}
    if head is None or head["capture_id"] != capture_id or head["binding"] != _binding(job):
        raise ValueError("unknown or changed capture")
    if type(head["revision"]) is not int or head["revision"] < 0:
        raise ValueError("invalid capture revision")
    return head


def _stream_binding(
    rows: DeliveryRows, stream: StreamIdentity, interface: str, version: int
) -> dict[str, Any]:
    sensor = rows.sensor(stream.sensor_id)
    if (
        sensor is None
        or sensor.get("sensor_id") != stream.sensor_id
        or type(version) is not int
        or version < 1
        or type(sensor.get("config_version")) is not int
        or sensor["config_version"] != version
    ):
        raise ValueError("sensor configuration mismatch")
    config = SensorConfiguration.model_validate(
        {name: sensor[name] for name in ("capture_sources", "internal_networks")}
    )
    if not any(s.enabled and s.interface == interface for s in config.capture_sources):
        raise ValueError("unassigned capture interface")
    return {
        "identity": asdict(stream),
        "interface": interface,
        "version": version,
        "config_sha256": _digest(config.model_dump(mode="json")),
    }


def _advance(rows: DeliveryRows, head: dict[str, Any]) -> int:
    revision: int = head["revision"] + 1
    rows.put("capture", {**head, "revision": revision})
    return revision


def _writable(head: dict[str, Any]) -> None:
    if head.get("sealed") and "frozen_revision" not in head:
        raise ValueError("snapshot publication in progress")


def _conflict(rows: DeliveryRows, head: dict[str, Any], member: dict[str, Any]) -> None:
    if not member["conflicted"]:
        epoch = member["binding"]["identity"]["stream_epoch"]
        rows.put("stream/" + epoch, {**member, "conflicted": True})
        _advance(rows, head)


def _slot_key(ref: BatchCommitment) -> str:
    return f"slot/{ref.origin.stream_epoch}/{ref.origin.sequence:016d}"


def _load_slot(key: str, value: dict[str, Any]) -> CensusSlot:
    try:
        fields = dict(value["commitment"])
        origin = DeliveryOrigin(**fields.pop("origin"))
        ref = BatchCommitment(origin=origin, **fields)
        slot = CensusSlot(ref, value["state"])
    except (KeyError, TypeError, ValueError) as exc:
        raise BatchIntegrityError("invalid stored slot") from exc
    if key != _slot_key(ref) or value.get("key") != ref.physical_key:
        raise BatchIntegrityError("invalid stored slot binding")
    return slot


@dataclass(frozen=True, slots=True)
class CaptureDeliveryStore:
    repository: DeliveryOwner
    job_id: str

    def issue(self) -> str:
        with transaction(self.repository, self.job_id) as rows:
            job = _job(rows, self.job_id)
            head = rows.get("capture")
            if head is None:
                head = {"capture_id": str(uuid4()), "revision": 0, "binding": _binding(job)}
                rows.put("capture", head)
            elif head["binding"] != _binding(job):
                raise ValueError("capture binding changed")
            return _uuid(head["capture_id"])

    def offer(self, sensor_id: str, config_version: int) -> str:
        return self.offer_assignment(sensor_id, config_version, None)[0]

    def offer_assignment(
        self, sensor_id: str, config_version: int, observation_boot: str | None
    ) -> tuple[str, dict[str, Any] | None]:
        """Bind a negotiated job UUID and the complete set of assigned interfaces."""
        with transaction(self.repository, self.job_id) as rows:
            job = _job(rows, self.job_id)
            participants = capture_participant_sensor_ids(job)
            if sensor_id not in participants:
                raise ValueError("unassigned sensor")
            sensor = rows.sensor(sensor_id)
            if not sensor or sensor.get("config_version") != config_version:
                raise ValueError("changed configuration")
            config = SensorConfiguration.model_validate(
                {k: sensor.get(k) for k in ("capture_sources", "internal_networks")}
            )
            assignment = {
                "interfaces": sorted(s.interface for s in config.capture_sources if s.enabled),
                "version": config_version,
                "config_sha256": _digest(config.model_dump(mode="json")),
            }
            head = rows.get("capture")
            if head is None:
                head = {
                    "capture_id": _uuid(self.job_id),
                    "revision": 0,
                    "binding": _binding(job),
                    "original_dataset_id": job["dataset_id"],
                }
            else:
                head = _head(rows, job, self.job_id)
            requested = _observation_grant(job, len(participants), observation_boot)
            return self.job_id, _save_offer(rows, head, sensor_id, assignment, requested)

    def open_stream(
        self,
        stream: StreamIdentity,
        *,
        interface: str,
        config_version: int,
        started_at: str | None = None,
    ) -> None:
        with transaction(self.repository, self.job_id) as rows:
            job = _job(rows, self.job_id)
            head = _head(rows, job, stream.capture_id)
            participants = capture_participant_sensor_ids(job)
            if stream.sensor_id not in participants:
                raise ValueError("sensor is not a capture participant")
            key = "stream/" + stream.stream_epoch
            binding = _stream_binding(rows, stream, interface, config_version)
            offer = rows.get("offer/" + stream.sensor_id)
            if started_at is not None:
                if offer is None:
                    raise ValueError("stream not negotiated")
                binding["started_at"] = started_at
            existing = rows.get(key)
            if existing is None:
                grant = _observation_grant(job, len(participants), stream.boot_id)
                rows.put(key, _new_member(binding, offer, grant))
                _advance(rows, head)
            elif existing["binding"] != binding:
                raise ValueError("stream binding changed")

    def _bound(
        self, rows: DeliveryRows, ref: BatchCommitment
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        origin = ref.origin
        stream = StreamIdentity(
            ref.sensor_id, origin.capture_id, origin.boot_id, origin.stream_epoch
        )
        head, member = self._member(rows, stream)
        _writable(head)
        return head, member

    def _member(
        self, rows: DeliveryRows, stream: StreamIdentity
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        job = _job(rows, self.job_id, draining=True)
        head = _head(rows, job, stream.capture_id)
        member = rows.get("stream/" + stream.stream_epoch)
        if member is None or member["binding"]["identity"] != asdict(stream):
            raise ValueError("unregistered stream")
        if type(member["conflicted"]) is not bool:
            raise BatchIntegrityError("invalid stored conflict flag")
        if "final_sequence" in member:
            if member["final_sequence"] is None:
                raise BatchIntegrityError("invalid stored declaration")
            _sequence_limit(member["final_sequence"])
        return head, member

    def declare_end(
        self, stream: StreamIdentity, final_sequence: int, *, report: dict[str, Any] | None = None
    ) -> None:
        """Record a producer declaration, not a terminal capture receipt."""
        if final_sequence is None:
            raise ValueError("final sequence required")
        _sequence_limit(final_sequence)
        with transaction(self.repository, self.job_id) as rows:
            head, member = self._member(rows, stream)
            _writable(head)
            if report is not None:
                started = member["binding"].get("started_at")
                if not started or instant(report["ended_at"]) < instant(started):
                    raise ValueError("invalid capture interval")
            if member.get("final_sequence") == final_sequence and member.get("report") == report:
                return
            prefix = f"slot/{stream.stream_epoch}/"
            if "final_sequence" in member or rows.page(
                f"{prefix}{final_sequence:016d}", prefix + "9" * 16
            ):
                _conflict(rows, head, member)
            else:
                declared = {**member, "final_sequence": final_sequence}
                if report is not None:
                    declared["report"] = dict(report)
                rows.put("stream/" + stream.stream_epoch, declared)
                _advance(rows, head)
                return
        raise BatchIntegrityError("conflicting stream declaration")

    def _check_census(self, rows: DeliveryRows, stream: StreamIdentity, fence: _Fence) -> None:
        head, _ = self._member(rows, stream)
        if _fence(rows, head["revision"]) != fence:
            raise CaptureChanged("stale census")

    def _slots(self, stream: StreamIdentity, fence: _Fence) -> Iterator[CensusSlot]:
        after = f"slot/{stream.stream_epoch}/"
        upper = after + "9" * 16
        while True:
            with transaction(self.repository, self.job_id) as rows:
                self._check_census(rows, stream, fence)
                page = rows.page(after, upper)
            for key, value in page:
                yield _load_slot(key, value)
                after = key
            if len(page) < PAGE_SIZE:
                return
            del page

    def census(self, stream: StreamIdentity) -> CensusSnapshot:
        """Inspect one revision only. This is not a freeze or a FlowStore readback."""
        with transaction(self.repository, self.job_id) as rows:
            head, member = self._member(rows, stream)
            fence = _fence(rows, head["revision"])
            final = member.get("final_sequence")
            conflict = member["conflicted"]
        summary = summarize_stream(
            stream, self._slots(stream, fence), final_sequence=final, conflicted=conflict
        )
        with transaction(self.repository, self.job_id) as rows:
            self._check_census(rows, stream, fence)
            return CensusSnapshot(stream, fence.revision, final, conflict, summary)

    def _reserve(self, ref: BatchCommitment, *, records: tuple[str, ...] = ()) -> _Fence:
        usage = _observation_usage(records)
        with transaction(self.repository, self.job_id) as rows:
            head, member = self._bound(rows, ref)
            key = _slot_key(ref)
            stored = rows.get(key)
            debit = _plan_debit(rows, head, member, ref, stored, usage)
            if ref.origin.sequence > _sequence_limit(member.get("final_sequence")):
                _conflict(rows, head, member)
            elif stored is None:
                return _reserve_new(rows, head, ref, debit)
            elif _load_slot(key, stored).commitment == ref:
                return _fence(rows, head["revision"])
            else:
                _conflict(rows, head, member)
        # Commit the sticky conflict before reporting the rejected replay.
        raise BatchIntegrityError("conflicting delivery reservation")

    def _verify(self, ref: BatchCommitment, fence: _Fence) -> VerifiedDelivery:
        with transaction(self.repository, self.job_id) as rows:
            head, member = self._bound(rows, ref)
            key = _slot_key(ref)
            slot = rows.get(key)
            if _fence(rows, head["revision"]) != fence or slot is None:
                raise ValueError("stale reservation")
            if _load_slot(key, slot).commitment != ref:
                raise BatchIntegrityError("reservation changed during delivery")
            if slot["state"] == "VERIFIED":
                return VerifiedDelivery(ref, fence.revision, duplicate=True)
            rows.put(key, {**slot, "state": "VERIFIED"})
            rows.put(
                "stream/" + ref.origin.stream_epoch,
                {**member, "verified_count": member.get("verified_count", 0) + 1},
            )
            if "frozen_revision" in head:
                head = {**head, "late_records": head.get("late_records", 0) + ref.record_count}
            revision = _advance(rows, head)
            expected = _fence(rows, revision)
        # A successful UPDATE is not a committed, readable verification. Reopen
        # after transaction exit, including after an ambiguous previous attempt.
        with transaction(self.repository, self.job_id) as rows:
            head, _ = self._bound(rows, ref)
            stored = rows.get(key)
            if (
                _fence(rows, head["revision"]) != expected
                or stored is None
                or _load_slot(key, stored) != CensusSlot(ref, "VERIFIED")
            ):
                raise OSError("delivery verification not confirmed")
            return VerifiedDelivery(ref, revision, duplicate=False)

    def deliver(self, batch: DecodedDeliveryBatch, flows: ExactFlowStore) -> VerifiedDelivery:
        ref = batch.commitment()
        ref.verify_projection(batch.projected_records)
        fence = self._reserve(ref, records=batch.projected_records)
        # Never hold a repository lock or transaction across FlowStore I/O.
        flows.put_delivery(ref, batch)
        records = flows.read_delivery(ref)
        if records is None:
            raise OSError("delivery not readable")
        ref.verify_projection(records)
        return self._verify(ref, fence)
