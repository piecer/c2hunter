"""Commit an already materialized LIVE dataset under the delivery writer's fence."""

from copy import deepcopy
from datetime import datetime
from typing import Any

from ._capture_delivery_rows import transaction
from ._capture_time import instant
from .capture_delivery_store import _binding, _digest, live_sensor_source
from .flow_batch_delivery import _uuid
from .observation_publication import freeze_observations
from .pcap_attack_guidance_schema import validate_job_guidance
from .repository_backend import backend_kind

_IDENTITY = {
    "id",
    "created_at",
    "idempotency_key",
    "parent_job_id",
    "mode",
    "source_type",
    "sensor_ids",
    "start_time",
    "internal_networks",
    "analysis",
    "c2_observation_version",
}
_RECEIPT = "capture_completion_received_at"
_REPORTS = {"capture_completions", _RECEIPT}
_SELECTION = _IDENTITY | _REPORTS | {"end_time", "capture", "capture_stopped_at"}
_PARTS = {"flow_records", "payload_signatures"}
_TRANSITION = _PARTS | _REPORTS | {"status", "transitions", "updated_at"}


def _selection(job: dict[str, Any]) -> str:
    return _digest({key: job[key] for key in _SELECTION if key in job})


def completion_binding(job: dict[str, Any]) -> str:
    """A peer report or rename may change on retry, not the capture assignment."""
    keys = (_SELECTION - _REPORTS) | {"dataset_id"}
    return _digest({key: job[key] for key in keys if key in job})


def merge_completion_time(job: dict[str, Any], received: datetime, *, complete: bool) -> None:
    """Carry the latest controller receipt through retries, never the sensor clock."""
    latest = received.isoformat()
    if _RECEIPT in job:
        latest = max(latest, job[_RECEIPT], key=instant)
    deadline = job["end_time"]
    stop = min(deadline, latest, key=instant)
    if instant(stop) <= instant(job["start_time"]):
        raise ValueError("Capture has not started")
    job[_RECEIPT] = latest
    if complete:
        job["capture"] = {**job["capture"], "requested_end_time": deadline}
        job["end_time"] = job["capture_stopped_at"] = stop


def _valid_stop(job: dict[str, Any]) -> bool:
    capture = job.get("capture", {})
    if not isinstance(capture, dict):
        return False
    if "requested_end_time" not in capture:
        return "capture_stopped_at" not in job
    try:
        actual = instant(job["end_time"])
        deadline = instant(capture["requested_end_time"])
        # Legacy stops have no receipt. Still check both bounds at freeze, even
        # when the stored and prepared images agree on an invalid stop.
        return (
            job["status"] == "UPLOADING"
            and job["capture_stopped_at"] == job["end_time"]
            and actual[0].tzinfo is not None
            and instant(job["start_time"]) < actual <= deadline
            and (_RECEIPT not in job or actual == min(deadline, instant(job[_RECEIPT])))
        )
    except (KeyError, TypeError, ValueError):
        return False


def _valid_receipt(before: dict[str, Any], prepared: dict[str, Any]) -> bool:
    if _RECEIPT not in prepared:
        return _RECEIPT not in before
    try:
        received = instant(prepared[_RECEIPT])
        return received[0].tzinfo is not None and (
            _RECEIPT not in before or instant(before[_RECEIPT]) <= received
        )
    except (TypeError, ValueError):
        return False


def _valid_publication(before: dict[str, Any], prepared: dict[str, Any]) -> bool:
    dataset = prepared.get("dataset_id")
    return (
        live_sensor_source(before)
        and _valid_stop(before)
        and bool(before.get("dataset_id"))
        and (before.get("status"), prepared.get("status")) == ("UPLOADING", "ANALYZING")
        and isinstance(dataset, str)
        and bool(dataset)
        and dataset != before["dataset_id"]
        and isinstance(prepared.get("flow_records"), list)
        and _selection(before) == _selection(prepared)
    )


def _active_head(job: dict[str, Any], head: dict[str, Any]) -> bool:
    try:
        _uuid(head.get("capture_id"))
        return (
            "frozen_revision" not in head
            and type(head.get("revision")) is int
            and head["revision"] >= 0
            and head.get("binding") == _binding(job)
        )
    except (KeyError, TypeError, ValueError):
        return False


def _metadata(job: dict[str, Any], omit: set[str]) -> dict[str, Any]:
    return {key: value for key, value in job.items() if key not in omit}


def _same_metadata(current: dict[str, Any], before: dict[str, Any]) -> bool:
    # Bind the actual stop time and completions too. Python equality alone
    # would treat a changed JSON boolean as an equal integer.
    return _digest(_metadata(current, _PARTS)) == _digest(_metadata(before, _PARTS))


def _valid_transition(before: dict[str, Any], prepared: dict[str, Any]) -> bool:
    # Sparse legacy LIVE jobs may predate the explicit sensor source type.
    if (
        before.get("mode") != "LIVE"
        or before.get("source_type", "SENSOR_CAPTURE") != "SENSOR_CAPTURE"
        or before.get("status") != "CAPTURING"
        or prepared.get("status") not in ("CAPTURING", "UPLOADING")
        or not _valid_receipt(before, prepared)
        or not _valid_stop(prepared)
    ):
        return False
    target = _metadata(prepared, _TRANSITION)
    capture = target.get("capture")
    if isinstance(capture, dict) and "requested_end_time" in capture:
        # The only legal range change is the controller's explicit limit stop.
        target["capture"] = dict(capture)
        target["end_time"] = target["capture"].pop("requested_end_time")
        target.pop("capture_stopped_at", None)
    return _digest(target) == _digest(_metadata(before, _TRANSITION))


def transition_capture(
    repository: Any, before: dict[str, Any], prepared: dict[str, Any]
) -> dict[str, Any] | None:
    """Record a completion or close CAPTURING, without replacing detached parts."""
    if not _valid_transition(before, prepared):
        return None
    with transaction(repository, before["id"]) as rows:
        if rows.job is None or not _same_metadata(rows.job, before):
            return None
        head = rows.get("capture")
        if head is not None and not _active_head(rows.job, head):
            return None
        # Both SQL metadata writers borrow this transaction, including PG audit.
        saved: dict[str, Any] = repository.save_job_metadata(prepared)
        return saved


def _save_dataset(repository: Any, prepared: dict[str, Any]) -> dict[str, Any]:
    # SQLite's public save_job starts its own transaction. Borrow its parts writer
    # instead. PostgreSQL's save_job and nested audit already borrow the transaction.
    if backend_kind(repository) == "sqlite":
        validate_job_guidance(prepared)
        repository._save_job_parts(prepared)
        return deepcopy(prepared)
    saved: dict[str, Any] = repository.save_job(prepared)
    return saved


def publish_capture(
    repository: Any,
    before: dict[str, Any],
    prepared: dict[str, Any],
    revision: int | None,
) -> dict[str, Any] | None:
    """Publish once, iff both the job and its exact delivery head are still current."""
    if not _valid_publication(before, prepared):
        return None
    # Reduce the post-quota input outside the delivery writer lock. The same
    # revision fence commits the detached metadata and immutable rows together.
    prepared = dict(prepared)
    freeze_observations(prepared)
    with transaction(repository, before["id"]) as rows:
        if rows.job is None or not _same_metadata(rows.job, before):
            return None
        head = rows.get("capture")
        if head is None:
            if revision is not None:
                return None
        elif (
            type(revision) is not int
            or not _active_head(rows.job, head)
            or head["revision"] != revision
        ):
            return None
        # SQL delivery rows contain metadata only. Also compare the source parts
        # through the locked repository (not the external FlowStore).
        if repository.get_job(before["id"]) != before:
            return None
        if head is not None:
            rows.put("capture", {**head, "frozen_revision": revision})
        # Normalize only after comparing the unmodified legacy source under lock.
        return _save_dataset(repository, {"source_type": "SENSOR_CAPTURE", **prepared})
