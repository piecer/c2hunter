"""Capture leases, export admission snapshots and structural binding checks."""

from __future__ import annotations

import hashlib
import io
import json
import uuid
from copy import deepcopy
from datetime import datetime, timedelta
from typing import Any, cast

from .capture_source import CaptureSource
from .pcap_offset_index import (
    SourceIndexBinding,
)
from .pcap_offset_index_queue import (
    eligible_live_segment,
)

_AI_TERMINAL_STATUSES = {"COMPLETED", "FAILED", "CANCELLED"}
_JOB_TERMINAL_STATUSES = {"COMPLETED", "PARTIALLY_COMPLETED", "FAILED", "CANCELLED"}
_PCAP_EXPORT_POLICY_VERSION = "pcap-export-v8"


def _claim_pcap_preparation_metadata(
    job: dict[str, Any],
    *,
    now: datetime,
    lease_seconds: int,
    max_attempts: int,
) -> dict[str, Any] | None:
    if job.get("mode") != "PCAP_UPLOAD" or job.get("status") in _JOB_TERMINAL_STATUSES:
        return None
    processing = job.get("processing")
    if not isinstance(processing, dict) or processing.get("phase") not in {
        "UPLOAD_STORED",
        "PARSING",
        "ANALYSIS_ENQUEUE_PENDING",
    }:
        return None
    if (
        processing.get("phase") != "ANALYSIS_ENQUEUE_PENDING"
        and int(processing.get("attempt", 0)) >= max_attempts
    ):
        return None

    raw_expiry = processing.get("lease_expires_at")
    if raw_expiry:
        try:
            if datetime.fromisoformat(str(raw_expiry)) > now:
                return None
        except ValueError:
            return None
    claimed = deepcopy(job)
    occurred_at = now.isoformat()
    retrying_committed_enqueue = processing.get("phase") == "ANALYSIS_ENQUEUE_PENDING"
    claimed["processing"] = {
        **processing,
        "phase": (
            "ANALYSIS_ENQUEUE_PENDING"
            if processing.get("phase") == "ANALYSIS_ENQUEUE_PENDING"
            else "PARSING"
        ),
        "phase_started_at": occurred_at,
        "updated_at": occurred_at,
        "attempt": int(processing.get("attempt", 0)) + (0 if retrying_committed_enqueue else 1),
        "lease_token": (
            str(processing["lease_token"])
            if retrying_committed_enqueue and processing.get("lease_token")
            else str(uuid.uuid4())
        ),
        "lease_expires_at": (now + timedelta(seconds=lease_seconds)).isoformat(),
    }
    claimed["updated_at"] = occurred_at
    return claimed


def _exhaust_pcap_preparation_metadata(
    job: dict[str, Any], *, now: datetime, max_attempts: int
) -> dict[str, Any] | None:
    processing = job.get("processing")
    if (
        job.get("mode") != "PCAP_UPLOAD"
        or job.get("status") in _JOB_TERMINAL_STATUSES
        or not isinstance(processing, dict)
        or processing.get("phase") != "PARSING"
        or int(processing.get("attempt", 0)) < max_attempts
    ):
        return None
    try:
        if datetime.fromisoformat(str(processing["lease_expires_at"])) > now:
            return None
    except (KeyError, TypeError, ValueError):
        return None
    failed = deepcopy(job)
    occurred_at = now.isoformat()
    previous = str(failed["status"])
    failed["status"] = "FAILED"
    failed["error_code"] = "PCAP_PREPARATION_ATTEMPTS_EXHAUSTED"
    failed["error"] = "PCAP preparation retry limit exhausted"
    failed["processing"] = {
        "phase": "FAILED",
        "phase_started_at": occurred_at,
        "updated_at": occurred_at,
        "attempt": int(processing.get("attempt", 0)),
    }
    failed.setdefault("transitions", []).append(
        {
            "from_status": previous,
            "to_status": "FAILED",
            "occurred_at": occurred_at,
            "reason": "PCAP preparation retry limit exhausted",
        }
    )
    failed["updated_at"] = occurred_at
    failed["completed_at"] = occurred_at
    return failed


def _owns_pcap_preparation(
    job: dict[str, Any],
    *,
    attempt: int,
    lease_token: str,
    now: datetime,
    phases: frozenset[str] = frozenset({"PARSING"}),
) -> bool:
    processing = job.get("processing")
    if (
        job.get("mode") != "PCAP_UPLOAD"
        or job.get("status") in _JOB_TERMINAL_STATUSES
        or not isinstance(processing, dict)
        or processing.get("phase") not in phases
        or processing.get("attempt") != attempt
        or processing.get("lease_token") != lease_token
    ):
        return False
    try:
        expiry = datetime.fromisoformat(str(processing["lease_expires_at"]))
    except (KeyError, TypeError, ValueError):
        return False
    return expiry > now


def _export_descriptors(
    canonical: dict[str, Any] | None,
    segments: list[dict[str, Any]],
    source_id: str,
    primary_sensor: str,
) -> list[dict[str, Any]]:
    if canonical is None:
        return segments
    # Match ExportSource.descriptors: nested metadata cannot override the resolved job.
    return [{**canonical, "id": source_id, "sensor_id": primary_sensor}]


def _pcap_export_snapshot(
    repository: Any,
    job_id: str,
    canonical_request: dict[str, Any],
    effective_limits: dict[str, int],
) -> dict[str, Any] | None:
    """Build an immutable metadata-only source snapshot while the adapter lock is held."""
    memory_jobs = getattr(repository, "jobs", None)

    def job_summary(value: str) -> dict[str, Any] | None:
        if memory_jobs is not None:
            found = memory_jobs.get(value)
            return deepcopy(found) if found is not None else None
        return cast(dict[str, Any] | None, repository.get_job_summary(value))

    def source_segments(value: str) -> list[dict[str, Any]]:
        memory_segments = getattr(repository, "sensor_pcaps", None)
        if memory_segments is not None:
            return deepcopy(
                sorted(
                    (
                        item
                        for item in memory_segments.values()
                        if item.get("analysis_job_id") == value
                    ),
                    key=lambda item: (str(item.get("uploaded_at", "")), str(item.get("id", ""))),
                )
            )
        return cast(list[dict[str, Any]], repository.list_sensor_pcaps_for_job(value))

    job = job_summary(job_id)
    if job is None:
        return None
    source_job = job
    visited: set[str] = set()
    provenance_job_ids: list[str] = []
    segments: list[dict[str, Any]] = []
    canonical: dict[str, Any] | None = None
    while True:
        source_id = str(source_job["id"])
        if source_id in visited:
            raise ValueError("source_provenance_cycle")
        visited.add(source_id)
        provenance_job_ids.append(source_id)
        source = source_job.get("source")
        if isinstance(source, dict) and source.get("packet_bytes_retained"):
            canonical = source
            break
        segments = source_segments(source_id)
        if segments:
            break
        parent_id = source_job.get("parent_job_id")
        if not parent_id:
            break
        parent = repository.get_job_summary(str(parent_id))
        if parent is None:
            raise ValueError("source_provenance_missing")
        source_job = parent
    source_id = str(source_job["id"])
    sensor_ids = source_job.get("sensor_ids") or ["uploaded"]
    descriptors = _export_descriptors(canonical, segments, source_id, str(sensor_ids[0]))
    manifest: list[dict[str, Any]] = []
    for order, descriptor in enumerate(descriptors):
        size = descriptor.get("size_bytes")
        digest = descriptor.get("sha256")
        if isinstance(size, bool) or not isinstance(size, int | str):
            raise ValueError("source_size_invalid")
        parsed_size = int(size)
        if parsed_size < 0 or not isinstance(digest, str) or len(digest) != 64:
            raise ValueError("source_integrity_invalid")
        try:
            int(digest, 16)
        except ValueError as exc:
            raise ValueError("source_integrity_invalid") from exc
        manifest.append(
            {
                "order": order,
                "id": str(descriptor["id"]),
                "sensor_id": str(descriptor.get("sensor_id", sensor_ids[0])),
                "version_id": str(
                    descriptor.get("version_id")
                    or descriptor.get("object_version_id")
                    or f"sha256:{digest}"
                ),
                "size_bytes": parsed_size,
                "sha256": digest,
            }
        )
    packet_count: int | None = None
    source_total: int | None = sum(item["size_bytes"] for item in manifest) if manifest else None
    trusted_packets = (source_job.get("source") or {}).get("packet_count")
    if (
        isinstance(trusted_packets, int)
        and not isinstance(trusted_packets, bool)
        and trusted_packets >= 0
    ):
        packet_count = trusted_packets
    if manifest and packet_count is None and source_total is not None:
        # Conservative repository estimate: no physical packet can occupy fewer than one byte.
        packet_count = source_total
    generation_document = {
        "source_job_id": source_id,
        "provenance_job_ids": provenance_job_ids,
        "source_manifest": manifest,
        "source_total_bytes": source_total,
        "source_packet_count": packet_count,
    }
    generation = hashlib.sha256(
        json.dumps(generation_document, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    result = {
        **generation_document,
        "source_generation": generation,
        "source_kind": (
            "canonical_capture"
            if canonical is not None
            else "segment_manifest"
            if manifest
            else "legacy_inline"
        ),
        "canonical_request": deepcopy(canonical_request),
        "effective_limits": deepcopy(effective_limits),
        "policy_version": _PCAP_EXPORT_POLICY_VERSION,
    }
    return result


def _pcap_export_admission_matches(repository: Any, job: dict[str, Any]) -> bool:
    if "canonical_request" not in job:
        return True
    snapshot = _pcap_export_snapshot(
        repository,
        str(job["job_id"]),
        dict(job.get("canonical_request", {})),
        dict(job.get("effective_limits", {})),
    )
    return bool(
        snapshot is not None
        and snapshot["source_generation"] == job.get("source_generation")
        and snapshot["source_manifest"] == job.get("source_manifest", [])
    )


def _bytes_source(content: bytes) -> CaptureSource:
    snapshot = bytes(content)
    digest = hashlib.sha256(snapshot).hexdigest()
    return CaptureSource(io.BytesIO(snapshot), f"sha256:{digest}")


def _job_matches_structural_binding(
    job: dict[str, Any] | None, binding: SourceIndexBinding
) -> bool:
    if job is None or job.get("id") != binding.source_id or job.get("mode") != "PCAP_UPLOAD":
        return False
    source = job.get("source")
    return bool(
        isinstance(source, dict)
        and source.get("packet_bytes_retained") is True
        and source.get("size_bytes") == binding.source_size_bytes
        and source.get("sha256") == binding.source_sha256
        and source.get("capture_format") == binding.capture_format
    )


def _live_segment_matches_structural_binding(repository: Any, binding: SourceIndexBinding) -> bool:
    segment = repository.sensor_pcaps.get(binding.source_id)
    if segment is None:
        return False
    job = repository.jobs.get(str(segment.get("analysis_job_id")))
    return bool(
        eligible_live_segment(job, segment)
        and segment.get("index_requested_at")
        and segment.get("size_bytes") == binding.source_size_bytes
        and segment.get("sha256") == binding.source_sha256
    )
