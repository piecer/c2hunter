"""A dispatch obligation lives in the admitted job, never in a second write.

The worker already accepts both pending and confirmed attempts. It may claim
before confirmation; only the still-pending, exact snapshot can be confirmed.
"""

from __future__ import annotations

import logging
from collections import OrderedDict
from collections.abc import Callable
from itertools import islice
from typing import Any

from ._capture_delivery_rows import transaction
from .capture_delivery_store import _digest, live_sensor_source
from .queueing import ControllerQueue, MemoryControllerQueue, RedisControllerQueue
from .repository_backend import backend_kind

logger = logging.getLogger(__name__)
Job = dict[str, Any]
Send = Callable[[Job], None]
_PENDING = "ANALYSIS_ENQUEUE_PENDING"
_QUEUED = "ANALYSIS_QUEUED"
_BATCH = 8
_BINDING = (
    "id",
    "created_at",
    "idempotency_key",
    "mode",
    "source_type",
    "parent_job_id",
    "dataset_id",
    "flow_count",
    "packet_count",
    "reanalysis_request_binding",
    "ddos_request_binding",
)


def _token(job: Job) -> str:
    # Bind to immutable admission, not editable labels or the last update time.
    binding = {key: job.get(key) for key in _BINDING}
    # Publication normalizes a missing legacy type only after its source CAS.
    if live_sensor_source(job):
        binding["source_type"] = "SENSOR_CAPTURE"
    return "snapshot-v1:" + _digest(binding)


def stage(job: Job) -> None:
    """Call on the candidate *before* the winner's publication/reservation CAS."""
    job["processing"] = {
        "phase": _PENDING,
        "attempt": 1,
        "lease_token": _token(job),
        "phase_started_at": job["updated_at"],
        "updated_at": job["updated_at"],
    }


def _matches(job: Job | None, phase: str) -> bool:
    if not job or job.get("mode") not in ("LIVE", "REANALYSIS"):
        return False
    processing = job.get("processing")
    return (
        job.get("status") == "ANALYZING"
        and isinstance(processing, dict)
        and processing.get("phase") == phase
        and processing.get("attempt") == 1
        and processing.get("lease_token") == _token(job)
    )


def index_memory(index: OrderedDict[str, None], job: Job) -> None:
    """Under the MemoryRepository writer lock, mirror the SQL partial indexes."""
    if _matches(job, _PENDING):
        index[job["id"]] = None
    else:
        index.pop(job["id"], None)


def local_recovery_needed(job: Job) -> bool:
    """The due pass owns pending snapshots; startup still owns lost volatile work."""
    if job.get("status") != "ANALYZING":
        return False
    processing = job.get("processing")
    if job.get("mode") in ("LIVE", "REANALYSIS") and isinstance(processing, dict):
        if processing.get("phase") == _PENDING:
            return False
        if str(processing.get("lease_token")).startswith("snapshot-v1:"):
            return processing.get("phase") == "ANALYSIS_CLAIMED" or _matches(job, _QUEUED)
    return True


def local_delivery_current(current: Job | None, envelope: Job) -> bool:
    if current is None or current.get("status") != "ANALYZING":
        return False
    token = envelope.get("preparation_lease_token")
    if not str(token).startswith("snapshot-v1:"):
        return True
    return token == _token(current) and (_matches(current, _PENDING) or _matches(current, _QUEUED))


def enqueue(queue: ControllerQueue, job: Job) -> None:
    envelope: Job = {"id": job["id"]}
    for key in ("message_id", "preparation_attempt", "preparation_lease_token"):
        if job.get(key) is not None:
            envelope[key] = job[key]
    # Legacy ID-only ports do not have the native adapters' dedupe contract.
    if isinstance(queue, MemoryControllerQueue | RedisControllerQueue) and (
        _matches(job, _PENDING) or _matches(job, _QUEUED)
    ):
        envelope.update(
            message_id=f"analysis-job:{job['id']}",
            preparation_attempt=job["processing"]["attempt"],
            preparation_lease_token=job["processing"]["lease_token"],
        )
    if isinstance(queue, MemoryControllerQueue):
        envelope["payload"] = job
    queue.enqueue(envelope)


def _confirm(repo: Any, job: Job) -> None:
    with transaction(repo, job["id"]) as rows:
        current = rows.job
        if current is None or not _matches(current, _PENDING) or _token(current) != _token(job):
            return
        # Do not resurrect a cancelled/deleted winner, overwrite a worker claim,
        # or restore a stale analyst edit from the enqueue argument.
        processing = {**current["processing"], "phase": _QUEUED}
        repo.save_job_metadata({**current, "processing": processing})


def mark_started(
    repo: Any,
    job: Job,
    occurred_at: str,
    *,
    attempt: int | None,
    lease_token: str | None,
) -> None:
    # An inline-payload worker can start even though the enqueue reply was lost.
    # PostgreSQL workers may already own ANALYSIS_CLAIMED; leave their CAS intact.
    if _matches(job, _PENDING) or _matches(job, _QUEUED):
        if attempt != 1 or lease_token != _token(job):
            return
        if _matches(job, _PENDING):
            _confirm(repo, job)
    repo.mark_analysis_started(
        str(job["id"]), occurred_at, attempt=attempt, lease_token=lease_token
    )


def dispatch(repo: Any, candidate: Job, send: Send, *, hydrate: bool = True) -> bool:
    """One post-commit attempt. An ambiguous reply leaves the same attempt due."""
    if not _matches(candidate, _PENDING):
        return False
    job_id = candidate["id"]
    with transaction(repo, job_id) as rows:
        current = rows.job
        if (
            current is None
            or not _matches(current, _PENDING)
            or _token(current) != _token(candidate)
        ):
            return False
        # Initial admission already returned detached parts; only a summary
        # replay to an in-process worker needs to load them again.
        job = repo.get_job(job_id) if hydrate and "flow_records" not in candidate else candidate
    if job is None or not _matches(job, _PENDING) or _token(job) != _token(candidate):
        return False
    try:
        send(job)
    except Exception:
        logger.warning("Snapshot dispatch not confirmed; retaining pending intent")
        return False
    _confirm(repo, job)
    return True


def dispatch_live(repo: Any, job: Job, send: Send, mode: str) -> Job:
    if mode != "LIVE" or not live_sensor_source(job):
        return job
    return dispatch_saved(repo, job, send)


def dispatch_saved(repo: Any, job: Job, send: Send, *, parent: str | None = None) -> Job:
    """Reconcile only the validated request winner, never a cross-route collision."""
    if job.get("parent_job_id") != parent or not _matches(job, _PENDING):
        return job
    dispatch(repo, job, send)
    current: Job | None = repo.get_job_summary(job["id"])
    return current or job


def _memory_page(repo: Any) -> list[str]:
    with repo._lock:
        index = repo._pending_dispatch
        page = list(islice(index, _BATCH))
        for job_id in page:
            if _matches(repo.jobs.get(job_id), _PENDING):
                index.move_to_end(job_id)
            else:
                del index[job_id]
        return page


def _page(repo: Any, after: str) -> list[str]:
    backend = backend_kind(repo)
    if backend == "memory":
        return _memory_page(repo)
    if backend == "sqlite":
        with repo._lock:
            rows = repo.connection.execute(
                "SELECT id FROM objects INDEXED BY objects_pending_dispatch "
                "WHERE kind='job' AND json_extract(data,'$.status')='ANALYZING' "
                "AND json_extract(data,'$.mode') IN ('LIVE','REANALYSIS') "
                "AND json_extract(data,'$.processing.phase')='ANALYSIS_ENQUEUE_PENDING' "
                "AND id>? ORDER BY id LIMIT ?",
                (after, _BATCH),
            ).fetchall()
    elif backend == "postgres":
        with repo._shared_cursor() as cursor:
            cursor.execute(
                "SELECT id FROM controller_objects WHERE kind='job' "
                "AND data->>'status'='ANALYZING' "
                "AND data->>'mode' IN ('LIVE','REANALYSIS') "
                "AND data->'processing'->>'phase'='ANALYSIS_ENQUEUE_PENDING' "
                "AND id>%s ORDER BY id LIMIT %s",
                (after, _BATCH),
            )
            rows = cursor.fetchall()
    else:
        return []
    return [row[0] for row in rows]


class PendingDispatch:
    """A rotating, bounded pass. A refusing first page cannot starve the rest."""

    def __init__(self, repo: Any, queue: ControllerQueue) -> None:
        self.repo = repo
        self.queue = queue
        self.after = ""

    def run_once(self) -> bool:
        page = _page(self.repo, self.after)
        self.after = page[-1] if len(page) == _BATCH else ""
        processed = False
        for job_id in page:
            current = self.repo.get_job_summary(job_id)
            if current is not None:
                processed |= dispatch(
                    self.repo,
                    current,
                    lambda job: enqueue(self.queue, job),
                    hydrate=isinstance(self.queue, MemoryControllerQueue),
                )
        return processed
