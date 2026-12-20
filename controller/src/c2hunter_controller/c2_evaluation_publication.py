"""Rehearse production publication in private SQLite, never an operational store."""

from __future__ import annotations

from contextlib import closing
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from .config import Settings
from .jobs import StateMachine
from .policy_publication import pin_policy_signatures
from .queueing import MemoryControllerQueue
from .repositories import SQLiteRepository
from .result_publication import bind_results


class ReplayQueue(MemoryControllerQueue):
    def __init__(self) -> None:
        super().__init__()
        self.acknowledged: list[str] = []

    def ack_result(self, receipt: str) -> None:
        super().ack_result(receipt)
        self.acknowledged.append(receipt)


def _pending_input(job: dict[str, Any]) -> dict[str, Any]:
    # The in-process selector populates these. Only the final admission may publish them.
    outputs = {"candidate_selection", "c2_policy_trace", "c2_policy_coverage"}
    pending = deepcopy({key: value for key, value in job.items() if key not in outputs})
    pending.setdefault("payload_signatures", [])
    pin_policy_signatures(pending)
    return pending


def replay_publication(job: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    """Return readback from a reopened store after real result admission/publication.

    Only the synchronous publication seam executes. Queue delivery is an in-memory
    adapter; enrichment, TI, model calls, background work and LIVE are not exercised.
    The temporary directory and database are exclusively owned by this invocation.
    """
    envelope = _pending_input(job)
    envelope.update(status="ANALYZING", transitions=[], idempotency_key=f"offline:{job['id']}")
    queue = ReplayQueue()
    receipt = f"offline:{job['id']}"
    queue.results.append(
        {"job_id": job["id"], "status": "COMPLETED", "receipt": receipt, "result": deepcopy(result)}
    )
    with TemporaryDirectory(prefix="c2-evaluation-publication-") as directory:
        path = Path(directory) / "publication.sqlite"
        with closing(SQLiteRepository(path)) as repository:
            repository.save_job(envelope)
            processing = bind_results(
                repository,
                queue,
                # Fixed internal defaults: do not load the caller's service environment.
                Settings.model_construct(environment="test"),
                StateMachine(),
                lambda job_id: None,
                repository.complete_job_with_candidates,
                lambda job_id, candidates: None,
                repository.transition_job_terminal,
                lambda pending: pending,
                lambda: False,
                clock=lambda: datetime.now(UTC),
                iso_parser=lambda: datetime.fromisoformat,
            )
            if not processing.process_once():
                raise ValueError("local publication did not consume the result")
        with closing(SQLiteRepository(path)) as reader:
            stored = reader.get_job(str(job["id"]))
            if stored is None:
                raise ValueError("local publication job missing on readback")
            return {
                "backend": "INVOCATION_OWNED_SQLITE",
                "status": stored["status"],
                "error_code": stored.get("error_code"),
                "acknowledged": queue.acknowledged == [receipt],
                "readback_verified": True,
                "candidate_selection": stored.get("candidate_selection"),
                "candidates": reader.get_candidates(str(job["id"])),
            }
