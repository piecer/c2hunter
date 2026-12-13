"""Link job reservation and terminal winners to the existing audit store."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from . import repository_ports as ports
from .auth_job_context import current_job_audit
from .auth_store import AuthStore


@dataclass(frozen=True, slots=True)
class JobPublication:
    reserve: Callable[[dict[str, Any]], tuple[dict[str, Any], bool]]
    finish: Callable[[str], None]
    terminal: Callable[[dict[str, Any]], bool]
    complete: Callable[[dict[str, Any], list[dict[str, Any]]], bool]


def bind_publication(
    repo: ports.JobStore, effective_auth_store: AuthStore | None
) -> JobPublication:
    def reserve_analysis(job: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        context = current_job_audit()
        if context is not None:
            return repo.create_job(
                job, before_create=lambda: context.reserve("analysis", str(job["id"]))
            )
        return repo.create_job(job)

    def finish_analysis(job_id: str) -> None:
        if effective_auth_store is None:
            return
        winner = repo.get_job_summary(job_id)
        if winner is not None:
            effective_auth_store.finish_job("analysis", job_id, str(winner["status"]))

    def terminal_analysis(job: dict[str, Any]) -> bool:
        won = repo.transition_job_terminal(job)
        finish_analysis(str(job["id"]))
        return won

    def complete_analysis(job: dict[str, Any], candidates: list[dict[str, Any]]) -> bool:
        won = repo.complete_job_with_candidates(job, candidates)
        finish_analysis(str(job["id"]))
        return won

    return JobPublication(reserve_analysis, finish_analysis, terminal_analysis, complete_analysis)
