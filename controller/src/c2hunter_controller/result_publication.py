"""Persist claimed worker results before ACK; advance due captures using the same queue."""

from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pydantic import ValidationError

from . import repository_ports as ports
from .analysis_report import _ddos_summary, _validated_ddos_report
from .c2_result_admission import admit_c2_result
from .capture_delivery_store import CaptureChanged
from .capture_publication import transition_capture
from .capture_snapshot import drain_due
from .config import Settings
from .jobs import JobState, StateMachine
from .observation_publication import admit_observations, check_result_fields
from .policy_publication import admit_policy, require_policy_pin
from .queueing import ControllerQueue
from .snapshot_dispatch import PendingDispatch, mark_started


@dataclass(frozen=True, slots=True)
class ResultProcessing:
    persist: Callable[[dict[str, Any]], None]
    process_once: Callable[[], bool]
    process_due: Callable[[], bool]
    consume: Callable[[], None]


def _incompatible_guidance(module: str, payload: object) -> bool:
    return (
        module != "ddos_attack" and isinstance(payload, dict) and "pcap_attack_guidance" in payload
    )


def _check_result(module: str, payload: object) -> None:
    if module == "c2":
        return  # The pure admission step inspects the entire batch before selection.
    check_result_fields(payload, c2=False)
    if module == "network_anomaly":
        report = payload.get(module) if isinstance(payload, dict) else None
        if type(report) is not dict:
            raise ValueError("invalid network report")
        if "warnings" not in report:
            # Legacy workers can send a flow-count summary without a warnings field.
            summary = report.get("summary")
            count = summary.get("flow_count") if type(summary) is dict else None
            if type(count) is not int or count < 0:
                raise ValueError("invalid network summary")
            return
        warnings = report["warnings"]
        if type(warnings) is not list or any(type(code) is not str for code in warnings):
            raise ValueError("invalid network warnings")


def _admit_c2_fields(
    job: dict[str, Any], module: str, payload: dict[str, Any]
) -> tuple[list[dict[str, Any]], str | None]:
    """Reject wrong-owner observations too; publish neither field on partial success."""
    try:
        _check_result(module, payload)
    except ValueError:
        return [], "worker returned misplaced C2 fields"
    if module != "c2":
        return [], None
    try:
        observations = admit_observations(job, payload)
    except ValueError:
        return [], "worker returned invalid C2 observations"
    try:
        require_policy_pin(job)
        candidates, selection = admit_c2_result(job.get("analysis", {}), payload, job["id"])
        policy = admit_policy(job, payload, candidates, selection)
    except (TypeError, ValueError):
        return [], "worker returned an invalid C2 candidate selection"
    job["candidate_selection"] = selection
    job.update(observations)
    job.update(policy)
    return candidates, None


def bind_results(
    repo: ports.JobStore,
    work_queue: ControllerQueue,
    config: Settings,
    machine: StateMachine,
    finish_analysis: Callable[[str], None],
    complete_analysis: Callable[[dict[str, Any], list[dict[str, Any]]], bool],
    schedule_candidate_enrichment: Callable[[str, list[dict[str, Any]]], None],
    terminal_analysis: Callable[[dict[str, Any]], bool],
    enqueue_analysis: Callable[[dict[str, Any]], dict[str, Any]],
    process_pcap_preparations_once: Callable[[], bool],
    *,
    clock: Callable[[], datetime],
    iso_parser: Callable[[], Callable[[str], datetime]],
) -> ResultProcessing:
    def persist_claimed_result(result: dict[str, Any]) -> None:
        receipt = str(result.get("receipt", ""))
        job = repo.get_job_summary(str(result.get("job_id", "")))
        if job is None:
            work_queue.ack_result(receipt)
            return
        module = job.get("analysis", {}).get("module", "c2")

        if JobState(job["status"]) in {
            JobState.COMPLETED,
            JobState.PARTIALLY_COMPLETED,
            JobState.FAILED,
            JobState.CANCELLED,
        }:
            finish_analysis(str(job["id"]))
            work_queue.ack_result(receipt)
            return
        if result.get("status") == "EVENT":
            if result.get("event") == "ANALYSIS_STARTED":
                occurred_at = str(result.get("occurred_at") or clock().isoformat())
                mark_started(
                    repo,
                    job,
                    occurred_at,
                    attempt=(
                        int(result["preparation_attempt"])
                        if result.get("preparation_attempt") is not None
                        else None
                    ),
                    lease_token=(
                        str(result["preparation_lease_token"])
                        if result.get("preparation_lease_token") is not None
                        else None
                    ),
                )
            work_queue.ack_result(receipt)
            return
        persist_terminal_result(job, result, module, receipt)

    def persist_terminal_result(
        job: dict[str, Any], result: dict[str, Any], module: str, receipt: str
    ) -> None:
        candidates: list[dict[str, Any]] = []
        if result.get("status") == "COMPLETED":
            payload = result.get("result", {})
            if _incompatible_guidance(module, payload):
                job["error_code"] = "INVALID_DDOS_RESULT"
                job["error"] = "worker returned PCAP guidance for an incompatible module"
                machine.transition(job, JobState.FAILED, "invalid PCAP guidance owner")
                terminal_analysis(job)
                work_queue.ack_result(receipt)
                return
            candidates, error = _admit_c2_fields(job, module, payload)
            if error is not None:
                job["error_code"] = "INVALID_C2_RESULT"
                job["error"] = error
                machine.transition(job, JobState.FAILED, "invalid C2 worker result")
                publish_terminal_result(job, module, candidates, receipt)
                return
            if module == "network_anomaly":
                job["network_anomaly"] = result["result"]["network_anomaly"]
            elif module == "ddos_attack":
                try:
                    report = _validated_ddos_report(result["result"]["ddos_attack"], job)
                    from .pcap_attack_guidance_schema import validate_job_guidance

                    admitted = {**job, "ddos_attack": report}
                    admitted.pop("pcap_attack_guidance", None)
                    if "pcap_attack_guidance" in result["result"]:
                        admitted["pcap_attack_guidance"] = result["result"]["pcap_attack_guidance"]
                    guide = validate_job_guidance(admitted)
                except (KeyError, TypeError, ValueError, ValidationError):
                    job["error_code"] = "INVALID_DDOS_RESULT"
                    job["error"] = "worker returned an invalid DDoS report"
                    machine.transition(job, JobState.FAILED, "invalid DDoS worker result")
                    terminal_analysis(job)
                    work_queue.ack_result(receipt)
                    return
                job["ddos_attack"] = report
                job.pop("pcap_attack_guidance", None)
                if guide is not None:
                    job["pcap_attack_guidance"] = guide
                job["ddos_attack_summary"] = _ddos_summary(report)
            elif module != "c2":
                job["error_code"] = "UNSUPPORTED_ANALYSIS_MODULE"
                job["error"] = "worker result references an unsupported analysis module"
                machine.transition(job, JobState.FAILED, "unsupported analysis module result")
                terminal_analysis(job)
                work_queue.ack_result(receipt)
                return
            job["candidate_count"] = len(candidates)
            machine.transition(job, JobState.COMPLETED, "worker result persisted")
        else:
            worker_errors = {
                "PAYLOAD_LOAD_FAILED": "worker could not load the analysis payload",
                "ANALYSIS_EXECUTION_FAILED": "worker analysis failed",
                "UNSUPPORTED_ANALYSIS_MODULE": (
                    "worker does not support the requested analysis module"
                ),
                "INVALID_JOB_ENVELOPE": "worker job envelope is invalid",
                "ANALYSIS_WORKER_LOST": "analysis worker stopped before a durable result",
            }
            error_code = str(result.get("error_code", "WORKER_EXECUTION_FAILED"))
            if error_code not in worker_errors:
                error_code = "WORKER_EXECUTION_FAILED"
            job["error_code"] = error_code
            job["error"] = worker_errors.get(error_code, "worker execution failed")
            machine.transition(job, JobState.FAILED, "worker returned an error")
        publish_terminal_result(job, module, candidates, receipt)

    def publish_terminal_result(
        job: dict[str, Any],
        module: str,
        candidates: list[dict[str, Any]],
        receipt: str,
    ) -> None:
        processing = job.get("processing")
        if isinstance(processing, dict):
            occurred_at = str(job.get("completed_at") or clock().isoformat())
            job["processing"] = {
                **processing,
                "phase": "COMPLETED" if job["status"] == JobState.COMPLETED else "FAILED",
                "phase_started_at": occurred_at,
                "updated_at": occurred_at,
            }
        # A worker's COMPLETED envelope can still fail controller admission.
        if job["status"] == JobState.COMPLETED:
            won = complete_analysis(job, candidates)
            if won and module == "c2":
                schedule_candidate_enrichment(str(job["id"]), candidates)
        else:
            terminal_analysis(job)
        work_queue.ack_result(receipt)

    def process_results_once() -> bool:
        result = work_queue.claim_result(timeout=0)
        if result is None:
            return False
        persist_claimed_result(result)
        return True

    def advance_capture(candidate: dict[str, Any], now: datetime) -> bool:
        current = repo.get_job(str(candidate["id"]))
        if (
            current is None
            or current.get("status") != candidate.get("status")
            or current["end_time"] != candidate["end_time"]
        ):
            return False
        if current["status"] == "CAPTURING":
            before = deepcopy(current)
            machine.transition(
                current,
                JobState.UPLOADING,
                "capture ended; waiting for sensor flow batches",
            )
            return transition_capture(repo, before, current) is not None
        if not drain_due(repo, current, now, config.flow_ingestion_grace_seconds):
            return False
        return bool(enqueue_analysis(current))

    pending = PendingDispatch(repo, work_queue)

    def process_due_live_jobs_once() -> bool:
        now = clock()
        processed = pending.run_once()
        for candidate in repo.list_active_live_jobs():
            end_time = iso_parser()(str(candidate["end_time"]))
            if end_time > now:
                continue
            try:
                processed |= advance_capture(candidate, now)
            except CaptureChanged:
                # A concurrent cancellation, publication or revision won. Other jobs are due too.
                continue
        return processed

    def consume_results_once() -> None:
        process_due_live_jobs_once()
        process_pcap_preparations_once()
        result = work_queue.claim_result(timeout=1)
        if result is not None:
            persist_claimed_result(result)

    return ResultProcessing(
        persist_claimed_result,
        process_results_once,
        process_due_live_jobs_once,
        consume_results_once,
    )
