"""Snapshot policy and capture inputs, advance jobs, and dispatch worker envelopes."""

from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

from c2hunter_analysis.network_coverage import attach_network_coverage_context

from . import repository_domain_ports as domain
from . import repository_ports as ports
from . import snapshot_dispatch
from .auth_store import AuthStore
from .capture_limits import limit_flow_records
from .capture_publication import publish_capture, transition_capture
from .capture_snapshot import select_capture
from .config import Settings
from .jobs import JobState, StateMachine
from .live_capture_policy import attach_live_capture_delivery, capture_participant_sensor_ids
from .pcap_preparation_worker import PcapPreparationWorker, attach_ddos_coverage_context
from .queueing import ControllerQueue
from .schemas import Heartbeat
from .storage import FlowStore, MemoryFlowStore


class JobPolicy(
    ports.AllowlistStore, ports.DetectorPresetStore, ports.SignatureStore, Protocol
): ...


class JobDispatchStore(ports.JobStore, domain.CapturePreparation, Protocol): ...


@dataclass(frozen=True, slots=True)
class AnalysisDispatch:
    record_completions: Callable[[str, Heartbeat, datetime], None]
    signatures: Callable[[], list[dict[str, Any]]]
    allowlist: Callable[[], list[dict[str, Any]]]
    default_weights: Callable[[], dict[str, float] | None]
    apply_packet_limit: Callable[[dict[str, Any]], None]
    enqueue_worker: Callable[[dict[str, Any]], None]
    prepare_once: Callable[[], bool]
    prepare_admission: Callable[[dict[str, Any]], dict[str, Any]]
    admitted_capture: Callable[[dict[str, Any]], dict[str, Any]]
    enqueue: Callable[[dict[str, Any]], dict[str, Any]]


def bind_dispatch(
    repo: JobDispatchStore,
    policy: JobPolicy,
    config: Settings,
    flows: FlowStore,
    work_queue: ControllerQueue,
    machine: StateMachine,
    effective_auth_store: AuthStore | None,
    local_analysis_worker_health_path: Path | None,
    *,
    iso_parser: Callable[[], Callable[[str], datetime]],
) -> AnalysisDispatch:
    def record_capture_completions(sensor_id: str, payload: Heartbeat, now: datetime) -> None:
        from .api_errors import ApiError
        from .capture_publication import completion_binding, merge_completion_time
        from .schemas import CaptureCompletion

        def report(current: dict[str, Any], completion: CaptureCompletion) -> bool:
            capture = current.get("capture", {})
            limit_field = "max_packets" if completion.stop_reason == "MAX_PACKETS" else "max_bytes"
            configured_limit = capture.get(limit_field)
            if not isinstance(configured_limit, int) or configured_limit <= 0:
                return True
            participants = capture_participant_sensor_ids(current)
            if sensor_id not in participants:
                return True
            before = deepcopy(current)
            completions = dict(current.get("capture_completions", {}))
            completions[sensor_id] = {
                "stop_reason": completion.stop_reason,
                "reported_at": payload.reported_at.isoformat(),
            }
            current["capture_completions"] = completions
            complete = participants.issubset(completions)
            try:
                merge_completion_time(current, now, complete=complete)
            except (KeyError, TypeError, ValueError) as exc:
                raise ApiError(409, "CAPTURE_CHANGED", "Invalid capture window") from exc
            if complete:
                machine.transition(
                    current,
                    JobState.UPLOADING,
                    "all assigned sensors reached the capture packet/byte limit",
                )
            return transition_capture(repo, before, current) is not None

        for completion in payload.completed_capture_jobs:
            current = repo.get_job_summary(completion.job_id)
            if current is None or current.get("status") != JobState.CAPTURING:
                continue
            binding = completion_binding(current)
            for _ in range(3):
                if report(current, completion):
                    break
                current = repo.get_job_summary(completion.job_id)
                # A deadline or terminal winner makes this a legitimate late report.
                if current is None or current.get("status") != JobState.CAPTURING:
                    break
                if completion_binding(current) != binding:
                    raise ApiError(409, "CAPTURE_CHANGED", "Capture assignment changed")
            else:
                raise ApiError(
                    503,
                    "CAPTURE_COMPLETION_RETRY",
                    "Capture completion was not recorded; retry the heartbeat",
                    headers={"Retry-After": "1"},
                )

    def payload_signature_snapshot() -> list[dict[str, Any]]:
        return [
            dict(signature)
            for signature in policy.list_payload_signatures()
            if signature.get("enabled") is True
        ]

    def allowlist_snapshot() -> list[dict[str, Any]]:
        return [dict(entry) for entry in policy.list_allowlist()]

    def default_detector_weights() -> dict[str, float] | None:
        preset = next(
            (
                preset
                for preset in policy.list_detector_weight_presets()
                if preset.get("is_default") is True
            ),
            None,
        )
        return dict(preset["detector_weights"]) if preset is not None else None

    def apply_job_packet_limit(job: dict[str, Any]) -> None:
        capture = job.get("capture", {})
        records, summary = limit_flow_records(
            list(job.get("flow_records", [])), capture.get("max_packets")
        )
        job["flow_records"] = records
        if summary["discarded_packets"] <= 0:
            return
        job["capture_limit"] = summary
        warning = (
            "capture.max_packets 제한으로 분석 데이터셋을 "
            f"{summary['retained_packets']} packets로 절단했습니다 "
            f"({summary['discarded_packets']} packets 제외)"
        )
        warnings = job.setdefault("warnings", [])
        if warning not in warnings:
            warnings.append(warning)

    def enqueue_worker_job(job: dict[str, Any]) -> None:
        snapshot_dispatch.enqueue(work_queue, job)

    pcap_preparation_worker = PcapPreparationWorker(
        repo,
        enqueue=enqueue_worker_job,
        lease_seconds=config.pcap_preparation_lease_seconds,
        lease_renew_seconds=config.pcap_preparation_lease_renew_seconds,
        max_attempts=config.pcap_preparation_max_attempts,
        max_packets=config.pcap_upload_max_packets,
    )

    pcap_preparation_worker.auth_store = effective_auth_store

    def process_pcap_preparations_once() -> bool:
        return pcap_preparation_worker.run_once()

    def prepare_admission(job: dict[str, Any]) -> dict[str, Any]:
        # Only a detached proposal may be activated. Publish the complete LIVE
        # image, parts and idempotency binding in the one authorized reservation.
        if job.get("mode") != "LIVE" or config.inline_flow_records_enabled:
            return job
        if local_analysis_worker_health_path is not None and isinstance(flows, MemoryFlowStore):
            job["volatile_capture"] = {"owner": "local-analysis-v1", "store": flows.continuity_id}
        machine.transition(job, JobState.WAITING_FOR_SENSOR, "sensor selection validated")
        machine.transition(job, JobState.CAPTURING, "waiting for live capture range")
        return job

    def admitted_capture(job: dict[str, Any]) -> dict[str, Any]:
        # Reflect a concurrent rename or cancellation. After deletion the 201
        # remains a receipt for the original commit, never a second write.
        return repo.get_job_summary(job["id"]) or job

    def prepare_dataset(job: dict[str, Any]) -> int | None:
        window = (iso_parser()(job["start_time"]), iso_parser()(job["end_time"]))
        if job["mode"] == "LIVE":
            view = select_capture(repo, job, flows, window=window)
            snapshot = view.snapshot
            attach_live_capture_delivery(job, view.delivery)
            revision = view.revision
        else:
            snapshot = flows.snapshot(list(job["sensor_ids"]), *window)
            revision = None
        job["dataset_id"] = snapshot.dataset_id
        job["flow_records"] = list(snapshot.records)
        apply_job_packet_limit(job)
        attach_ddos_coverage_context(job)
        attach_network_coverage_context(job)
        job["flow_count"] = len(job["flow_records"])
        job["packet_count"] = sum(
            int(record.get("packet_count", 1)) for record in job["flow_records"]
        )
        return revision

    def transition_to_analysis(job: dict[str, Any], dispatch_reason: str) -> None:
        transitions: list[tuple[JobState, str]] = []
        current_state = JobState(job["status"])
        if current_state == JobState.CREATED:
            transitions.extend(
                [
                    (JobState.WAITING_FOR_SENSOR, "sensor selection validated"),
                    (JobState.CAPTURING, "stored capture range selected"),
                ]
            )
        if current_state != JobState.UPLOADING:
            transitions.append((JobState.UPLOADING, "persisted flow batches selected"))
        transitions.extend(
            [
                (JobState.INGESTING, "immutable dataset snapshot created"),
                (JobState.ANALYZING, dispatch_reason),
            ]
        )
        for state, reason in transitions:
            machine.transition(job, state, reason)

    def enqueue_analysis(job: dict[str, Any]) -> dict[str, Any]:
        before = deepcopy(job) if job["mode"] == "LIVE" else None
        job.setdefault("payload_signatures", payload_signature_snapshot())
        revision = prepare_dataset(job)
        if before is None:
            transition_to_analysis(job, "durable analysis job enqueued")
            saved = repo.save_job(job)
            enqueue_worker_job(saved)
            return saved
        transition_to_analysis(job, "immutable dataset ready for worker dispatch")
        snapshot_dispatch.stage(job)
        winner = publish_capture(repo, before, job, revision)
        if winner is None:
            return {}
        snapshot_dispatch.dispatch(repo, winner, enqueue_worker_job)
        return winner

    return AnalysisDispatch(
        record_capture_completions,
        payload_signature_snapshot,
        allowlist_snapshot,
        default_detector_weights,
        apply_job_packet_limit,
        enqueue_worker_job,
        process_pcap_preparations_once,
        prepare_admission,
        admitted_capture,
        enqueue_analysis,
    )
