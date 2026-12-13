"""Snapshot policy and capture inputs, advance jobs, and dispatch worker envelopes."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

from c2hunter_analysis.network_coverage import attach_network_coverage_context

from . import repository_domain_ports as domain
from . import repository_ports as ports
from .auth_store import AuthStore
from .capture_limits import limit_flow_records
from .config import Settings
from .jobs import JobState, StateMachine
from .live_capture_policy import capture_participant_sensor_ids
from .pcap_preparation_worker import PcapPreparationWorker, attach_ddos_coverage_context
from .queueing import ControllerQueue, MemoryControllerQueue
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
    begin_capture: Callable[[dict[str, Any]], dict[str, Any]]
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
        for completion in payload.completed_capture_jobs:
            current = repo.get_job_summary(completion.job_id)
            if current is None or current.get("status") != JobState.CAPTURING:
                continue
            capture = current.get("capture", {})
            limit_field = "max_packets" if completion.stop_reason == "MAX_PACKETS" else "max_bytes"
            configured_limit = capture.get(limit_field)
            if not isinstance(configured_limit, int) or configured_limit <= 0:
                continue
            participants = capture_participant_sensor_ids(current)
            if sensor_id not in participants:
                continue
            completions = dict(current.get("capture_completions", {}))
            completions[sensor_id] = {
                "stop_reason": completion.stop_reason,
                "reported_at": payload.reported_at.isoformat(),
            }
            current["capture_completions"] = completions
            if participants and participants.issubset(completions):
                capture = dict(current.get("capture", {}))
                capture.setdefault("requested_end_time", current.get("end_time"))
                current["capture"] = capture
                current["end_time"] = now.isoformat()
                current["capture_stopped_at"] = now.isoformat()
                machine.transition(
                    current,
                    JobState.UPLOADING,
                    "all assigned sensors reached the capture packet/byte limit",
                )
            repo.save_job_metadata(current)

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
        envelope: dict[str, Any] = {"id": job["id"]}
        for key in ("message_id", "preparation_attempt", "preparation_lease_token"):
            if job.get(key) is not None:
                envelope[key] = job[key]
        if isinstance(work_queue, MemoryControllerQueue):
            envelope["payload"] = job
        work_queue.enqueue(envelope)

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

    def begin_live_capture(job: dict[str, Any]) -> dict[str, Any]:
        if local_analysis_worker_health_path is not None and isinstance(flows, MemoryFlowStore):
            job["volatile_capture"] = {"owner": "local-analysis-v1", "store": flows.continuity_id}
        machine.transition(job, JobState.WAITING_FOR_SENSOR, "sensor selection validated")
        machine.transition(job, JobState.CAPTURING, "waiting for live capture range")
        return repo.save_job_metadata(job)

    def enqueue_analysis(job: dict[str, Any]) -> dict[str, Any]:
        job.setdefault("payload_signatures", payload_signature_snapshot())
        snapshot = flows.snapshot(
            list(job["sensor_ids"]),
            iso_parser()(job["start_time"]),
            iso_parser()(job["end_time"]),
        )
        job["dataset_id"] = snapshot.dataset_id
        job["flow_records"] = [dict(record) for record in snapshot.records]
        apply_job_packet_limit(job)
        attach_ddos_coverage_context(job)
        attach_network_coverage_context(job)
        job["flow_count"] = len(job["flow_records"])
        job["packet_count"] = sum(
            int(record.get("packet_count", 1)) for record in job["flow_records"]
        )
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
                (JobState.ANALYZING, "durable analysis job enqueued"),
            ]
        )
        for state, reason in transitions:
            machine.transition(job, state, reason)
        saved = repo.save_job(job)
        enqueue_worker_job(job)
        return saved

    return AnalysisDispatch(
        record_capture_completions,
        payload_signature_snapshot,
        allowlist_snapshot,
        default_detector_weights,
        apply_job_packet_limit,
        enqueue_worker_job,
        process_pcap_preparations_once,
        begin_live_capture,
        enqueue_analysis,
    )
