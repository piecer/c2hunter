"""Run local analysis and publish only the winning terminal result."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol

from c2hunter_analysis.network_coverage import attach_network_coverage_context

from . import repository_ports as ports
from .analysis_report import _ddos_summary, _validated_ddos_report
from .api_errors import ApiError
from .jobs import JobState, StateMachine
from .pcap_preparation_worker import attach_ddos_coverage_context


class InlineJobs(ports.JobSummary, ports.JobMetadataWriter, Protocol): ...


def bind_inline_analysis(
    repo: InlineJobs,
    machine: StateMachine,
    finish_analysis: Callable[[str], None],
    complete_analysis: Callable[[dict[str, Any], list[dict[str, Any]]], bool],
    schedule_candidate_enrichment: Callable[[str, list[dict[str, Any]]], None],
    apply_job_packet_limit: Callable[[dict[str, Any]], None],
    calculate: Callable[[dict[str, Any], list[dict[str, Any]]], list[dict[str, Any]]],
) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def execute_analysis(job: dict[str, Any]) -> dict[str, Any]:
        apply_job_packet_limit(job)
        attach_ddos_coverage_context(job)
        attach_network_coverage_context(job)
        for state, reason in (
            (JobState.WAITING_FOR_SENSOR, "sensors selected"),
            (JobState.CAPTURING, "dataset selected"),
            (JobState.UPLOADING, "flow records received"),
            (JobState.INGESTING, "flow records validated"),
            (JobState.ANALYZING, "detectors started"),
        ):
            machine.transition(job, state, reason)
        module = job.get("analysis", {}).get("module", "c2")
        candidates: list[dict[str, Any]]
        if module == "network_anomaly":
            from c2hunter_analysis.network_coverage import analyze_network_job

            job["network_anomaly"] = analyze_network_job(job)
            candidates = []
        elif module == "ddos_attack":
            from c2hunter_analysis.ddos_job import analyze_ddos_job

            from .pcap_attack_guidance_schema import validate_job_guidance

            try:
                result = analyze_ddos_job(job)
                report = _validated_ddos_report(result["ddos_attack"], job)
                admitted = {**job, "ddos_attack": report}
                admitted.pop("pcap_attack_guidance", None)
                if "pcap_attack_guidance" in result:
                    admitted["pcap_attack_guidance"] = result["pcap_attack_guidance"]
                guide = validate_job_guidance(admitted)
                job["ddos_attack"] = report
                job.pop("pcap_attack_guidance", None)
                if guide is not None:
                    job["pcap_attack_guidance"] = guide
            except Exception as exc:
                job["error"] = "DDoS analyzer returned an invalid result"
                job["error_code"] = "INVALID_DDOS_RESULT"
                machine.transition(job, JobState.FAILED, "invalid DDoS analysis result")
                repo.save_job_metadata(job)
                finish_analysis(str(job["id"]))
                raise ApiError(
                    500,
                    "INVALID_DDOS_RESULT",
                    "DDoS 분석 결과가 계약을 충족하지 않습니다",
                ) from exc
            job["ddos_attack_summary"] = _ddos_summary(job["ddos_attack"])
            candidates = []
        elif module == "c2":
            candidates = calculate(job, job.get("allowlist", []))
        else:
            raise ValueError(f"unsupported analysis module: {module}")
        job["candidate_count"] = len(candidates)
        job["flow_count"] = len(job.get("flow_records", []))
        job["packet_count"] = sum(
            int(record.get("packet_count", 1)) for record in job.get("flow_records", [])
        )
        machine.transition(job, JobState.COMPLETED, "analysis completed")
        if complete_analysis(job, candidates):
            if module == "c2":
                schedule_candidate_enrichment(str(job["id"]), candidates)
            return job
        winner = repo.get_job_summary(str(job["id"]))
        if winner is None:
            raise ApiError(404, "JOB_NOT_FOUND", "분석 작업을 찾을 수 없습니다")
        return winner

    return execute_analysis
