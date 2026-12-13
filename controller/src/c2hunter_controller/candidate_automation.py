"""Bind manual enrichment and automatic candidate scheduling to one runtime."""

from __future__ import annotations

import logging
from collections.abc import Callable
from functools import partial
from typing import Any, Literal, cast

from . import repository_ports as ports
from .candidate_enrichment_runtime import CandidateEnrichmentRuntime, Rejection
from .candidate_read import _integer
from .candidate_workflow_service import ManualEnrichment
from .integrations import IntegrationError, MispPublisher, ThreatIntelLookup

logger = logging.getLogger("c2hunter_controller.app")


def _external_events(misp_result: dict[str, Any], policy: dict[str, Any], event_id: str) -> bool:
    excluded_events = {
        str(policy.get("management_event_id", "")),
        event_id,
    }
    matches = misp_result.get("matches", [])
    external_matches = [
        match
        for match in matches
        if isinstance(match, dict) and str(match.get("event_id", "")) not in excluded_events
    ]
    return bool(external_matches)


def _positive_providers(
    providers: dict[str, Any], policy: dict[str, Any], event_id: str
) -> list[str]:
    positive: list[str] = []
    virustotal = providers.get("virustotal")
    if isinstance(virustotal, dict) and str(virustotal.get("status", "")).upper() == "OK":
        if _integer(virustotal.get("malicious")) + _integer(virustotal.get("suspicious")) > 0:
            positive.append("virustotal")
    abuseipdb = providers.get("abuseipdb")
    if isinstance(abuseipdb, dict) and str(abuseipdb.get("status", "")).upper() == "OK":
        threshold = int(policy.get("abuseipdb_positive_threshold", 1))
        if _integer(abuseipdb.get("abuse_confidence_score")) >= threshold:
            positive.append("abuseipdb")
    misp_result = providers.get("misp")
    if isinstance(misp_result, dict) and str(misp_result.get("status", "")).upper() == "OK":
        if _external_events(misp_result, policy, event_id):
            positive.append("misp")
    return positive


def _merge_lookup(
    providers: dict[str, dict[str, Any]], summary: dict[str, Any], result: dict[str, Any]
) -> None:
    raw_providers = result.get("providers", {})
    if isinstance(raw_providers, dict):
        providers.update(
            {
                str(name): cast(dict[str, Any], value)
                for name, value in raw_providers.items()
                if isinstance(value, dict)
            }
        )
    raw_summary = result.get("summary", {})
    if isinstance(raw_summary, dict):
        summary.update(raw_summary)


def apply_immediate_action_automation(
    timestamp: Callable[[], str],
    new_id: Callable[[], str],
    run_misp_export: Callable[[MispPublisher, str, str, str], dict[str, Any]],
    repository: ports.CandidateWorkflowStore,
    job_id: str,
    candidate: dict[str, Any],
    lookup: dict[str, Any],
    policy: dict[str, Any],
    publisher: MispPublisher | None,
) -> None:
    if candidate.get("candidate_kind") == "COMMUNICATION_STATUS":
        return
    if not policy.get("immediate_action_auto_register") or publisher is None:
        return
    event_id = str(policy.get("immediate_action_event_id", ""))
    if not event_id:
        return
    providers = lookup.get("providers", {})
    if not isinstance(providers, dict):
        return
    positive = _positive_providers(providers, policy, event_id)
    minimum = int(policy.get("immediate_action_min_positive_providers", 2))
    if len(set(positive)) < minimum:
        return
    created_at = timestamp()
    action_id = f"immediate:{candidate['id']}:{event_id}"
    action = {
        "id": action_id,
        "candidate_id": str(candidate["id"]),
        "job_id": job_id,
        "candidate_ip": str(candidate["candidate_ip"]),
        "kind": "IMMEDIATE_ACTION_REGISTRATION",
        "origin": "AUTO",
        "event_id": event_id,
        "attribute_type": "ip-src",
        "settings_version": policy.get("version"),
        "lookup_id": lookup["id"],
        "positive_providers": sorted(set(positive)),
        "created_by": "SYSTEM",
        "created_at": created_at,
        "status": "PENDING",
    }
    if not repository.claim_candidate_misp_action(action):
        return
    try:
        result = run_misp_export(
            publisher,
            event_id,
            str(candidate["candidate_ip"]),
            "C2Hunter automatic immediate action",
        )
        repository.save_candidate_misp_action(
            {
                **action,
                **result,
                "status": "EXPORTED",
                "completed_at": timestamp(),
            }
        )
        existing = repository.list_candidate_decisions(str(candidate["id"]))
        automatic = next(
            (
                item
                for item in existing
                if item.get("origin") == "AUTOMATION"
                and item.get("settings_version") == policy.get("version")
                and item.get("verdict") == "CONFIRMED_C2"
            ),
            None,
        )
        if automatic is None:
            automatic = repository.save_candidate_decision(
                {
                    "id": new_id(),
                    "candidate_id": str(candidate["id"]),
                    "job_id": job_id,
                    "candidate_ip": str(candidate["candidate_ip"]),
                    "verdict": "CONFIRMED_C2",
                    "confidence": "HIGH",
                    "note": "외부 TI 기준 충족 및 MISP 등록 확인",
                    "origin": "AUTOMATION",
                    "lookup_id": lookup["id"],
                    "settings_version": policy.get("version"),
                    "positive_providers": sorted(set(positive)),
                    "created_by": "SYSTEM",
                    "created_at": created_at,
                }
            )
            repository.save_candidate_action(
                {
                    "id": new_id(),
                    "candidate_id": str(candidate["id"]),
                    "verdict_id": automatic["id"],
                    "job_id": job_id,
                    "candidate_ip": str(candidate["candidate_ip"]),
                    "status": "PENDING",
                    "note": "자동 CONFIRMED_C2 판정으로 후속 조치가 생성되었습니다",
                    "created_by": "SYSTEM",
                    "created_at": created_at,
                }
            )
    except IntegrationError as exc:
        repository.save_candidate_misp_action(
            {
                **action,
                "status": "FAILED",
                "error_code": exc.provider,
                "error_message": exc.message,
            }
        )


def register_candidate_for_management(
    timestamp: Callable[[], str],
    run_misp_export: Callable[[MispPublisher, str, str, str], dict[str, Any]],
    repository: ports.CandidateWorkflowStore,
    job_id: str,
    candidate: dict[str, Any],
    policy: dict[str, Any],
    publisher: MispPublisher | None,
) -> None:
    if not policy.get("management_auto_register") or publisher is None:
        return
    event_id = str(policy.get("management_event_id", ""))
    if not event_id:
        return
    candidate_id = str(candidate["id"])
    action_id = f"management:{candidate_id}:{event_id}"
    action = {
        "id": action_id,
        "candidate_id": candidate_id,
        "job_id": job_id,
        "candidate_ip": str(candidate["candidate_ip"]),
        "kind": "MANAGEMENT_REGISTRATION",
        "origin": "AUTO",
        "event_id": event_id,
        "attribute_type": "ip-src",
        "settings_version": policy.get("version"),
        "created_by": "SYSTEM",
        "created_at": timestamp(),
        "status": "PENDING",
    }
    if not repository.claim_candidate_misp_action(action):
        return
    try:
        result = run_misp_export(
            publisher,
            event_id,
            str(candidate["candidate_ip"]),
            "C2Hunter candidate management registration",
        )
        repository.save_candidate_misp_action(
            {
                **action,
                **result,
                "status": "EXPORTED",
                "completed_at": timestamp(),
            }
        )
    except IntegrationError as exc:
        repository.save_candidate_misp_action(
            {
                **action,
                "status": "FAILED",
                "error_code": exc.provider,
                "error_message": exc.message,
            }
        )


def bind_candidate_automation(
    repo: ports.CandidateWorkflowStore,
    enrichment_runtime: CandidateEnrichmentRuntime,
    integration_settings: Callable[[], dict[str, Any]],
    threat_intel_for: Callable[[dict[str, Any]], ThreatIntelLookup | None],
    misp_for: Callable[[dict[str, Any]], MispPublisher | None],
    run_threat_intel_lookup: Callable[[ThreatIntelLookup, str], dict[str, Any]],
    run_misp_lookup: Callable[[MispPublisher, str], dict[str, Any]],
    timestamp: Callable[[], str],
    new_id: Callable[[], str],
    run_misp_export: Callable[[MispPublisher, str, str, str], dict[str, Any]],
) -> tuple[ManualEnrichment, Callable[[str, list[dict[str, Any]]], None]]:
    def enrich_candidate(
        job_id: str,
        candidate: dict[str, Any],
        *,
        origin: Literal["AUTO", "MANUAL"],
        pending_record: dict[str, Any] | None = None,
        persistence_repository: ports.CandidateWorkflowStore | None = None,
        settings_snapshot: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        target_repository = persistence_repository or repo
        policy = settings_snapshot or integration_settings()
        lookup_service = threat_intel_for(policy)
        publisher = misp_for(policy)
        candidate_id = str(candidate["id"])
        candidate_ip = str(candidate["candidate_ip"])
        base_record = pending_record or {
            "id": new_id(),
            "candidate_id": candidate_id,
            "job_id": job_id,
            "candidate_ip": candidate_ip,
            "origin": origin,
            "status": "PENDING",
            "fetched_at": timestamp(),
            "providers": {},
            "summary": {},
        }
        target_repository.save_candidate_ti_lookup(base_record)
        providers: dict[str, dict[str, Any]] = {}
        summary: dict[str, Any] = {}
        try:
            if lookup_service is not None:
                result = run_threat_intel_lookup(lookup_service, candidate_ip)
                _merge_lookup(providers, summary, result)
            if publisher is not None:
                try:
                    providers["misp"] = run_misp_lookup(publisher, candidate_ip)
                except IntegrationError as exc:
                    providers["misp"] = {
                        "status": "ERROR",
                        "provider": exc.provider,
                        "error": exc.message,
                    }
            summary["misp_attribute_count"] = int(
                providers.get("misp", {}).get("attribute_count", 0) or 0
            )
            summary["misp_event_count"] = int(providers.get("misp", {}).get("event_count", 0) or 0)
            failed = any(
                provider.get("status") in {"ERROR", "AUTH_ERROR", "RATE_LIMITED"}
                for provider in providers.values()
            )
            completed = {
                **base_record,
                "status": "PARTIAL" if failed else "COMPLETED",
                "fetched_at": timestamp(),
                "providers": providers,
                "summary": summary,
            }
        except IntegrationError as exc:
            completed = {
                **base_record,
                "status": "FAILED",
                "fetched_at": timestamp(),
                "providers": {
                    exc.provider: {
                        "status": "ERROR",
                        "provider": exc.provider,
                        "error": exc.message,
                    }
                },
                "summary": summary,
            }
        except Exception:
            logger.exception(
                "Unexpected candidate enrichment failure candidate_id=%s candidate_ip=%s origin=%s",
                candidate_id,
                candidate_ip,
                origin,
            )
            completed = {
                **base_record,
                "status": "FAILED",
                "fetched_at": timestamp(),
                "providers": {
                    "internal": {
                        "status": "ERROR",
                        "error": "candidate enrichment failed",
                    }
                },
                "summary": summary,
            }
        target_repository.save_candidate_ti_lookup(completed)
        if completed.get("status") in {"COMPLETED", "PARTIAL"}:
            apply_immediate_action_automation(
                timestamp,
                new_id,
                run_misp_export,
                target_repository,
                job_id,
                candidate,
                completed,
                policy,
                publisher,
            )
        return completed

    def automatic_enrichment_repository() -> ports.CandidateWorkflowStore:
        return enrichment_runtime.repository_for_worker()

    def run_automatic_enrichment(
        job_id: str,
        candidate: dict[str, Any],
        pending_record: dict[str, Any],
        settings_snapshot: dict[str, Any],
    ) -> dict[str, Any]:
        return enrich_candidate(
            job_id,
            candidate,
            origin="AUTO",
            pending_record=pending_record,
            persistence_repository=automatic_enrichment_repository(),
            settings_snapshot=settings_snapshot,
        )

    def create_automatic_enrichment_pending(
        job_id: str, candidate: dict[str, Any]
    ) -> dict[str, Any]:
        pending_record = {
            "id": new_id(),
            "candidate_id": str(candidate["id"]),
            "job_id": job_id,
            "candidate_ip": str(candidate["candidate_ip"]),
            "origin": "AUTO",
            "status": "PENDING",
            "fetched_at": timestamp(),
            "providers": {},
            "summary": {},
        }
        repo.save_candidate_ti_lookup(pending_record)
        return pending_record

    def reject_automatic_enrichment(pending_record: dict[str, Any], reason: Rejection) -> None:
        message = {
            "capacity": "automatic enrichment queue capacity exceeded",
            "stopping": "automatic enrichment is shutting down",
            "submission": "automatic enrichment submission failed",
        }[reason]
        repo.save_candidate_ti_lookup(
            {
                **pending_record,
                "status": "FAILED",
                "providers": {"internal": {"status": "ERROR", "error": message}},
            }
        )

    def schedule_candidate_enrichment(job_id: str, candidates: list[dict[str, Any]]) -> None:
        policy = integration_settings()
        publisher = misp_for(policy)
        threat_candidates = [
            candidate
            for candidate in candidates
            if candidate.get("candidate_kind", "C2") != "COMMUNICATION_STATUS"
        ]
        for candidate in threat_candidates:
            register_candidate_for_management(
                timestamp, run_misp_export, repo, job_id, candidate, policy, publisher
            )
        if threat_intel_for(policy) is None and publisher is None:
            return
        immediate_enabled = bool(policy.get("immediate_action_auto_register"))
        if not immediate_enabled and (
            not policy.get("candidate_auto_enrichment_enabled")
            or int(policy.get("candidate_auto_enrichment_limit", 0)) == 0
        ):
            return
        ordered = sorted(
            threat_candidates, key=lambda item: int(item.get("score", 0)), reverse=True
        )
        selected = (
            ordered
            if immediate_enabled
            else ordered[: int(policy["candidate_auto_enrichment_limit"])]
        )
        for candidate in selected:
            enrichment_runtime.submit(
                job_id,
                candidate,
                policy,
                create_pending=partial(create_automatic_enrichment_pending, job_id, candidate),
                run=run_automatic_enrichment,
                reject=reject_automatic_enrichment,
            )

    return enrich_candidate, schedule_candidate_enrichment
