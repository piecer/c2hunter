"""Resolve stored integration settings, clients and per-application request serialization."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from . import repository_ports as ports
from .config import Settings
from .integrations import (
    JsonHttpClient,
    MispClient,
    MispPublisher,
    SerializedJsonHttpClient,
    SerializedRequestGate,
    ThreatIntelLookup,
    ThreatIntelService,
)


@dataclass(frozen=True, slots=True)
class IntegrationPolicy:
    settings: Callable[[], dict[str, Any]]
    gate: SerializedRequestGate
    threat_intel_for: Callable[[dict[str, Any]], ThreatIntelLookup | None]
    misp_for: Callable[[dict[str, Any]], MispPublisher | None]
    lookup: Callable[[ThreatIntelLookup, str], dict[str, Any]]
    misp_lookup: Callable[[MispPublisher, str], dict[str, Any]]
    misp_export: Callable[[MispPublisher, str, str, str], dict[str, Any]]


def bind_integrations(
    repo: ports.IntegrationSettingsStore,
    config: Settings,
    threat_intel_service: ThreatIntelLookup | None,
    misp_client: MispPublisher | None,
    virustotal_key: str,
    abuseipdb_key: str,
    misp_key: str,
    *,
    timestamp: Callable[[], str],
) -> IntegrationPolicy:
    def environment_integration_settings() -> dict[str, Any]:
        return {
            "version": 1,
            "virustotal_enabled": bool(virustotal_key or threat_intel_service is not None),
            "abuseipdb_enabled": bool(abuseipdb_key or threat_intel_service is not None),
            "misp_enabled": bool((config.misp_url and misp_key) or misp_client is not None),
            "misp_url": config.misp_url,
            "misp_verify_tls": config.misp_verify_tls,
            "threat_intel_timeout_seconds": config.threat_intel_timeout_seconds,
            "threat_intel_request_delay_seconds": config.threat_intel_request_delay_seconds,
            "abuseipdb_max_age_days": config.abuseipdb_max_age_days,
            "abuseipdb_positive_threshold": 1,
            "candidate_auto_enrichment_enabled": config.candidate_auto_enrichment_limit > 0,
            "candidate_auto_enrichment_limit": config.candidate_auto_enrichment_limit,
            "candidate_auto_enrichment_workers": config.candidate_auto_enrichment_workers,
            "candidate_auto_enrichment_queue_capacity": (
                config.candidate_auto_enrichment_queue_capacity
            ),
            "management_event_id": config.misp_default_event_id,
            "management_auto_register": False,
            "immediate_action_event_id": "",
            "immediate_action_auto_register": False,
            "immediate_action_min_positive_providers": 2,
            "updated_by": "ENVIRONMENT_IMPORT",
            "updated_at": timestamp(),
        }

    imported_settings = repo.get_integration_settings()
    if imported_settings is None:
        imported_settings, _ = repo.save_integration_settings(
            environment_integration_settings(), expected_version=0
        )

    def integration_settings() -> dict[str, Any]:
        stored = repo.get_integration_settings() or imported_settings
        return {**environment_integration_settings(), **(stored or {})}

    def threat_intel_for(policy: dict[str, Any]) -> ThreatIntelLookup | None:
        if not policy.get("virustotal_enabled") and not policy.get("abuseipdb_enabled"):
            return None
        if threat_intel_service is not None:
            return threat_intel_service
        virustotal = virustotal_key if policy.get("virustotal_enabled") else ""
        abuseipdb = abuseipdb_key if policy.get("abuseipdb_enabled") else ""
        if not virustotal and not abuseipdb:
            return None
        return ThreatIntelService(
            virustotal_api_key=virustotal,
            abuseipdb_api_key=abuseipdb,
            abuseipdb_max_age_days=int(policy["abuseipdb_max_age_days"]),
            http_client=SerializedJsonHttpClient(
                JsonHttpClient(float(policy["threat_intel_timeout_seconds"])),
                external_request_gate,
            ),
        )

    def misp_for(policy: dict[str, Any]) -> MispPublisher | None:
        if not policy.get("misp_enabled"):
            return None
        if misp_client is not None:
            return misp_client
        url = str(policy.get("misp_url", ""))
        if not url or not misp_key:
            return None
        return MispClient(
            url,
            misp_key,
            http_client=SerializedJsonHttpClient(
                JsonHttpClient(
                    float(policy["threat_intel_timeout_seconds"]),
                    verify_tls=bool(policy["misp_verify_tls"]),
                ),
                external_request_gate,
            ),
        )

    external_request_gate = SerializedRequestGate(
        lambda: float(integration_settings()["threat_intel_request_delay_seconds"])
    )

    def run_threat_intel_lookup(service: ThreatIntelLookup, ip_address: str) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            return service.lookup_ip(ip_address)

        return (
            external_request_gate.run(operation) if service is threat_intel_service else operation()
        )

    def run_misp_lookup(publisher: MispPublisher, ip_address: str) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            return publisher.lookup_ip(ip_address)

        return external_request_gate.run(operation) if publisher is misp_client else operation()

    def run_misp_export(
        publisher: MispPublisher, event_id: str, ip_address: str, comment: str
    ) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            return publisher.add_ip_attribute(event_id, ip_address, comment)

        return external_request_gate.run(operation) if publisher is misp_client else operation()

    return IntegrationPolicy(
        integration_settings,
        external_request_gate,
        threat_intel_for,
        misp_for,
        run_threat_intel_lookup,
        run_misp_lookup,
        run_misp_export,
    )
