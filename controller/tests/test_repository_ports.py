"""Structural contracts and effective MRO, not just direct class member counts."""

import importlib
import inspect
from typing import get_type_hints

import pytest

from c2hunter_controller.payload_signatures_api import payload_signature_router
from c2hunter_controller.production import PostgresRepository
from c2hunter_controller.repositories import MemoryRepository, Repository, SQLiteRepository


def operations(cls):
    return {
        name: member
        for name, member in inspect.getmembers(cls, inspect.isfunction)
        if not name.startswith("_")
    }


def test_signature_router_consumes_only_the_four_signature_operations():
    contract = get_type_hints(payload_signature_router)["repository"]
    assert set(operations(contract)) == {
        "save_payload_signature",
        "get_payload_signature",
        "list_payload_signatures",
        "delete_payload_signature",
    }
    assert contract in inspect.getmro(Repository)
    ports = importlib.import_module("c2hunter_controller.repository_ports")
    assert contract is ports.SignatureStore


@pytest.mark.parametrize("backend", [MemoryRepository, SQLiteRepository, PostgresRepository])
def test_repository_methods_are_implemented_not_just_inherited_stubs(backend):
    contract = operations(Repository)
    actual = operations(backend)
    assert len(contract) == 165
    assert not contract.keys() - actual.keys()
    for name, method in contract.items():
        assert actual[name] is not method, name
        signature = inspect.signature(method)
        for optional in [False, True]:
            arguments = [
                p for p in signature.parameters.values() if optional or p.default is p.empty
            ]
            args = [None for p in arguments if p.kind == p.POSITIONAL_ONLY]
            kwargs = {p.name: None for p in arguments if p.kind != p.POSITIONAL_ONLY}
            inspect.signature(actual[name]).bind(*args, **kwargs)


# Public storage surface at 0855558. Move an operation only after reviewing its consumers.
EXPECTED = {
    "BaselineStore": (
        "control_baseline_scope",
        "page_baseline_control_events",
        "create_baseline_scope",
        "get_baseline_scope",
        "page_baseline_scopes",
        "preview_baseline_source",
        "publish_baseline_source",
        "page_baseline_sources",
    ),
    "RepositoryLifecycle": ("for_background_worker", "close", "ready"),
    "ExportQueueStore": (
        "snapshot_pcap_export_source",
        "validate_pcap_export_admission",
        "enqueue_pcap_export_job",
        "get_pcap_export_job",
        "find_pcap_export_job",
        "count_pcap_export_jobs_by_status",
        "claim_pcap_export_job",
        "heartbeat_pcap_export_job",
        "progress_pcap_export_job",
        "complete_pcap_export_job",
        "retry_pcap_export_job",
        "cancel_pcap_export_job",
        "recover_pcap_export_jobs",
        "has_active_pcap_exports",
        "validate_pcap_export_source",
        "compensate_pcap_export_artifact",
        "cleanup_pcap_export_orphans",
        "retain_pcap_export_jobs",
    ),
    "SensorStore": (
        "upsert_sensor",
        "update_sensor_heartbeat",
        "get_sensor",
        "list_sensors",
        "create_group",
        "list_groups",
        "create_enrollment",
        "get_enrollment",
        "list_enrollments",
        "save_enrollment",
        "claim_enrollment",
        "save_sensor_credential",
        "get_sensor_credential",
        "update_sensor_configuration",
    ),
    "DashboardQueries": ("query_dashboard",),
    "JobStore": (
        "create_job",
        "save_job",
        "save_job_metadata",
        "transition_job_terminal",
        "complete_job_with_candidates",
        "mark_analysis_started",
        "get_job",
        "get_job_summary",
        "get_job_by_idempotency",
        "get_job_summaries",
        "list_jobs",
        "query_job_page",
        "list_active_live_jobs",
        "delete_job",
        "delete_retained_source",
    ),
    "HistoricalSourceReader": (
        "read_historical_source",
        "read_investigation_source",
        "read_job_investigation_source",
        "read_ddos_reference",
    ),
    "CaptureStore": (
        "save_job_capture",
        "claim_pcap_preparation",
        "renew_pcap_preparation",
        "publish_pcap_preparation",
        "complete_pcap_preparation",
        "fail_pcap_preparation",
        "publish_job_capture",
        "open_job_capture",
        "get_capture_source_version",
        "get_live_capture_source_version",
        "get_live_segment_index_metadata",
        "read_capture_range",
        "get_job_capture",
        "save_sensor_pcap",
        "admit_live_segment_index",
        "save_sensor_pcap_limited",
        "get_sensor_pcap",
        "open_sensor_pcap",
        "list_sensor_pcaps",
        "list_sensor_pcaps_for_job",
    ),
    "StructuralIndexStore": (
        "begin_structural_index",
        "stage_structural_index_packets",
        "publish_structural_index",
        "abort_structural_index",
        "get_structural_index",
        "get_structural_index_identity",
        "delete_structural_indexes_for_source",
        "cleanup_stale_structural_indexes",
    ),
    "PostingIndexStore": (
        "request_posting_index",
        "request_posting_index_backfill",
        "admit_posting_index",
        "claim_posting_index",
        "heartbeat_posting_index",
        "fail_posting_index",
        "recover_posting_indexes",
        "reconcile_posting_indexes",
        "get_posting_index_queue_depth",
        "cleanup_terminal_posting_indexes",
        "cleanup_stale_posting_indexes",
        "begin_posting_index",
        "stage_posting_index_chunks",
        "publish_posting_index",
        "get_posting_index",
        "get_posting_index_identity",
        "abort_posting_index",
    ),
    "CandidateResultStore": (
        "save_candidates",
        "get_candidates",
        "get_candidate",
        "query_candidates",
        "query_candidate_page",
        "query_candidate_refs",
        "list_candidate_sets",
    ),
    "CandidateWorkflowStore": (
        "candidate_workflow_counts",
        "update_candidate",
        "delete_candidate",
        "save_candidate_decision",
        "list_candidate_decisions",
        "save_candidate_action",
        "list_candidate_actions",
        "save_candidate_ti_lookup",
        "list_candidate_ti_lookups",
        "save_candidate_misp_action",
        "claim_candidate_misp_action",
        "list_candidate_misp_actions",
        "list_candidate_workflow_records",
    ),
    "IntegrationSettingsStore": ("get_integration_settings", "save_integration_settings"),
    "AIStore": (
        "create_ai_run",
        "admit_historical_ai_run",
        "get_ai_run_by_request",
        "save_ai_run",
        "get_ai_run",
        "list_ai_runs",
        "save_ai_assessment",
        "get_ai_assessment",
        "list_ai_assessments",
        "save_ai_artifact",
        "get_ai_artifact",
        "list_ai_artifacts",
        "save_ai_feedback",
        "list_ai_feedback",
    ),
    "AuditWriter": ("append_audit_event",),
    "FlowLabelStore": ("save_flow_label", "list_flow_labels"),
    "SignatureStore": (
        "save_payload_signature",
        "get_payload_signature",
        "list_payload_signatures",
        "delete_payload_signature",
    ),
    "AllowlistStore": ("save_allowlist", "list_allowlist", "delete_allowlist"),
    "DetectorPresetStore": (
        "save_detector_weight_preset",
        "update_detector_weight_preset",
        "get_detector_weight_preset",
        "list_detector_weight_presets",
        "delete_detector_weight_preset",
        "set_default_detector_weight_preset",
    ),
    "ExportArtifactStore": (
        "save_export",
        "get_export",
        "save_export_stream",
        "get_export_metadata",
        "open_export_stream",
    ),
}


def test_facade_composes_disjoint_storage_capabilities():
    assert not {name for name in vars(Repository) if not name.startswith("_")}
    bases = {base.__name__: base for base in Repository.__bases__ if base.__name__ != "Protocol"}
    assert bases.keys() == EXPECTED.keys()
    seen = set()
    for name, expected in EXPECTED.items():
        actual = operations(bases[name])
        assert sorted(actual) == sorted(expected), name
        assert not seen.intersection(actual)
        seen.update(actual)
    assert seen == operations(Repository).keys()
    for source in ("repository_ports", "repository_domain_ports"):
        module = importlib.import_module("c2hunter_controller." + source)
        for name, cls in inspect.getmembers(module, inspect.isclass):
            if cls.__module__ == module.__name__:
                assert len(operations(cls)) <= 30, name


def test_facade_retains_runtime_annotation_resolution():
    for method in operations(Repository).values():
        assert "return" in get_type_hints(method), method.__name__


def test_capture_stream_and_repository_share_a_low_level_source_type():
    from c2hunter_controller import pcap_stream, repositories

    assert repositories.CaptureSource is pcap_stream.CaptureSource
    assert repositories.CaptureSource.__module__ == "c2hunter_controller.capture_source"


@pytest.mark.parametrize(
    ("module", "consumer", "scope"),
    [
        ("sensor_groups_api", "sensor_group_router", "SensorGroups"),
        ("detector_weight_presets_api", "detector_weight_preset_router", "DetectorPresetStore"),
        ("allowlist_api", "allowlist_router", "AllowlistOperations"),
        ("pcap_export_queue", "PcapExportQueue", "ExportQueueOperations"),
        ("candidate_enrichment_runtime", "CandidateEnrichmentRuntime", "EnrichmentStore"),
        ("local_analysis_runtime", "LocalAnalysisRuntime", "LocalAnalysisReader"),
        ("historical_baseline_api", "baseline_router", "BaselineStore"),
        ("historical_ai_http", "saved_pages_router", "AIRunReader"),
    ],
)
def test_business_consumers_do_not_receive_the_facade(module, consumer, scope):
    source = "repository_domain_ports" if scope == "BaselineStore" else "repository_ports"
    ports = importlib.import_module("c2hunter_controller." + source)
    target = getattr(importlib.import_module("c2hunter_controller." + module), consumer)
    if inspect.isclass(target):
        target = target.__init__
    contract = inspect.get_annotations(target)["repository"]
    if isinstance(contract, str):
        assert contract == scope
        contract = getattr(ports, scope)
    assert contract is not Repository
    assert contract is getattr(ports, scope)
    assert 0 < len(operations(contract)) <= 15


def test_export_execution_is_limited_to_source_reads_and_artifact_writes():
    from c2hunter_controller.pcap_export_service import PcapExportExecutor

    contract = get_type_hints(PcapExportExecutor.__init__)["repository"]
    assert set(operations(contract)) == {
        "get_job",
        "get_job_summary",
        "get_candidate",
        "get_job_capture",
        "open_job_capture",
        "list_sensor_pcaps_for_job",
        "open_sensor_pcap",
        "get_sensor_pcap",
        "save_export",
        "save_export_stream",
    }
