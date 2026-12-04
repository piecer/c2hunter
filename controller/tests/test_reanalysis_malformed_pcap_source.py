"""Malformed retained PCAP roots reach selection admission without data repair."""

from copy import deepcopy
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from publication_fixtures import publication_adapter  # noqa: F401
from test_ddos_reference_admission import capture
from test_pcap_guidance_contract import producer
from test_reanalysis_traffic_selection_api import selected_child, selection_world

from c2hunter_controller.api_errors import ApiError
from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.pcap_attack_guidance_schema import (
    GuidanceError,
    guidance_summary,
    project_job_guidance,
    validate_job_guidance,
)
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.reanalysis_selection import prepare_reanalysis_traffic
from c2hunter_controller.repositories import (
    ArtifactStorageError,
    MemoryRepository,
    SQLiteRepository,
)
from c2hunter_controller.schemas import ReanalysisTrafficSelection


def stored_metadata(repository, job_id):
    """Observe stored corruption without invoking the projection under test."""
    if isinstance(repository, MemoryRepository):
        return deepcopy(repository.jobs[job_id])
    return deepcopy(repository._get("job", job_id))


@pytest.fixture(params=["memory", "sqlite"])
def pcap_repository(request, tmp_path):
    repository = (
        MemoryRepository() if request.param == "memory" else SQLiteRepository(tmp_path / "pcap.db")
    )
    try:
        yield repository
    finally:
        if isinstance(repository, SQLiteRepository):
            repository.close()


@pytest.mark.parametrize("analysis", [None, [], "invalid", 7, False])
@pytest.mark.parametrize(
    "selection", [{}, {"include_filters": [{"protocol": "udp"}]}], ids=["reset", "replace"]
)
def test_real_http_pcap_malformed_root_rejects_selection_before_allocation(
    pcap_repository, analysis, selection
):
    repository = pcap_repository
    queue = MemoryControllerQueue()
    app = create_app(Settings(environment="test"), repository, queue=queue)
    with TestClient(app, raise_server_exceptions=False) as client:
        created = client.post(
            "/api/v1/pcap-analysis-jobs",
            params={
                "name": "retained PCAP root",
                "filename": "owned.pcap",
                "idempotency_key": "root",
            },
            content=capture(),
            headers={"content-type": "application/octet-stream"},
        )
        assert created.status_code == 201, created.text
        root = repository.get_job(created.json()["id"])
        assert root["status"] == "COMPLETED"
        assert root["source_type"] == "PCAP_UPLOAD"
        selected = client.post(
            f"/api/v1/analysis-jobs/{root['id']}/reanalyze",
            json={"idempotency_key": "selected", "traffic_selection": {}},
        )
        assert selected.status_code == 201, selected.text
        child = repository.get_job(selected.json()["id"])
        assert child["status"] == "COMPLETED"
        assert child["traffic_selection"]["source_job_id"] == root["id"]
        # Local stored corruption, not an HTTP corruption or authorization claim.
        root["analysis"] = analysis
        repository.save_job_metadata(root)
        stored_root = stored_metadata(repository, root["id"])
        assert stored_root["analysis"] == analysis
        before_child = deepcopy(repository.get_job(child["id"]))
        with (
            patch("c2hunter_controller.app.build_job") as allocate,
            patch.object(repository, "create_job", wraps=repository.create_job) as reserve,
        ):
            response = client.post(
                f"/api/v1/analysis-jobs/{child['id']}/reanalyze",
                json={"idempotency_key": "reset-from-corrupt-root", "traffic_selection": selection},
            )
        allocate.assert_not_called()
        reserve.assert_not_called()
        assert repository.get_job_by_idempotency("reset-from-corrupt-root") is None
        assert stored_metadata(repository, root["id"]) == stored_root
        assert repository.get_job(child["id"]) == before_child
        assert not queue.jobs
        assert response.status_code == 409, response.text
        assert response.json()["error"]["code"] == "REANALYSIS_SELECTION_SOURCE_UNAVAILABLE"


@pytest.mark.parametrize("analysis", [None, [], "invalid", 7, False])
@pytest.mark.parametrize("read", [validate_job_guidance, project_job_guidance, guidance_summary])
def test_present_guidance_with_malformed_analysis_remains_typed_refusal(analysis, read):
    job = producer()
    job["analysis"] = analysis
    before = deepcopy(job)
    with pytest.raises(GuidanceError, match="invalid PCAP attack guidance"):
        read(job)
    assert job == before


@pytest.mark.parametrize(
    "has_analysis,analysis",
    [(True, None), (True, []), (True, "invalid"), (True, 7), (True, False), (False, None)],
)
def test_absent_guidance_shape_safe_on_all_repository_read_surfaces(
    adapter, has_analysis, analysis
):
    job = producer()
    job.pop("pcap_attack_guidance")
    job.update(status="COMPLETED", candidate_count=0, idempotency_key="shape-safe")
    if has_analysis:
        job["analysis"] = analysis
    else:
        job.pop("analysis")
    job["pcap_attack_guidance_summary"] = {"status": "REVIEW_CANDIDATES"}
    adapter.save_job(job)
    before = stored_metadata(adapter, job["id"])
    for projected in (
        adapter.get_job(job["id"]),
        adapter.get_job_summary(job["id"]),
        adapter.get_job_summaries([job["id"]])[job["id"]],
        adapter.list_jobs()[0],
    ):
        assert ("analysis" in projected) == has_analysis
        if has_analysis:
            assert projected["analysis"] == analysis
        assert "pcap_attack_guidance" not in projected
        assert "pcap_attack_guidance_summary" not in projected
    assert stored_metadata(adapter, job["id"]) == before


@pytest.mark.parametrize("compact", [False, True])
def test_valid_guidance_preserves_validation_owner_and_compact_summary(compact):
    job = producer()
    before = deepcopy(job)
    projected = project_job_guidance(job, compact=compact)
    assert validate_job_guidance(job) == job["pcap_attack_guidance"]
    expected = {**job, "pcap_attack_guidance_summary": guidance_summary(job)}
    if compact:
        expected.pop("pcap_attack_guidance")
    assert projected == expected
    assert job == before


@pytest.mark.parametrize("source_type", ["PCAP_UPLOAD", "SENSOR"])
@pytest.mark.parametrize(
    "analysis", [{}, {"module": "c2"}, {"module": "network_anomaly"}, {"module": "ddos_attack"}]
)
def test_absent_guidance_legacy_module_summary_defaults_are_unchanged(source_type, analysis):
    job = {"source_type": source_type, "analysis": analysis}
    expected = deepcopy(job)
    if source_type == "PCAP_UPLOAD" and analysis.get("module") == "ddos_attack":
        expected["pcap_attack_guidance_summary"] = {"status": "UNAVAILABLE"}
    assert project_job_guidance(job) == expected
    assert validate_job_guidance(job) is None


@pytest.mark.parametrize(
    "outage",
    [
        ArtifactStorageError("owned storage outage"),
        ApiError(503, "PCAP_STORAGE_UNAVAILABLE", "owned outage"),
    ],
)
def test_retained_source_storage_failure_keeps_exact_typed_meaning(outage):
    repository, client, root = selection_world()
    try:
        child = selected_child(repository, client, root)
        before = deepcopy(child)

        def failed_root_read(job_id):
            assert job_id == root["id"]
            raise outage

        with pytest.raises(type(outage)) as caught:
            prepare_reanalysis_traffic(child, ReanalysisTrafficSelection(), failed_root_read)
        assert caught.value is outage
        assert child == before
    finally:
        client.close()
