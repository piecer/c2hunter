"""Offline publication uses real admission and an invocation-owned SQLite store."""

import json
from copy import deepcopy

import pytest
from test_c2_evaluation_manifest import encode, manifest_data, prepared_manifest

from c2hunter_controller.c2_evaluation_manifest import load_manifest
from c2hunter_controller.jobs import calculate


def test_local_publication_reads_back_actual_production_admission() -> None:
    from c2hunter_controller.c2_evaluation_publication import replay_publication

    job = load_manifest(encode(manifest_data())).cases[0].job.detector_input()
    job["id"] = "case-a"
    candidates = calculate(job, job["allowlist"])
    result = {"candidates": candidates, "candidate_selection": job["candidate_selection"]}
    before = deepcopy((job, result))
    observed = replay_publication(job, result)
    assert observed["backend"] == "INVOCATION_OWNED_SQLITE"
    assert observed["status"] == "COMPLETED"
    assert observed["acknowledged"] is True
    assert observed["readback_verified"] is True
    assert observed["candidates"] == json.loads(json.dumps(candidates, default=str))
    assert observed["candidate_selection"] == job["candidate_selection"]
    assert (job, result) == before


def test_local_publication_does_not_claim_rejected_results_are_published() -> None:
    from c2hunter_controller.c2_evaluation_publication import replay_publication

    job = load_manifest(encode(manifest_data())).cases[0].job.detector_input()
    job["id"] = "rejected-case"
    candidates = calculate(job, job["allowlist"])
    result = {"candidates": candidates, "candidate_selection": job["candidate_selection"]}
    result["candidate_selection"]["selected_count"] = 999
    observed = replay_publication(job, result)
    assert observed["status"] == "FAILED"
    assert observed["error_code"] == "INVALID_C2_RESULT"
    assert observed["candidates"] == []
    assert observed["acknowledged"] is True


def test_publication_storage_fault_propagates_without_ack(monkeypatch: pytest.MonkeyPatch) -> None:
    from c2hunter_controller import c2_evaluation_publication as publication

    job = load_manifest(encode(manifest_data())).cases[0].job.detector_input()
    job["id"] = "fault-case"
    candidates = calculate(job, job["allowlist"])
    queue = publication.ReplayQueue()
    monkeypatch.setattr(publication, "ReplayQueue", lambda: queue)
    failure = OSError("injected private-store failure")

    def denied(*args, **kwargs):
        raise failure

    monkeypatch.setattr(publication.SQLiteRepository, "complete_job_with_candidates", denied)
    with pytest.raises(OSError) as raised:
        publication.replay_publication(job, {"candidates": candidates})
    assert raised.value is failure
    assert queue.acknowledged == []


def test_report_credits_only_read_back_local_publication() -> None:
    from c2hunter_controller.c2_evaluation import evaluate_manifest

    report = evaluate_manifest(
        prepared_manifest(manifest_data(), local_publication=True),
        split="VALIDATION",
        ai_limit=1,
        local_publication=True,
    )
    assert report["publication_status"] == "LOCAL_SQLITE_REPLAY"
    assert report["operational_effectiveness_verified"] is False
    assert report["miss_ledger"][0]["locally_published"] is True
    assert report["metrics"]["local_publication_episode_recall"]["value"] == 1.0
    assert report["cases"][0]["publication"]["readback_verified"] is True
    assert report["cases"][0]["publication"]["status"] == "COMPLETED"
