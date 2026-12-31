"""Candidate verdict, threat-intelligence, and MISP workflow tests."""

from __future__ import annotations

import threading
import time
from contextlib import closing
from typing import Any
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from c2hunter_controller import candidate_workflow_service
from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.integrations import IntegrationError
from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository
from c2hunter_controller.schemas import CandidateBulkOperationCreate


class FakeThreatIntelService:
    def __init__(self) -> None:
        self.lookups: list[str] = []

    def lookup_ip(self, ip_address: str) -> dict[str, Any]:
        self.lookups.append(ip_address)
        return {
            "ip_address": ip_address,
            "fetched_at": "2026-08-08T00:00:00+00:00",
            "summary": {
                "malicious": 7,
                "suspicious": 2,
                "abuse_confidence_score": 85,
            },
            "providers": {
                "virustotal": {"status": "OK", "malicious": 7, "suspicious": 2},
                "abuseipdb": {"status": "OK", "abuse_confidence_score": 85},
            },
        }


class FakeMispClient:
    def __init__(self) -> None:
        self.exports: list[tuple[str, str, str]] = []
        self.lookups: list[str] = []
        self.fail = False

    def lookup_ip(self, ip_address: str) -> dict[str, Any]:
        self.lookups.append(ip_address)
        return {
            "status": "OK",
            "attribute_count": 2,
            "event_count": 1,
            "matches": [{"attribute_id": "77", "event_id": "42", "type": "ip-src"}],
        }

    def add_ip_attribute(self, event_id: str, ip_address: str, comment: str) -> dict[str, Any]:
        if self.fail:
            raise IntegrationError("misp", "MISP service unavailable")
        self.exports.append((event_id, ip_address, comment))
        return {"attribute_id": "9001", "event_id": event_id, "value": ip_address}


def _client() -> tuple[TestClient, MemoryRepository, FakeThreatIntelService, FakeMispClient]:
    repository = MemoryRepository()
    repository.jobs["job-1"] = {"id": "job-1", "name": "candidate workflow"}
    repository.save_candidates(
        "job-1",
        [
            {
                "id": "candidate-1",
                "candidate_ip": "203.0.113.44",
                "score": 75,
                "severity": "HIGH",
                "evidence": [],
                "adjustments": [],
                "hosts": ["10.0.0.1", "10.0.0.2"],
                "sensors": ["sensor-1"],
            }
        ],
    )
    threat_intel = FakeThreatIntelService()
    misp = FakeMispClient()
    client = TestClient(
        create_app(
            Settings(
                environment="test",
                misp_default_event_id="42",
                threat_intel_request_delay_seconds=0,
            ),
            repository,
            threat_intel_service=threat_intel,
            misp_client=misp,
        )
    )
    return client, repository, threat_intel, misp


def test_admin_can_persist_public_integration_settings_without_api_keys() -> None:
    client, repository, _, _ = _client()

    initial = client.get("/api/v1/integration-settings")
    payload = {
        "expected_version": initial.json()["version"],
        "virustotal_enabled": True,
        "abuseipdb_enabled": True,
        "misp_enabled": True,
        "misp_url": "https://misp.example",
        "misp_verify_tls": True,
        "threat_intel_timeout_seconds": 8,
        "threat_intel_request_delay_seconds": 1.5,
        "abuseipdb_max_age_days": 30,
        "abuseipdb_positive_threshold": 80,
        "candidate_auto_enrichment_enabled": True,
        "candidate_auto_enrichment_limit": 50,
        "candidate_auto_enrichment_workers": 4,
        "candidate_auto_enrichment_queue_capacity": 200,
        "management_event_id": "100",
        "management_auto_register": False,
        "immediate_action_event_id": "200",
        "immediate_action_auto_register": True,
        "immediate_action_min_positive_providers": 2,
    }
    response = client.put("/api/v1/integration-settings", json=payload)

    assert response.status_code == 200
    assert response.json()["version"] == initial.json()["version"] + 1
    assert response.json()["abuseipdb_positive_threshold"] == 80
    assert response.json()["threat_intel_request_delay_seconds"] == 1.5
    assert "api_key" not in str(response.json()).lower()
    assert repository.get_integration_settings()["immediate_action_event_id"] == "200"

    conflict = client.put(
        "/api/v1/integration-settings",
        json=payload,
    )
    assert conflict.status_code == 409


def test_legacy_settings_update_preserves_request_delay() -> None:
    client, _, _, _ = _client()
    current = client.get("/api/v1/integration-settings").json()
    payload = {
        key: value
        for key, value in current.items()
        if key not in {"version", "updated_at", "updated_by", "threat_intel_request_delay_seconds"}
    }
    payload["expected_version"] = current["version"]

    response = client.put("/api/v1/integration-settings", json=payload)

    assert response.status_code == 200
    assert response.json()["threat_intel_request_delay_seconds"] == 0


def test_saved_enrichment_runtime_settings_are_applied_after_restart() -> None:
    repository = MemoryRepository()
    first_app = create_app(
        Settings(
            environment="test",
            candidate_auto_enrichment_workers=7,
            candidate_auto_enrichment_queue_capacity=70,
        ),
        repository,
    )
    current = first_app.state.integration_settings()
    stored, status = repository.save_integration_settings(
        {
            **current,
            "candidate_auto_enrichment_workers": 1,
            "candidate_auto_enrichment_queue_capacity": 2,
        },
        expected_version=current["version"],
    )
    assert status == "OK"
    assert stored is not None

    restarted_app = create_app(
        Settings(
            environment="test",
            candidate_auto_enrichment_workers=7,
            candidate_auto_enrichment_queue_capacity=70,
        ),
        repository,
    )

    assert restarted_app.state.candidate_enrichment_runtime() == {
        "workers": 1,
        "queue_capacity": 2,
    }


def test_external_ti_requests_are_serialized_with_configured_delay() -> None:
    class ConcurrentThreatIntelService(FakeThreatIntelService):
        def __init__(self) -> None:
            super().__init__()
            self.lock = threading.Lock()
            self.active = 0
            self.maximum_active = 0
            self.started_at: list[float] = []
            self.finished_at: list[float] = []

        def lookup_ip(self, ip_address: str) -> dict[str, Any]:
            with self.lock:
                self.active += 1
                self.maximum_active = max(self.maximum_active, self.active)
                self.started_at.append(time.monotonic())
            time.sleep(0.02)
            try:
                return super().lookup_ip(ip_address)
            finally:
                with self.lock:
                    self.finished_at.append(time.monotonic())
                    self.active -= 1

    repository = MemoryRepository()
    candidates = [
        {"id": f"candidate-{index}", "candidate_ip": f"203.0.113.{index}", "score": 90}
        for index in range(1, 3)
    ]
    repository.jobs["job-1"] = {"id": "job-1", "name": "serialized TI"}
    repository.save_candidates("job-1", candidates)
    threat_intel = ConcurrentThreatIntelService()
    app = create_app(
        Settings(
            environment="test",
            candidate_auto_enrichment_workers=2,
            candidate_auto_enrichment_limit=2,
            threat_intel_request_delay_seconds=0.05,
        ),
        repository,
        threat_intel_service=threat_intel,
    )

    app.state.schedule_candidate_enrichment("job-1", candidates)
    app.state.wait_for_candidate_enrichment()

    assert threat_intel.maximum_active == 1
    assert len(threat_intel.started_at) == 2
    assert threat_intel.started_at[1] - threat_intel.finished_at[0] >= 0.045


def test_automatic_immediate_action_confirms_and_exports_when_two_providers_are_positive() -> None:
    client, repository, threat_intel, misp = _client()
    current = client.get("/api/v1/integration-settings").json()
    settings = {
        **{
            key: value
            for key, value in current.items()
            if key not in {"version", "updated_at", "updated_by"}
        },
        "expected_version": current["version"],
        "virustotal_enabled": True,
        "abuseipdb_enabled": True,
        "misp_enabled": True,
        "misp_url": "https://misp.example",
        "abuseipdb_positive_threshold": 80,
        "immediate_action_event_id": "200",
        "immediate_action_auto_register": True,
        "immediate_action_min_positive_providers": 2,
    }
    assert client.put("/api/v1/integration-settings", json=settings).status_code == 200

    lookup = client.post("/api/v1/candidates/candidate-1/threat-intelligence/lookups")

    assert lookup.status_code == 200
    assert threat_intel.lookups == ["203.0.113.44"]
    candidate = client.get("/api/v1/candidates/candidate-1").json()
    assert candidate["current_verdict"]["verdict"] == "CONFIRMED_C2"
    assert candidate["current_verdict"]["origin"] == "AUTOMATION"
    assert candidate["current_action"]["status"] == "PENDING"
    assert misp.exports == [("200", "203.0.113.44", "C2Hunter automatic immediate action")]
    action = repository.list_candidate_misp_actions("candidate-1")[-1]
    assert action["kind"] == "IMMEDIATE_ACTION_REGISTRATION"
    assert action["status"] == "EXPORTED"


def test_automatic_immediate_action_does_not_confirm_when_misp_registration_fails() -> None:
    class FailingMispClient(FakeMispClient):
        def add_ip_attribute(self, event_id: str, ip_address: str, comment: str) -> dict[str, Any]:
            del event_id, ip_address, comment
            raise IntegrationError("misp", "registration failed")

    repository = MemoryRepository()
    threat_intel = FakeThreatIntelService()
    app = create_app(
        Settings(environment="test"),
        repository,
        threat_intel_service=threat_intel,
        misp_client=FailingMispClient(),
    )
    current = app.state.integration_settings()
    repository.save_integration_settings(
        {
            **current,
            "immediate_action_event_id": "200",
            "immediate_action_auto_register": True,
            "abuseipdb_positive_threshold": 70,
        },
        expected_version=current["version"],
    )
    repository.jobs["job-1"] = {"id": "job-1", "name": "failed immediate action"}
    candidate = {"id": "candidate-fail", "candidate_ip": "203.0.113.88", "score": 90}
    repository.save_candidates("job-1", [candidate])

    app.state.schedule_candidate_enrichment("job-1", [candidate])
    app.state.wait_for_candidate_enrichment()

    assert repository.list_candidate_decisions("candidate-fail") == []
    actions = repository.list_candidate_misp_actions("candidate-fail")
    assert len(actions) == 1
    assert actions[0]["status"] == "FAILED"


def test_management_event_registration_runs_for_new_candidates_when_enabled() -> None:
    client, repository, _, misp = _client()
    current = client.get("/api/v1/integration-settings").json()
    payload = {
        **{
            key: value
            for key, value in current.items()
            if key not in {"version", "updated_at", "updated_by"}
        },
        "expected_version": current["version"],
        "misp_enabled": True,
        "misp_url": "https://misp.example",
        "management_event_id": "100",
        "management_auto_register": True,
    }
    assert client.put("/api/v1/integration-settings", json=payload).status_code == 200

    client.app.state.schedule_candidate_enrichment("job-1", repository.get_candidates("job-1"))
    client.app.state.wait_for_candidate_enrichment()

    assert ("100", "203.0.113.44", "C2Hunter candidate management registration") in misp.exports
    management = [
        item
        for item in repository.list_candidate_misp_actions("candidate-1")
        if item.get("kind") == "MANAGEMENT_REGISTRATION"
    ]
    assert len(management) == 1
    assert management[0]["status"] == "EXPORTED"


def test_operational_communication_status_is_not_auto_enriched_or_exported() -> None:
    client, repository, threat_intel, misp = _client()
    current = client.get("/api/v1/integration-settings").json()
    payload = {
        **{
            key: value
            for key, value in current.items()
            if key not in {"version", "updated_at", "updated_by"}
        },
        "expected_version": current["version"],
        "misp_enabled": True,
        "misp_url": "https://misp.example",
        "management_event_id": "100",
        "management_auto_register": True,
        "candidate_auto_enrichment_enabled": True,
    }
    assert client.put("/api/v1/integration-settings", json=payload).status_code == 200
    status_candidate = {
        "id": "candidate-status",
        "candidate_ip": "203.0.113.40",
        "candidate_kind": "COMMUNICATION_STATUS",
        "score": 0,
        "severity": "LOW",
    }

    client.app.state.schedule_candidate_enrichment("job-1", [status_candidate])
    client.app.state.wait_for_candidate_enrichment()

    assert threat_intel.lookups == []
    assert misp.exports == []
    assert repository.list_candidate_ti_lookups("candidate-status") == []
    assert repository.list_candidate_misp_actions("candidate-status") == []


def test_manual_ti_lookup_cannot_trigger_immediate_action_for_operational_status() -> None:
    client, repository, threat_intel, misp = _client()
    status_candidate = {
        "id": "candidate-status",
        "candidate_ip": "203.0.113.40",
        "candidate_kind": "COMMUNICATION_STATUS",
        "score": 0,
        "severity": "LOW",
        "evidence": [],
        "adjustments": [],
        "hosts": ["10.0.0.1"],
        "sensors": ["sensor-1"],
    }
    repository.save_candidates("job-1", [status_candidate])
    current = client.get("/api/v1/integration-settings").json()
    settings = {
        **{
            key: value
            for key, value in current.items()
            if key not in {"version", "updated_at", "updated_by"}
        },
        "expected_version": current["version"],
        "virustotal_enabled": True,
        "abuseipdb_enabled": True,
        "misp_enabled": True,
        "misp_url": "https://misp.example",
        "abuseipdb_positive_threshold": 80,
        "immediate_action_event_id": "200",
        "immediate_action_auto_register": True,
        "immediate_action_min_positive_providers": 2,
    }
    assert client.put("/api/v1/integration-settings", json=settings).status_code == 200

    lookup = client.post("/api/v1/candidates/candidate-status/threat-intelligence/lookups")

    assert lookup.status_code == 200
    assert threat_intel.lookups == ["203.0.113.40"]
    assert misp.lookups == ["203.0.113.40"]
    assert misp.exports == []
    assert repository.list_candidate_decisions("candidate-status") == []
    assert repository.list_candidate_actions("candidate-status") == []
    assert repository.list_candidate_misp_actions("candidate-status") == []


def test_candidate_bulk_verdict_returns_item_level_partial_results() -> None:
    client, repository, _, _ = _client()

    response = client.post(
        "/api/v1/candidate-bulk-operations",
        json={
            "candidate_ids": ["candidate-1", "missing"],
            "command": "CONFIRMED_C2",
            "confidence": "HIGH",
            "note": "목록에서 외부 TI 근거를 일괄 검토함",
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "PARTIAL"
    assert response.json()["succeeded"] == 1
    assert response.json()["failed"] == 1
    assert response.json()["results"] == [
        {"candidate_id": "candidate-1", "status": "SUCCEEDED"},
        {"candidate_id": "missing", "status": "FAILED", "code": "NOT_FOUND"},
    ]
    decision = repository.list_candidate_decisions("candidate-1")[-1]
    assert decision["origin"] == "BULK_MANUAL"
    assert repository.list_candidate_actions("candidate-1")[-1]["status"] == "PENDING"


def test_unavailable_history_rejects_single_verdict_before_writing(monkeypatch):
    client, repository, _, _ = _client()

    def unavailable(candidate_id):
        raise RuntimeError("workflow read unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(repository, "list_candidate_actions", unavailable)
        with TestClient(client.app, raise_server_exceptions=False) as api:
            response = api.post(
                "/api/v1/candidates/candidate-1/verdicts",
                json={"verdict": "CONFIRMED_C2", "note": "reviewed", "confidence": "HIGH"},
            )
            assert response.status_code == 500
    assert repository.list_candidate_decisions("candidate-1") == []
    assert repository.list_candidate_actions("candidate-1") == []


def test_bulk_verdict_requires_stored_candidate_id_before_writing(tmp_path):
    with closing(SQLiteRepository(tmp_path / "history.db")) as repo:
        repo.save_job({"id": "job", "status": "COMPLETED"})
        repo.save_candidates("job", [{"id": "c", "candidate_ip": "192.0.2.1"}])
        # The lookup key can survive a damaged JSON record.
        with repo.connection:
            repo.connection.execute(
                "UPDATE candidate_records SET data=json_remove(data, ?) WHERE candidate_id=?",
                ("$.id", "c"),
            )
        assert repo.get_candidate("c") == ("job", {"candidate_ip": "192.0.2.1"})
        payload = CandidateBulkOperationCreate(
            command="CONFIRMED_C2", candidate_ids=["c"], note="reviewed"
        )
        actor = Mock(return_value="analyst")
        timestamp = Mock(return_value="2026-01-01T00:00:00Z")
        with pytest.raises(KeyError, match="^'id'$"):
            candidate_workflow_service.create_candidate_bulk_operation(
                repo, payload, actor, timestamp=timestamp
            )
        actor.assert_not_called()
        timestamp.assert_not_called()
        assert repo.list_candidate_decisions() == []
        assert repo.list_candidate_actions() == []


def test_bulk_verdict_skips_unused_histories_and_preserves_order(monkeypatch):
    client, repository, _, _ = _client()
    calls = []

    def track(method):
        original = getattr(repository, method)

        def observed(candidate_id):
            calls.append((method, candidate_id))
            return original(candidate_id)

        monkeypatch.setattr(repository, method, observed)

    methods = (
        "list_candidate_decisions",
        "list_candidate_actions",
        "list_candidate_ti_lookups",
        "list_candidate_misp_actions",
    )
    for method in methods:
        track(method)
    with client:
        batch = client.post(
            "/api/v1/candidate-bulk-operations",
            json={
                "candidate_ids": ["missing", "candidate-1"],
                "command": "UNDER_REVIEW",
                "note": "batch",
            },
        )
        assert batch.status_code == 200
        assert [row["status"] for row in batch.json()["results"]] == ["FAILED", "SUCCEEDED"]
        assert calls == []
        detail = client.get("/api/v1/candidates/candidate-1")
        assert detail.status_code == 200
        body = detail.json()
        assert [d["note"] for d in body["verdict_history"]] == ["batch"]
        assert body["current_verdict"]["verdict"] == "UNDER_REVIEW"
        assert calls == [(method, "candidate-1") for method in methods]


def test_candidate_verdict_history_is_persisted_without_mutating_detection_output() -> None:
    client, repository, _, _ = _client()

    confirmed = client.post(
        "/api/v1/candidates/candidate-1/verdicts",
        json={
            "verdict": "CONFIRMED_C2",
            "confidence": "HIGH",
            "note": "다중 센서와 TI 평판이 일치함",
        },
    )
    false_positive = client.post(
        "/api/v1/candidates/candidate-1/verdicts",
        json={
            "verdict": "FALSE_POSITIVE",
            "confidence": "CONFIRMED",
            "note": "승인된 외부 프록시로 확인됨",
        },
    )

    assert confirmed.status_code == 200
    assert confirmed.json()["current_verdict"]["verdict"] == "CONFIRMED_C2"
    assert confirmed.json()["current_action"]["status"] == "PENDING"
    assert (
        confirmed.json()["current_action"]["verdict_id"]
        == confirmed.json()["current_verdict"]["id"]
    )
    assert false_positive.status_code == 200
    body = false_positive.json()
    assert body["current_verdict"]["verdict"] == "FALSE_POSITIVE"
    assert len(body["verdict_history"]) == 2
    detector_candidate = repository.get_candidates("job-1")[0]
    assert "current_verdict" not in detector_candidate
    assert "verdict_history" not in detector_candidate
    assert "excluded" not in detector_candidate
    assert repository.list_candidate_decisions("candidate-1") == body["verdict_history"]


def test_malformed_legacy_candidate_verdict_is_ignored_in_public_workflow() -> None:
    client, repository, _, _ = _client()
    repository.save_candidate_decision(
        {
            "id": "legacy-bad-verdict",
            "candidate_id": "candidate-1",
            "job_id": "job-1",
            "candidate_ip": "203.0.113.44",
            "verdict": {"verdict": "CONFIRMED_C2"},
            "confidence": "HIGH",
            "note": "legacy malformed record",
            "created_by": "legacy",
            "created_at": "2026-08-08T00:00:00+00:00",
        }
    )
    repository.candidate_decisions["legacy-missing-id"] = {
        "candidate_id": "candidate-1",
        "job_id": "job-1",
        "candidate_ip": "203.0.113.44",
        "verdict": "CONFIRMED_C2",
        "confidence": "HIGH",
        "note": "legacy record without an id",
        "created_by": "legacy",
        "created_at": "2026-08-09T00:00:00+00:00",
    }
    repository.save_candidate_decision(
        {
            "id": "legacy-invalid-created-at",
            "candidate_id": "candidate-1",
            "job_id": "job-1",
            "candidate_ip": "203.0.113.44",
            "verdict": "CONFIRMED_C2",
            "confidence": "HIGH",
            "note": "legacy record with an invalid timestamp",
            "created_by": "legacy",
            "created_at": "not-a-timestamp",
        }
    )

    response = client.get("/api/v1/candidates/candidate-1")

    assert response.status_code == 200, response.text
    body = response.json()
    assert body.get("verdict_history", []) == []
    assert "current_verdict" not in body
    assert body["workflow_status"] == "NEEDS_REVIEW"


def test_confirmed_candidate_action_progress_and_completion_are_audited() -> None:
    client, repository, _, _ = _client()
    confirmed = client.post(
        "/api/v1/candidates/candidate-1/verdicts",
        json={"verdict": "CONFIRMED_C2", "confidence": "HIGH", "note": "verified"},
    ).json()

    in_progress = client.post(
        "/api/v1/candidates/candidate-1/actions",
        json={"status": "IN_PROGRESS", "note": "EDR에서 호스트 격리 중"},
    )
    completed = client.post(
        "/api/v1/candidates/candidate-1/actions",
        json={"status": "COMPLETED", "note": "호스트 격리 및 IOC 차단 완료"},
    )
    persisted = client.get("/api/v1/candidates/candidate-1")

    assert in_progress.status_code == 200, in_progress.text
    assert in_progress.json()["workflow_status"] == "ACTION_IN_PROGRESS"
    assert completed.status_code == 200, completed.text
    body = completed.json()
    assert body["workflow_status"] == "ACTION_COMPLETED"
    assert body["current_verdict"]["verdict"] == "CONFIRMED_C2"
    assert body["current_action"]["status"] == "COMPLETED"
    assert body["current_action"]["completed_at"] == body["current_action"]["created_at"]
    assert body["current_action"]["created_by"] == "system"
    assert persisted.status_code == 200, persisted.text
    assert persisted.json()["workflow_status"] == "ACTION_COMPLETED"
    assert persisted.json()["current_action"] == body["current_action"]
    assert [item["status"] for item in body["action_history"]] == [
        "PENDING",
        "IN_PROGRESS",
        "COMPLETED",
    ]
    assert all(
        item["verdict_id"] == confirmed["current_verdict"]["id"] for item in body["action_history"]
    )
    assert repository.list_candidate_actions("candidate-1") == body["action_history"]


def test_candidate_action_requires_current_confirmed_c2_verdict() -> None:
    client, _, _, _ = _client()

    response = client.post(
        "/api/v1/candidates/candidate-1/actions",
        json={"status": "COMPLETED", "note": "should not be accepted"},
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "CANDIDATE_NOT_CONFIRMED"


def test_new_confirmed_verdict_starts_a_new_action_cycle() -> None:
    client, _, _, _ = _client()
    first = client.post(
        "/api/v1/candidates/candidate-1/verdicts",
        json={"verdict": "CONFIRMED_C2", "confidence": "HIGH", "note": "first incident"},
    ).json()
    client.post(
        "/api/v1/candidates/candidate-1/actions",
        json={"status": "COMPLETED", "note": "first incident resolved"},
    )
    client.post(
        "/api/v1/candidates/candidate-1/verdicts",
        json={"verdict": "UNDER_REVIEW", "confidence": "MEDIUM", "note": "new evidence"},
    )

    second = client.post(
        "/api/v1/candidates/candidate-1/verdicts",
        json={"verdict": "CONFIRMED_C2", "confidence": "HIGH", "note": "second incident"},
    ).json()

    assert second["current_verdict"]["id"] != first["current_verdict"]["id"]
    assert second["current_action"]["status"] == "PENDING"
    assert second["current_action"]["verdict_id"] == second["current_verdict"]["id"]
    assert second["workflow_status"] == "ACTION_REQUIRED"


def test_candidate_list_filters_current_verdict_and_keeps_false_positives_manageable() -> None:
    client, _, _, _ = _client()

    unreviewed = client.get("/api/v1/candidates?verdict=UNREVIEWED").json()
    assert unreviewed["total"] == 1
    assert unreviewed["workflow_counts"] == {
        "needs_review": 1,
        "in_review": 0,
        "action_required": 0,
        "action_in_progress": 0,
        "action_completed": 0,
        "false_positive": 0,
        "done": 0,
    }
    client.post(
        "/api/v1/candidates/candidate-1/verdicts",
        json={"verdict": "CONFIRMED_C2", "confidence": "HIGH", "note": "verified"},
    )
    confirmed = client.get("/api/v1/candidates?verdict=CONFIRMED_C2").json()
    assert confirmed["total"] == 1
    assert confirmed["workflow_counts"]["action_required"] == 1
    client.post(
        "/api/v1/candidates/candidate-1/verdicts",
        json={"verdict": "FALSE_POSITIVE", "confidence": "HIGH", "note": "trusted proxy"},
    )

    false_positives = client.get("/api/v1/candidates?verdict=FALSE_POSITIVE")

    assert false_positives.status_code == 200
    assert false_positives.json()["total"] == 1
    assert false_positives.json()["workflow_counts"]["false_positive"] == 1
    assert false_positives.json()["workflow_counts"]["done"] == 1
    assert client.get("/api/v1/candidates?verdict=INVALID").status_code == 422


def test_default_candidate_list_uses_repository_page_query() -> None:
    repository = MemoryRepository()
    repository.jobs["job-1"] = {"id": "job-1", "name": "server page"}
    repository.save_candidates(
        "job-1",
        [
            {"id": "candidate-low", "candidate_ip": "203.0.113.45", "score": 10},
            {"id": "candidate-high", "candidate_ip": "203.0.113.44", "score": 90},
        ],
    )
    page_queries = 0
    original_page_query = repository.query_candidate_page

    def page_query(**kwargs: Any) -> tuple[list[tuple[str, dict[str, Any]]], int]:
        nonlocal page_queries
        page_queries += 1
        return original_page_query(**kwargs)

    repository.query_candidate_page = page_query  # type: ignore[method-assign]
    repository.list_jobs = Mock(side_effect=AssertionError("must not load every job"))
    repository.list_candidate_decisions = Mock(
        side_effect=AssertionError("must not load every decision")
    )
    repository.list_candidate_actions = Mock(
        side_effect=AssertionError("must not load every action")
    )
    repository.list_candidate_ti_lookups = Mock(
        side_effect=AssertionError("must not load every lookup")
    )
    repository.list_candidate_misp_actions = Mock(
        side_effect=AssertionError("must not load every MISP action")
    )
    repository.query_candidate_refs = Mock(
        side_effect=AssertionError("must not transfer every candidate reference")
    )
    client = TestClient(create_app(Settings(environment="test"), repository))

    response = client.get("/api/v1/candidates?page_size=1&sort=-score")

    assert response.status_code == 200
    assert response.json()["total"] == 2
    assert [item["id"] for item in response.json()["items"]] == ["candidate-high"]
    assert page_queries == 1


def test_default_candidate_list_reports_repeated_ip_once() -> None:
    repository = MemoryRepository()
    repository.jobs["job-old"] = {"id": "job-old", "name": "old analysis"}
    repository.jobs["job-new"] = {"id": "job-new", "name": "new analysis"}
    repository.save_candidates(
        "job-old",
        [
            {
                "id": "candidate-old",
                "candidate_ip": "203.0.113.77",
                "score": 90,
                "severity": "CRITICAL",
                "last_seen": "2026-08-01T00:00:00Z",
            }
        ],
    )
    repository.save_candidates(
        "job-new",
        [
            {
                "id": "candidate-new",
                "candidate_ip": "203.0.113.77",
                "score": 70,
                "severity": "HIGH",
                "last_seen": "2026-08-02T00:00:00Z",
            }
        ],
    )
    client = TestClient(create_app(Settings(environment="test"), repository))

    response = client.get("/api/v1/candidates?sort=-last_seen")

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert response.json()["items"][0]["id"] == "candidate-new"
    assert response.json()["items"][0]["occurrence_count"] == 2
    assert response.json()["items"][0]["duplicate_count"] == 1


def test_filtered_candidate_list_collapses_repeated_ip_without_loading_every_job() -> None:
    repository = MemoryRepository()
    repository.jobs["job-old"] = {"id": "job-old", "name": "old analysis"}
    repository.jobs["job-new"] = {"id": "job-new", "name": "new analysis"}
    repository.save_candidates(
        "job-old",
        [
            {
                "id": "candidate-old",
                "candidate_ip": "203.0.113.77",
                "score": 90,
                "last_seen": "2026-08-01T00:00:00Z",
            }
        ],
    )
    repository.save_candidates(
        "job-new",
        [
            {
                "id": "candidate-new",
                "candidate_ip": "203.0.113.77",
                "score": 70,
                "last_seen": "2026-08-02T00:00:00Z",
            }
        ],
    )
    repository.list_jobs = Mock(side_effect=AssertionError("must not load every job"))
    client = TestClient(create_app(Settings(environment="test"), repository))

    response = client.get("/api/v1/candidates?verdict=UNREVIEWED&sort=-last_seen")

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert response.json()["items"][0]["id"] == "candidate-new"
    assert response.json()["items"][0]["occurrence_count"] == 2


def test_candidate_filters_use_latest_occurrence_workflow_for_repeated_ip() -> None:
    repository = MemoryRepository()
    repository.jobs["job-old"] = {"id": "job-old", "name": "old analysis"}
    repository.jobs["job-new"] = {"id": "job-new", "name": "new analysis"}
    repository.save_candidates(
        "job-old",
        [
            {
                "id": "candidate-old",
                "candidate_ip": "203.0.113.77",
                "score": 90,
                "last_seen": "2026-08-01T00:00:00Z",
            }
        ],
    )
    repository.save_candidates(
        "job-new",
        [
            {
                "id": "candidate-new",
                "candidate_ip": "203.0.113.77",
                "score": 70,
                "last_seen": "2026-08-02T00:00:00Z",
            }
        ],
    )
    repository.save_candidate_decision(
        {
            "id": "decision-old",
            "candidate_id": "candidate-old",
            "verdict": "FALSE_POSITIVE",
            "confidence": "HIGH",
            "note": "old occurrence only",
            "created_by": "analyst",
            "created_at": "2026-08-01T01:00:00+00:00",
        }
    )
    client = TestClient(create_app(Settings(environment="test"), repository))

    unfiltered = client.get("/api/v1/candidates")
    false_positive = client.get("/api/v1/candidates?verdict=FALSE_POSITIVE")
    unreviewed = client.get("/api/v1/candidates?verdict=UNREVIEWED")

    assert unfiltered.status_code == 200
    assert unfiltered.json()["workflow_counts"]["needs_review"] == 1
    assert unfiltered.json()["workflow_counts"]["false_positive"] == 0
    assert unfiltered.json()["workflow_counts"]["done"] == 0
    assert false_positive.status_code == 200
    assert false_positive.json()["total"] == 0
    assert unreviewed.status_code == 200
    assert unreviewed.json()["total"] == 1
    assert unreviewed.json()["items"][0]["id"] == "candidate-new"
    assert unreviewed.json()["items"][0]["occurrence_count"] == 2
    assert unreviewed.json()["workflow_counts"]["needs_review"] == 1


def test_analysis_candidate_list_reads_only_selected_workflow_records() -> None:
    repository = MemoryRepository()
    repository.jobs["job-1"] = {"id": "job-1", "name": "bounded workflow"}
    repository.save_candidates(
        "job-1", [{"id": "candidate-1", "candidate_ip": "203.0.113.44", "score": 90}]
    )
    repository.list_candidate_decisions = Mock(
        side_effect=AssertionError("must not load every decision")
    )
    repository.list_candidate_actions = Mock(
        side_effect=AssertionError("must not load every action")
    )
    repository.list_candidate_ti_lookups = Mock(
        side_effect=AssertionError("must not load every lookup")
    )
    repository.list_candidate_misp_actions = Mock(
        side_effect=AssertionError("must not load every MISP action")
    )
    client = TestClient(create_app(Settings(environment="test"), repository))

    response = client.get("/api/v1/analysis-jobs/job-1/candidates")

    assert response.status_code == 200
    assert [item["id"] for item in response.json()["items"]] == ["candidate-1"]


def test_candidate_list_filters_response_workflow_independently_from_verdict() -> None:
    client, _, _, _ = _client()
    client.post(
        "/api/v1/candidates/candidate-1/verdicts",
        json={"verdict": "CONFIRMED_C2", "confidence": "HIGH", "note": "verified"},
    )

    required = client.get("/api/v1/candidates?workflow_status=ACTION_REQUIRED")
    client.post(
        "/api/v1/candidates/candidate-1/actions",
        json={"status": "COMPLETED", "note": "isolated and blocked"},
    )
    completed = client.get("/api/v1/candidates?workflow_status=ACTION_COMPLETED")

    assert required.status_code == 200
    assert required.json()["total"] == 1
    assert completed.status_code == 200
    assert completed.json()["total"] == 1
    assert completed.json()["items"][0]["current_verdict"]["verdict"] == "CONFIRMED_C2"
    assert client.get("/api/v1/candidates?workflow_status=INVALID").status_code == 422


def test_candidate_list_exposes_compact_ti_assessment_and_supports_triage() -> None:
    client, repository, _, _ = _client()
    repository.save_candidates(
        "job-1",
        [
            {
                "id": "candidate-misp",
                "candidate_ip": "203.0.113.10",
                "score": 80,
                "severity": "HIGH",
                "last_seen": "2026-08-08T00:04:00Z",
            },
            {
                "id": "candidate-multi",
                "candidate_ip": "203.0.113.11",
                "score": 95,
                "severity": "CRITICAL",
                "last_seen": "2026-08-08T00:03:00Z",
            },
            {
                "id": "candidate-incomplete",
                "candidate_ip": "203.0.113.12",
                "score": 100,
                "severity": "CRITICAL",
                "last_seen": "2026-08-08T00:02:00Z",
            },
            {
                "id": "candidate-unchecked",
                "candidate_ip": "203.0.113.13",
                "score": 9,
                "severity": "LOW",
                "last_seen": "2026-08-08T00:01:00Z",
            },
            {
                "id": "candidate-vt-only",
                "candidate_ip": "203.0.113.14",
                "score": 8,
                "severity": "LOW",
                "last_seen": "2026-08-08T00:00:00Z",
            },
        ],
    )
    for lookup in [
        {
            "id": "lookup-misp",
            "candidate_id": "candidate-misp",
            "status": "COMPLETED",
            "origin": "AUTO",
            "fetched_at": "2026-08-08T00:10:00Z",
            "summary": {"malicious": 1, "suspicious": 0, "misp_event_count": 2},
            "providers": {
                "virustotal": {"status": "OK", "malicious": 1, "suspicious": 0},
                "abuseipdb": {"status": "OK", "abuse_confidence_score": 0},
                "misp": {"status": "OK", "event_count": 2, "matches": [{"event_id": "42"}]},
            },
        },
        {
            "id": "lookup-multi",
            "candidate_id": "candidate-multi",
            "status": "COMPLETED",
            "origin": "AUTO",
            "fetched_at": "2026-08-08T00:11:00Z",
            "summary": {"malicious": 7, "suspicious": 2, "abuse_confidence_score": 85},
            "providers": {
                "virustotal": {"status": "OK", "malicious": 7, "suspicious": 2},
                "abuseipdb": {"status": "OK", "abuse_confidence_score": 85},
                "misp": {"status": "OK", "event_count": 0, "matches": []},
            },
        },
        {
            "id": "lookup-incomplete",
            "candidate_id": "candidate-incomplete",
            "status": "PARTIAL",
            "origin": "AUTO",
            "fetched_at": "2026-08-08T00:12:00Z",
            "summary": {},
            "providers": {
                "virustotal": {"status": "ERROR", "error": "provider unavailable"},
                "abuseipdb": {"status": "OK", "abuse_confidence_score": 0},
            },
        },
        {
            "id": "lookup-vt-only",
            "candidate_id": "candidate-vt-only",
            "status": "COMPLETED",
            "origin": "AUTO",
            "fetched_at": "2026-08-08T00:13:00Z",
            "summary": {},
            "providers": {
                "virustotal": {"status": "OK", "malicious": 0, "suspicious": 0},
                "abuseipdb": {"status": "NOT_CONFIGURED"},
                "misp": {"status": "NOT_CONFIGURED"},
            },
        },
    ]:
        repository.save_candidate_ti_lookup(lookup)

    response = client.get("/api/v1/candidates?sort=-ti_priority")

    assert response.status_code == 200
    items = response.json()["items"]
    assert [item["id"] for item in items] == [
        "candidate-misp",
        "candidate-multi",
        "candidate-incomplete",
        "candidate-unchecked",
        "candidate-vt-only",
    ]
    assessment = items[0]["ti_assessment"]
    assert assessment == {
        "status": "COMPLETED",
        "signal": "POSITIVE",
        "configured_providers": 3,
        "successful_providers": 3,
        "positive_providers": 2,
        "virustotal_malicious": 1,
        "virustotal_suspicious": 0,
        "abuse_confidence_score": 0,
        "misp_event_count": 2,
        "fetched_at": "2026-08-08T00:10:00Z",
    }
    assert "matches" not in str(assessment)
    job_items = client.get("/api/v1/analysis-jobs/job-1/candidates").json()["items"]
    job_misp = next(item for item in job_items if item["id"] == "candidate-misp")
    assert job_misp["ti_assessment"] == assessment
    assert job_misp["threat_intelligence"]["providers"]["misp"]["matches"] == [{"event_id": "42"}]
    detail = client.get("/api/v1/candidates/candidate-misp").json()
    assert detail["threat_intelligence"]["providers"]["misp"]["matches"] == [{"event_id": "42"}]
    assert "ti_assessment" not in detail
    vt_only = next(item for item in items if item["id"] == "candidate-vt-only")
    assert vt_only["ti_assessment"]["configured_providers"] == 1
    assert vt_only["ti_assessment"]["successful_providers"] == 1
    assert vt_only["ti_assessment"]["signal"] == "NO_SIGNAL"
    repository.save_candidate_ti_lookup(
        {
            "id": "lookup-none-configured",
            "candidate_id": "candidate-vt-only",
            "status": "COMPLETED",
            "origin": "AUTO",
            "fetched_at": "2026-08-08T00:14:00Z",
            "summary": {},
            "providers": {
                "virustotal": {"status": "NOT_CONFIGURED"},
                "abuseipdb": {"status": "NOT_CONFIGURED"},
                "misp": {"status": "NOT_CONFIGURED"},
            },
        }
    )
    no_provider = next(
        item
        for item in client.get("/api/v1/candidates").json()["items"]
        if item["id"] == "candidate-vt-only"
    )
    assert no_provider["ti_assessment"]["configured_providers"] == 0
    assert no_provider["ti_assessment"]["successful_providers"] == 0
    assert no_provider["ti_assessment"]["signal"] == "UNKNOWN"
    positive = client.get("/api/v1/candidates?ti_filter=POSITIVE").json()["items"]
    assert [item["id"] for item in positive] == [
        "candidate-multi",
        "candidate-misp",
    ]
    misp_matches = client.get("/api/v1/candidates?ti_filter=MISP_MATCH").json()["items"]
    assert [item["id"] for item in misp_matches] == ["candidate-misp"]
    incomplete = client.get("/api/v1/candidates?ti_filter=INCOMPLETE").json()["items"]
    assert [item["id"] for item in incomplete] == ["candidate-incomplete"]
    score_order = client.get("/api/v1/candidates?sort=-score").json()["items"]
    assert [item["score"] for item in score_order] == [100, 95, 80, 9, 8]
    assert client.get("/api/v1/candidates?ti_filter=INVALID").status_code == 422


def test_candidate_ti_priority_uses_a_deterministic_id_tiebreaker() -> None:
    client, repository, _, _ = _client()
    repository.save_candidates(
        "job-1",
        [
            {
                "id": "candidate-z",
                "candidate_ip": "203.0.113.20",
                "score": 50,
                "severity": "MEDIUM",
                "last_seen": "2026-08-08T00:00:00Z",
            },
            {
                "id": "candidate-a",
                "candidate_ip": "203.0.113.21",
                "score": 50,
                "severity": "MEDIUM",
                "last_seen": "2026-08-08T00:00:00Z",
            },
        ],
    )

    global_items = client.get("/api/v1/candidates?sort=-ti_priority&page_size=1").json()
    job_items = client.get(
        "/api/v1/analysis-jobs/job-1/candidates?sort=-ti_priority&page_size=1"
    ).json()

    assert [item["id"] for item in global_items["items"]] == ["candidate-a"]
    assert [item["id"] for item in job_items["items"]] == ["candidate-a"]


def test_candidate_threat_intelligence_lookup_is_persisted() -> None:
    client, repository, threat_intel, misp = _client()

    response = client.post("/api/v1/candidates/candidate-1/threat-intelligence/lookups")

    assert response.status_code == 200
    assert response.json()["summary"]["abuse_confidence_score"] == 85
    assert threat_intel.lookups == ["203.0.113.44"]
    assert misp.lookups == ["203.0.113.44"]
    assert response.json()["providers"]["misp"]["attribute_count"] == 2
    assert response.json()["summary"]["misp_event_count"] == 1
    assert response.json()["origin"] == "MANUAL"
    detector_candidate = repository.get_candidates("job-1")[0]
    assert "threat_intelligence" not in detector_candidate
    stored = repository.list_candidate_ti_lookups("candidate-1")[0]
    assert stored["providers"]["virustotal"]["malicious"] == 7


def test_new_candidates_are_automatically_enriched_when_integrations_are_configured() -> None:
    repository = MemoryRepository()
    threat_intel = FakeThreatIntelService()
    misp = FakeMispClient()
    app = create_app(
        Settings(environment="test", candidate_auto_enrichment_limit=1),
        repository,
        threat_intel_service=threat_intel,
        misp_client=misp,
    )
    repository.jobs["job-1"] = {"id": "job-1", "name": "automatic enrichment"}
    candidates = [
        {"id": "candidate-high", "candidate_ip": "203.0.113.44", "score": 90},
        {"id": "candidate-low", "candidate_ip": "203.0.113.45", "score": 60},
    ]
    repository.save_candidates("job-1", candidates)

    app.state.schedule_candidate_enrichment("job-1", candidates)
    app.state.wait_for_candidate_enrichment()

    assert threat_intel.lookups == ["203.0.113.44"]
    assert misp.lookups == ["203.0.113.44"]
    stored = repository.list_candidate_ti_lookups("candidate-high")[-1]
    assert stored["status"] == "COMPLETED"
    assert stored["origin"] == "AUTO"
    assert stored["providers"]["misp"]["event_count"] == 1
    assert repository.list_candidate_ti_lookups("candidate-low") == []


def test_immediate_action_automation_evaluates_candidates_beyond_enrichment_limit() -> None:
    repository = MemoryRepository()
    threat_intel = FakeThreatIntelService()
    misp = FakeMispClient()
    app = create_app(
        Settings(environment="test", candidate_auto_enrichment_limit=1),
        repository,
        threat_intel_service=threat_intel,
        misp_client=misp,
    )
    current = app.state.integration_settings()
    repository.save_integration_settings(
        {
            **current,
            "immediate_action_event_id": "200",
            "immediate_action_auto_register": True,
            "immediate_action_min_positive_providers": 2,
        },
        expected_version=current["version"],
    )
    candidates = [
        {"id": "candidate-high", "candidate_ip": "203.0.113.44", "score": 90},
        {"id": "candidate-low", "candidate_ip": "203.0.113.45", "score": 10},
    ]
    repository.jobs["job-1"] = {"id": "job-1", "name": "complete policy coverage"}
    repository.save_candidates("job-1", candidates)

    app.state.schedule_candidate_enrichment("job-1", candidates)
    app.state.wait_for_candidate_enrichment()

    assert threat_intel.lookups == ["203.0.113.44", "203.0.113.45"]
    assert repository.list_candidate_decisions("candidate-low")[-1]["verdict"] == "CONFIRMED_C2"


def test_misp_automation_idempotency_survives_unrelated_settings_versions() -> None:
    repository = MemoryRepository()
    threat_intel = FakeThreatIntelService()
    misp = FakeMispClient()
    app = create_app(
        Settings(environment="test"),
        repository,
        threat_intel_service=threat_intel,
        misp_client=misp,
    )
    current = app.state.integration_settings()
    stored, _ = repository.save_integration_settings(
        {
            **current,
            "immediate_action_event_id": "200",
            "immediate_action_auto_register": True,
        },
        expected_version=current["version"],
    )
    candidate = {"id": "candidate-1", "candidate_ip": "203.0.113.44", "score": 90}
    repository.jobs["job-1"] = {"id": "job-1", "name": "idempotency"}
    repository.save_candidates("job-1", [candidate])
    app.state.schedule_candidate_enrichment("job-1", [candidate])
    app.state.wait_for_candidate_enrichment()

    assert stored is not None
    repository.save_integration_settings(
        {**stored, "version": stored["version"] + 1, "candidate_auto_enrichment_workers": 5},
        expected_version=stored["version"],
    )
    app.state.schedule_candidate_enrichment("job-1", [candidate])
    app.state.wait_for_candidate_enrichment()

    assert misp.exports.count(("200", "203.0.113.44", "C2Hunter automatic immediate action")) == 1


def test_automatic_enrichment_records_unexpected_provider_failure() -> None:
    class BrokenThreatIntelService:
        def lookup_ip(self, ip_address: str) -> dict[str, Any]:
            del ip_address
            raise RuntimeError("provider implementation bug with sensitive details")

    repository = MemoryRepository()
    app = create_app(
        Settings(environment="test"),
        repository,
        threat_intel_service=BrokenThreatIntelService(),
    )
    candidate = {"id": "candidate-broken", "candidate_ip": "203.0.113.44", "score": 90}
    repository.save_job({"id": "job-broken", "status": "COMPLETED"})
    repository.save_candidates("job-broken", [candidate])

    app.state.schedule_candidate_enrichment("job-broken", [candidate])
    app.state.wait_for_candidate_enrichment()

    stored = repository.list_candidate_ti_lookups("candidate-broken")[-1]
    assert stored["status"] == "FAILED"
    assert stored["providers"]["internal"]["error"] == "candidate enrichment failed"
    assert "sensitive details" not in str(stored)


def test_automatic_enrichment_queue_capacity_does_not_block_analysis() -> None:
    class BlockingThreatIntelService:
        def __init__(self) -> None:
            self.started = threading.Event()
            self.release = threading.Event()

        def lookup_ip(self, ip_address: str) -> dict[str, Any]:
            self.started.set()
            assert self.release.wait(timeout=5)
            return {"ip_address": ip_address, "providers": {}, "summary": {}}

    repository = MemoryRepository()
    threat_intel = BlockingThreatIntelService()
    app = create_app(
        Settings(
            environment="test",
            candidate_auto_enrichment_limit=2,
            candidate_auto_enrichment_workers=1,
            candidate_auto_enrichment_queue_capacity=1,
        ),
        repository,
        threat_intel_service=threat_intel,
    )
    candidates = [
        {"id": "candidate-first", "candidate_ip": "203.0.113.44", "score": 90},
        {"id": "candidate-overflow", "candidate_ip": "203.0.113.45", "score": 80},
    ]
    repository.save_job({"id": "job-capacity", "status": "COMPLETED"})
    repository.save_candidates("job-capacity", candidates)

    app.state.schedule_candidate_enrichment("job-capacity", candidates)

    assert threat_intel.started.wait(timeout=1)
    overflow = repository.list_candidate_ti_lookups("candidate-overflow")[-1]
    assert overflow["status"] == "FAILED"
    assert overflow["providers"]["internal"]["error"] == (
        "automatic enrichment queue capacity exceeded"
    )
    threat_intel.release.set()
    app.state.wait_for_candidate_enrichment()
    assert repository.list_candidate_ti_lookups("candidate-first")[-1]["status"] == "COMPLETED"


def test_automatic_enrichment_after_shutdown_is_skipped_without_raising() -> None:
    repository = MemoryRepository()
    app = create_app(
        Settings(environment="test"),
        repository,
        threat_intel_service=FakeThreatIntelService(),
    )
    candidate = {"id": "candidate-shutdown", "candidate_ip": "203.0.113.44", "score": 90}
    repository.save_job({"id": "job-shutdown", "status": "COMPLETED"})
    repository.save_candidates("job-shutdown", [candidate])

    app.state.lifecycle.results.stop()
    app.state.schedule_candidate_enrichment("job-shutdown", [candidate])

    stored = repository.list_candidate_ti_lookups("candidate-shutdown")[-1]
    assert stored["status"] == "FAILED"
    assert stored["providers"]["internal"]["error"] == "automatic enrichment is shutting down"


def test_shutdown_cancels_enrichment_that_has_not_started() -> None:
    class BlockingThreatIntelService:
        def __init__(self) -> None:
            self.started = threading.Event()
            self.release = threading.Event()

        def lookup_ip(self, ip_address: str) -> dict[str, Any]:
            self.started.set()
            self.release.wait(timeout=5)
            return {"ip_address": ip_address, "providers": {}, "summary": {}}

    threat_intel = BlockingThreatIntelService()
    repository = MemoryRepository()
    app = create_app(
        Settings(
            environment="test",
            threat_intel_request_delay_seconds=0,
            candidate_auto_enrichment_workers=1,
            candidate_auto_enrichment_queue_capacity=2,
        ),
        repository,
        threat_intel_service=threat_intel,
    )
    candidates = [
        {"id": "candidate-running", "candidate_ip": "203.0.113.44", "score": 90},
        {"id": "candidate-queued", "candidate_ip": "203.0.113.45", "score": 80},
    ]
    repository.save_job({"id": "job-shutdown", "status": "COMPLETED"})
    repository.save_candidates("job-shutdown", candidates)
    app.state.schedule_candidate_enrichment("job-shutdown", candidates)
    assert threat_intel.started.wait(timeout=1)

    shutdown = threading.Thread(target=app.state.lifecycle.results.stop)
    shutdown.start()
    deadline = time.monotonic() + 1
    while True:
        queued = repository.list_candidate_ti_lookups("candidate-queued")[-1]
        if queued["status"] != "PENDING" or time.monotonic() >= deadline:
            break
        time.sleep(0.01)
    assert queued["status"] == "FAILED"
    assert queued["providers"]["internal"]["error"] == ("automatic enrichment is shutting down")

    threat_intel.release.set()
    shutdown.join(timeout=1)
    assert not shutdown.is_alive()


def test_misp_export_requires_confirmed_candidate() -> None:
    client, _, _, misp = _client()

    response = client.post(
        "/api/v1/candidates/candidate-1/misp-exports",
        json={"event_id": "42", "comment": "C2Hunter candidate"},
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "CANDIDATE_NOT_CONFIRMED"
    assert misp.exports == []


def test_confirmed_candidate_exports_ip_src_to_misp_once() -> None:
    client, repository, _, misp = _client()
    client.post(
        "/api/v1/candidates/candidate-1/verdicts",
        json={
            "verdict": "CONFIRMED_C2",
            "confidence": "CONFIRMED",
            "note": "분석가 확인",
        },
    )

    first = client.post(
        "/api/v1/candidates/candidate-1/misp-exports",
        json={"event_id": "42", "comment": "C2Hunter confirmed C2"},
    )
    duplicate = client.post(
        "/api/v1/candidates/candidate-1/misp-exports",
        json={"event_id": "42", "comment": "duplicate retry"},
    )

    assert first.status_code == 200
    assert first.json()["status"] == "EXPORTED"
    assert first.json()["attribute_type"] == "ip-src"
    assert duplicate.status_code == 200
    assert duplicate.json()["status"] == "ALREADY_EXPORTED"
    assert misp.exports == [("42", "203.0.113.44", "C2Hunter confirmed C2")]
    detector_candidate = repository.get_candidates("job-1")[0]
    assert "misp_exports" not in detector_candidate
    stored = repository.list_candidate_misp_actions("candidate-1")
    assert len(stored) == 1
    assert stored[0]["attribute_id"] == "9001"
    assert stored[0]["idempotency_key"] == "candidate-1:42"


def test_misp_export_uses_configured_default_event() -> None:
    client, _, _, misp = _client()
    client.post(
        "/api/v1/candidates/candidate-1/verdicts",
        json={"verdict": "CONFIRMED_C2", "confidence": "HIGH", "note": "verified"},
    )

    response = client.post("/api/v1/candidates/candidate-1/misp-exports", json={})

    assert response.status_code == 200
    assert response.json()["event_id"] == "42"
    assert misp.exports == [("42", "203.0.113.44", "C2Hunter confirmed C2 candidate")]


def test_candidate_workflow_rejects_unknown_candidate() -> None:
    client, _, _, _ = _client()

    verdict = client.post(
        "/api/v1/candidates/missing/verdicts",
        json={"verdict": "CONFIRMED_C2", "confidence": "HIGH", "note": "not found"},
    )
    lookup = client.post("/api/v1/candidates/missing/threat-intelligence/lookups")

    assert verdict.status_code == 404
    assert lookup.status_code == 404


def test_misp_failure_is_recorded_without_remote_response_data() -> None:
    client, repository, _, misp = _client()
    client.post(
        "/api/v1/candidates/candidate-1/verdicts",
        json={"verdict": "CONFIRMED_C2", "confidence": "HIGH", "note": "verified"},
    )
    misp.fail = True

    response = client.post("/api/v1/candidates/candidate-1/misp-exports", json={"event_id": "42"})

    assert response.status_code == 502
    assert response.json()["error"]["code"] == "MISP_EXPORT_FAILED"
    record = repository.list_candidate_misp_actions("candidate-1")[0]
    assert record["status"] == "FAILED"
    assert record["error"] == "MISP service unavailable"
    assert "response" not in record


def test_unconfigured_integrations_return_service_unavailable() -> None:
    _, repository, _, _ = _client()
    client = TestClient(create_app(Settings(environment="test"), repository))

    lookup = client.post("/api/v1/candidates/candidate-1/threat-intelligence/lookups")
    export = client.post("/api/v1/candidates/candidate-1/misp-exports", json={"event_id": "42"})

    assert lookup.status_code == 503
    assert lookup.json()["error"]["code"] == "THREAT_INTELLIGENCE_NOT_CONFIGURED"
    assert export.status_code == 503
    assert export.json()["error"]["code"] == "MISP_NOT_CONFIGURED"
