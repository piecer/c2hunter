"""Routes resolve the application clock only at their own publication boundaries."""

import hashlib
from datetime import UTC, datetime, timedelta, timezone
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from test_analysis_jobs_router import capture
from test_candidate_enrichment_api import _client as candidate_client
from test_human_guided_detection_api import _upload
from test_sensor_gateway_api import enroll_and_claim, enrollment_payload

from c2hunter_controller import app as assembly
from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import MemoryRepository

ZONE = timezone(timedelta(hours=1))
NOW = datetime(2099, 1, 1, tzinfo=UTC)


@pytest.mark.parametrize("bulk", [False, True])
def test_verdict_and_action_preserve_distinct_actor_and_time_order(monkeypatch, bulk):
    repo = MemoryRepository()
    repo.save_job({"id": "job"})
    repo.save_candidates("job", [{"id": "c", "candidate_ip": "203.0.113.1"}])
    app = assembly.create_app(Settings(environment="test"), repo)
    events = []
    clock = Mock()
    save = repo.save_candidate_decision

    def now(zone):
        events.append("clock")
        return NOW.astimezone(zone)

    def actor(request):
        events.append("first")
        monkeypatch.setattr(assembly, "datetime", clock)
        return "first"

    def follow_up(request):
        events.append("second")
        return "second"

    def persist(decision):
        saved = save(decision)
        monkeypatch.setattr(assembly, "_request_actor", follow_up)
        return saved

    with TestClient(app) as client:
        clock.now.side_effect = now
        monkeypatch.setattr(assembly, "UTC", ZONE)
        monkeypatch.setattr(assembly, "_request_actor", actor)
        monkeypatch.setattr(repo, "save_candidate_decision", persist)
        if bulk:
            monkeypatch.setattr(assembly, "datetime", clock)
            path = "/api/v1/candidate-bulk-operations"
            data = {"command": "CONFIRMED_C2", "candidate_ids": ["c"]}
        else:
            path = "/api/v1/candidates/c/verdicts"
            data = {"verdict": "CONFIRMED_C2"}
        response = client.post(path, json={**data, "note": "verified", "confidence": "HIGH"})
        assert response.status_code == 200
        expected = ["clock", "first"] if bulk else ["first", "clock"]
        assert events == [*expected, "second"]
        decision = repo.list_candidate_decisions("c")[0]
        action = repo.list_candidate_actions("c")[0]
        assert (decision["created_by"], action["created_by"]) == ("first", "second")
        assert decision["created_at"] == action["created_at"] == NOW.astimezone(ZONE).isoformat()
        events.clear()
        response = client.post(
            "/api/v1/candidates/c/actions", json={"status": "COMPLETED", "note": "reviewed"}
        )
        assert response.status_code == 200
        assert events == ["clock", "second"]


def test_candidate_export_reuses_first_timestamp_on_retry(monkeypatch):
    client, repo, _, publisher = candidate_client()
    base = "/api/v1/candidates/candidate-1"
    clock = Mock()
    clock.now.side_effect = NOW.astimezone
    with client:
        decision = client.post(
            base + "/verdicts",
            json={"verdict": "CONFIRMED_C2", "confidence": "HIGH", "note": "verified"},
        )
        assert decision.status_code == 200
        monkeypatch.setattr(assembly, "datetime", clock)
        monkeypatch.setattr(assembly, "UTC", ZONE)
        for status in ("EXPORTED", "ALREADY_EXPORTED"):
            response = client.post(base + "/misp-exports", json={"event_id": "42"})
            assert response.json()["status"] == status
        record = repo.list_candidate_misp_actions("candidate-1")[0]
        assert record["created_at"] == NOW.astimezone(ZONE).isoformat()
        assert len(publisher.exports) == 1


def test_enrollment_expiry_inclusive_and_no_parse_after_revocation(monkeypatch):
    repo = MemoryRepository()
    app = assembly.create_app(Settings(environment="test"), repo)
    clock = Mock(wraps=datetime)
    clock.now.return_value = NOW.astimezone(ZONE)
    path = "/api/v1/sensor-enrollments"
    with TestClient(app) as client:
        monkeypatch.setattr(assembly, "datetime", clock)
        monkeypatch.setattr(assembly, "UTC", ZONE)
        response = client.post(path, json=enrollment_payload())
        assert response.status_code == 201
        entry = f"{path}/{response.json()['enrollment_id']}"
        expires = NOW.astimezone(ZONE) + timedelta(seconds=600)
        assert response.json()["expires_at"] == expires.isoformat()
        clock.now.return_value = expires
        assert client.get(path).json()["items"][0]["status"] == "EXPIRED"
        assert client.get(entry).json()["status"] == "EXPIRED"
        for _ in range(2):
            revoked = client.delete(entry).json()
            assert revoked["status"] == "REVOKED"
            assert revoked["revoked_at"] == expires.isoformat()
        assert clock.fromisoformat.call_count == 2
        assert clock.now.call_count == 6


def test_sensor_upload_reads_clock_once_only_for_new_segment(monkeypatch):
    repo = MemoryRepository()
    app = assembly.create_app(Settings(environment="test"), repo)
    with TestClient(app) as client:
        sensor, token = enroll_and_claim(client)
        filename = "sample.pcap"
        segment = hashlib.sha256(f"{sensor}\0{filename}".encode()).hexdigest()
        path = f"/api/v1/sensors/{sensor}/pcap-segments/{segment}"
        clock = Mock()
        clock.now.side_effect = NOW.astimezone
        monkeypatch.setattr(assembly, "datetime", clock)
        monkeypatch.setattr(assembly, "UTC", ZONE)
        for _ in range(2):
            response = client.put(
                path,
                params={"filename": filename},
                headers={"X-Sensor-Token": token, "content-type": "application/vnd.tcpdump.pcap"},
                content=capture(),
            )
            assert response.status_code == 201
            assert response.json()["uploaded_at"] == NOW.astimezone(ZONE).isoformat()
        clock.now.assert_called_once_with(ZONE)


def test_sensor_rotation_and_first_revocation_have_separate_times(monkeypatch):
    repo = MemoryRepository()
    repo.save_sensor_credential({"sensor_id": "s1", "revoked_at": None})
    app = assembly.create_app(Settings(environment="test"), repo)
    clock = Mock()
    revoked_at = NOW + timedelta(seconds=1)
    clock.now.side_effect = [NOW, revoked_at]
    with TestClient(app) as client:
        monkeypatch.setattr(assembly, "datetime", clock)
        rotation = client.post("/api/v1/sensors/s1/credentials/rotate")
        assert rotation.json()["rotated_at"] == NOW.isoformat()
        for _ in range(2):
            response = client.post("/api/v1/sensors/s1/revoke")
            assert response.json()["revoked_at"] == revoked_at.isoformat()
        stored = repo.get_sensor_credential("s1")
        assert stored and stored["revoked_at"] == revoked_at.isoformat()
        assert clock.now.call_count == 2


def test_flow_label_and_signature_share_clock_after_conflict_check(monkeypatch):
    repo = MemoryRepository()
    app = assembly.create_app(Settings(environment="test"), repo)
    lookup = repo.list_flow_labels
    clock = Mock()
    clock.now.side_effect = NOW.astimezone

    def labels(job_id=None):
        if job_id is None:
            monkeypatch.setattr(assembly, "datetime", clock)
            monkeypatch.setattr(assembly, "UTC", ZONE)
        return lookup(job_id)

    with TestClient(app) as client:
        job = _upload(client, b"test", "203.0.113.10", "fixture")
        base = f"/api/v1/analysis-jobs/{job['id']}"
        flow = client.get(base + "/flows").json()["items"][0]
        monkeypatch.setattr(repo, "list_flow_labels", labels)
        response = client.post(
            base + "/flow-labels",
            json={
                "flow_id": flow["flow_id"],
                "verdict": "C2",
                "confidence": "CONFIRMED",
                "note": "reviewed",
                "create_signature": True,
            },
        )
        assert response.status_code == 201
        label, signature = response.json()["label"], response.json()["signature"]
        assert label["created_at"] == signature["created_at"] == NOW.astimezone(ZONE).isoformat()
        clock.now.assert_called_once_with(ZONE)


def test_sync_export_clock_failure_releases_slot_without_reservation(monkeypatch):
    repo = MemoryRepository()
    config = Settings(
        environment="test", pcap_export_execution_mode="sync_only", pcap_export_max_concurrent=1
    )
    app = assembly.create_app(config, repo)
    with TestClient(app, raise_server_exceptions=False) as client:
        job = _upload(client, b"test", "203.0.113.10", "fixture")
        data = {"job_id": job["id"]}
        path = "/api/v1/pcap-exports"
        with monkeypatch.context() as patch:
            clock = Mock()
            clock.now.side_effect = RuntimeError("no start time")
            patch.setattr(assembly, "UTC", ZONE)
            patch.setattr(assembly, "datetime", clock)
            assert client.post(path, json=data).status_code == 500
            clock.now.assert_called_once_with(ZONE)
            assert not repo.pcap_export_jobs
        assert client.post(path, json=data).status_code == 201
