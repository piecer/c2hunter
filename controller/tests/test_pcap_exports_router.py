"""In-process PCAP export HTTP contracts, without the controller composition root."""

import inspect
import io
import tempfile
from datetime import UTC, datetime
from threading import BoundedSemaphore
from typing import get_type_hints

import pytest
from fastapi import FastAPI, Request
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from c2hunter_controller.api_errors import ApiError
from c2hunter_controller.config import Settings
from c2hunter_controller.pcap_export_queue import (
    ExportPrincipalLimitError,
    ExportQueueFullError,
    ExportQueueStorageError,
    ExportSourceChangedError,
    PcapExportQueue,
)
from c2hunter_controller.pcap_export_service import PcapExportExecutor
from c2hunter_controller.pcap_exports_api import pcap_exports_router
from c2hunter_controller.repositories import MemoryRepository

BASE = "/api/v1/pcap-exports"


class Exports:
    def __init__(self, **overrides):
        self.repo = MemoryRepository()
        self.repo.save_job({"id": "job", "status": "COMPLETED"})
        self.queue = PcapExportQueue(self.repo)
        self.slots = BoundedSemaphore(1)
        self.events = []
        config = Settings(environment="test", **overrides)
        self.executor = PcapExportExecutor(self.repo, config)
        router = pcap_exports_router(
            config=config,
            clock=lambda: datetime.now(UTC),
            export_owner_visible=self.visible,
            finish_export=lambda key: self.events.append(("finish", key)),
            increment_pcap_export_bytes=lambda k, n: self.events.append(("bytes", k, n)),
            increment_pcap_export_packets=lambda k, n: self.events.append(("packets", k, n)),
            observe_pcap_export_stage=lambda k, n: self.events.append(("stage", k, n)),
            pcap_export_executor=self.executor,
            pcap_export_queue=self.queue,
            pcap_export_slots=self.slots,
            repo=self.repo,
            request_actor=self.actor,
        )
        self.router = router
        application = FastAPI()
        application.include_router(router)
        self.client = TestClient(application)

    def actor(self, request: Request):
        self.events.append("actor")
        return request.headers.get("actor", "alice")

    def visible(self, metadata, request):
        self.events.append("owner")
        return metadata.get("principal_scope") == request.headers.get("actor", "alice")


def test_status_prefers_owned_lifecycle_over_legacy_metadata():
    http = Exports()
    legacy = {
        "id": "e",
        "job_id": "job",
        "candidate_id": None,
        "status": "FAILED",
        "created_at": "2026-01-01T00:00:00Z",
        "principal_scope": "alice",
    }
    http.repo.exports["e"] = legacy
    result = http.client.get(f"{BASE}/e")
    assert result.status_code == 200
    assert result.json()["execution_mode"] == "SYNC"
    assert "principal_scope" not in result.json()
    assert http.events == ["owner"]

    http.repo.pcap_export_jobs["e"] = {**legacy, "principal_scope": "bob"}
    with pytest.raises(ApiError) as error:
        http.client.get(f"{BASE}/e")
    assert (error.value.status, error.value.code) == (404, "PCAP_EXPORT_NOT_FOUND")
    assert http.events == ["owner", "actor"]


@pytest.mark.parametrize(
    ("status", "expected", "winner"),
    [("QUEUED", 200, "CANCELLED"), ("RUNNING", 202, "RUNNING"), ("FAILED", 409, "FAILED")],
)
def test_only_an_owned_queue_cancellation_finishes_the_audit(status, expected, winner):
    http = Exports()
    http.repo.pcap_export_jobs["e"] = {"id": "e", "principal_scope": "alice", "status": status}
    with pytest.raises(ApiError) as error:
        http.client.post(f"{BASE}/e/cancel", headers={"actor": "bob"}, json={})
    assert error.value.status == 404
    assert http.events == ["actor"]
    assert http.repo.pcap_export_jobs["e"]["status"] == status

    result = http.client.post(f"{BASE}/e/cancel", json={"reason": "stop"})
    assert result.status_code == expected
    assert result.json()["status"] == winner
    assert result.json()["cancelled"] is (winner == "CANCELLED")
    if expected == 409:
        assert result.json()["reason"] == "already_finished"
    else:
        assert result.json()["cancellation_requested"] is True
        assert http.repo.pcap_export_jobs["e"]["cancellation_reason"] == "stop"
    assert http.events == ["actor", "actor", ("finish", "e")]


def test_legacy_cancel_returns_conflict_without_touching_the_queue():
    http = Exports()
    http.repo.exports["e"] = {"id": "e", "principal_scope": "alice", "status": "COMPLETED"}
    result = http.client.post(f"{BASE}/e/cancel", json={})
    assert result.status_code == 409
    assert result.json() == {
        "cancelled": False,
        "reason": "already_finished",
        "status": "COMPLETED",
    }
    assert http.events == ["owner"]


@pytest.mark.parametrize(
    ("status", "code"),
    [
        ("QUEUED", "PCAP_EXPORT_NOT_READY"),
        ("RUNNING", "PCAP_EXPORT_NOT_READY"),
        ("FAILED", "SOURCE_LOST"),
        ("CANCELLED", "PCAP_EXPORT_CANCELLED"),
        ("COMPLETED", "PCAP_EXPORT_NOT_FOUND"),
    ],
)
def test_download_needs_both_owners_and_hides_status_from_other_actors(status, code):
    http = Exports()
    http.repo.pcap_export_jobs["e"] = {
        "id": "e",
        "status": status,
        "principal_scope": "alice",
        "error_code": "SOURCE_LOST",
        "error": "lost",
    }
    http.repo.exports["e"] = {"id": "e", "principal_scope": "bob", "status": "COMPLETED"}
    with pytest.raises(ApiError) as hidden:
        http.client.get(f"{BASE}/e/download", headers={"actor": "bob"})
    assert (hidden.value.status, hidden.value.code) == (404, "PCAP_EXPORT_NOT_FOUND")
    assert http.events == ["actor"]
    with pytest.raises(ApiError) as owned:
        http.client.get(f"{BASE}/e/download")
    assert owned.value.code == code
    if status in {"QUEUED", "RUNNING"}:
        assert owned.value.details == {"status": status}
    assert http.events == ["actor", "actor"] + (["owner"] if status == "COMPLETED" else [])


def save_download(http, content):
    http.repo.save_export(
        {
            "id": "e",
            "job_id": "job",
            "status": "COMPLETED",
            "principal_scope": "alice",
            "capture_format": "PCAPNG",
            "filename": "sample 1.pcapng",
        },
        content,
    )


@pytest.mark.parametrize("mode", ["legacy", "streaming"])
def test_authorized_download_preserves_io_specific_headers_and_closes_spool(mode, monkeypatch):
    http = Exports(pcap_artifact_io=mode)
    content = b"a" * (1024 * 1024) + b"tail"
    save_download(http, content)
    spools = []
    factory = tempfile.SpooledTemporaryFile

    def observe(**kwargs):
        spool = factory(**kwargs)
        spools.append(spool)
        return spool

    monkeypatch.setattr(tempfile, "SpooledTemporaryFile", observe)
    result = http.client.get(f"{BASE}/e/download")
    assert result.status_code == 200
    assert result.content == content
    assert (result.headers["content-type"], result.headers["content-length"]) == (
        "application/x-pcapng",
        str(len(content)),
    )
    filename = "sample 1.pcapng" if mode == "legacy" else "sample1.pcapng"
    assert result.headers["content-disposition"] == f'attachment; filename="{filename}"'
    if mode == "legacy":
        assert "x-content-type-options" not in result.headers
        assert not spools
    else:
        assert result.headers["x-content-type-options"] == "nosniff"
        assert len(spools) == 1 and spools[0].closed
    http.repo.export_content["e"] = b"x" * len(content)
    with pytest.raises(ApiError) as error:
        http.client.get(f"{BASE}/e/download")
    assert (error.value.status, error.value.code) == (409, "PCAP_EXPORT_INTEGRITY_ERROR")
    assert all(s.closed for s in spools)


@pytest.mark.parametrize("fault", ["corrupt", "read", "short_write", "missing"])
def test_download_staging_fails_before_response_and_keeps_primary_error(fault, monkeypatch):
    http = Exports()
    save_download(http, b"test")

    class FaultySpool(io.BytesIO):
        def read(self, size: int | None = -1):
            if fault == "read":
                raise OSError("local read fault")
            return super().read(size).replace(b"test", b"bad!")

        def write(self, chunk):
            return 0 if fault == "short_write" else super().write(chunk)

        def close(self):
            super().close()
            raise OSError("local close fault")

    spools = []

    def factory(**kwargs):
        spools.append(FaultySpool())
        return spools[-1]

    monkeypatch.setattr(tempfile, "SpooledTemporaryFile", factory)
    if fault == "missing":
        del http.repo.export_content["e"]
    with pytest.raises(ApiError) as error:
        http.client.get(f"{BASE}/e/download")
    if fault in {"corrupt", "missing"}:
        assert (error.value.status, error.value.code) == (409, "PCAP_EXPORT_INTEGRITY_ERROR")
    else:
        assert (error.value.status, error.value.code) == (503, "PCAP_EXPORT_STORAGE_ERROR")
        assert ("staging" in error.value.message) == (fault == "read")
    assert "local" not in error.value.message
    assert len(spools) == int(fault != "missing")
    assert all(s.closed for s in spools)


@pytest.mark.parametrize(
    ("key", "code"),
    [("x" * 129, "VALIDATION_ERROR"), ("header", "PCAP_EXPORT_IDEMPOTENCY_KEY_CONFLICT")],
)
def test_idempotency_header_rejection_precedes_actor_and_source_lookup(key, code):
    http = Exports()
    with pytest.raises(ApiError) as error:
        http.client.post(
            BASE,
            headers={"Idempotency-Key": key},
            json={"job_id": "gone", "idempotency_key": "body"},
        )
    assert (error.value.status, error.value.code) == (422, code)
    assert not http.events
    assert not http.repo.pcap_export_jobs


def test_async_replay_precedes_snapshot_and_preserves_location_and_retry_headers(monkeypatch):
    http = Exports()
    created = http.client.post(BASE, headers={"Idempotency-Key": "key"}, json={"job_id": "job"})
    assert created.status_code == 202
    assert created.headers["retry-after"] == "1"
    url = created.headers["location"]
    assert url == created.json()["status_url"] == f"{BASE}/{created.json()['id']}"
    assert created.json() == http.client.get(url).json()
    assert "principal_scope" not in created.json()

    def reject(job_id):
        pytest.fail("idempotent replay consulted the source")

    monkeypatch.setattr(http.repo, "get_job_summary", reject)
    request = {"job_id": "job", "idempotency_key": "key"}
    replay = http.client.post(BASE, json=request)
    assert (replay.status_code, replay.json()) == (202, created.json())
    assert (replay.headers["location"], replay.headers["retry-after"]) == (url, "1")
    with pytest.raises(ApiError) as error:
        http.client.post(BASE, json={**request, "protocol": "TCP"})
    assert (error.value.status, error.value.code) == (422, "PCAP_EXPORT_IDEMPOTENCY_CONFLICT")

    assert http.client.post(f"{url}/cancel", json={}).status_code == 200
    terminal = http.client.post(BASE, json=request)
    assert terminal.status_code == 200 and terminal.json()["status"] == "CANCELLED"
    assert terminal.headers["location"] == url and "retry-after" not in terminal.headers


@pytest.mark.parametrize(
    ("kind", "status", "code"),
    [
        ("missing", 404, "JOB_NOT_FOUND"),
        ("live", 409, "PCAP_SOURCE_NOT_FINAL"),
        ("candidate", 404, "CANDIDATE_NOT_FOUND"),
        ("malformed", 409, "PCAP_SOURCE_INTEGRITY_ERROR"),
    ],
)
def test_admission_errors_allocate_nothing_and_only_missing_job_records_total(kind, status, code):
    http = Exports()
    if kind == "live":
        http.repo.jobs["job"].update(mode="LIVE", status="RUNNING")
    if kind == "malformed":
        http.repo.jobs["job"]["source"] = {"packet_bytes_retained": True}
    payload = {"job_id": "gone" if kind == "missing" else "job"}
    if kind == "candidate":
        payload["candidate_id"] = "other"
    with pytest.raises(ApiError) as error:
        http.client.post(BASE, json=payload)
    assert (error.value.status, error.value.code) == (status, code)
    assert [e[1] for e in http.events if e[0] == "stage"] == (
        ["total"] if kind == "missing" else []
    )
    assert not http.repo.pcap_export_jobs


@pytest.mark.parametrize(
    ("failure", "status", "code"),
    [
        (ValueError, 409, "PCAP_EXPORT_IDEMPOTENCY_CONFLICT"),
        (ExportSourceChangedError, 409, "PCAP_SOURCE_GENERATION_CHANGED"),
        (ExportQueueStorageError, 503, "PCAP_EXPORT_STORAGE_ERROR"),
        (ExportQueueFullError, 429, "PCAP_EXPORT_QUEUE_FULL"),
        (ExportPrincipalLimitError, 429, "PCAP_EXPORT_QUEUE_FULL"),
    ],
)
def test_async_admission_errors_keep_status_and_retry_after(monkeypatch, failure, status, code):
    http = Exports()

    def fail(*args, **kwargs):
        raise failure("internal")

    monkeypatch.setattr(http.queue, "enqueue", fail)
    with pytest.raises(ApiError) as error:
        http.client.post(BASE, json={"job_id": "job"})
    assert (error.value.status, error.value.code) == (status, code)
    assert error.value.headers == ({"Retry-After": "1"} if status == 429 else {})
    assert "internal" not in error.value.message
    assert http.events == ["actor"]


def sync_exports():
    http = Exports(pcap_export_execution_mode="sync_only")
    http.repo.jobs["job"].update(
        internal_networks=["10.0.0.0/8"],
        flow_records=[
            {
                "timestamp": "2026-01-01T00:00:00Z",
                "source_ip": "10.0.0.1",
                "destination_ip": "192.0.2.1",
                "protocol": "UDP",
                "source_port": 50123,
                "destination_port": 53,
                "raw_packet_hex": "01020304",
                "raw_packet_link_type": 1,
                "raw_packet_original_length": 4,
                "raw_packet_index": 0,
            }
        ],
    )
    return http


def test_sync_success_observes_volumes_then_stages_then_finishes_and_replays_once(monkeypatch):
    http = sync_exports()
    payload = {"job_id": "job", "idempotency_key": "key"}
    first = http.client.post(BASE, json=payload)
    assert first.status_code == 201
    result = first.json()
    assert result["status"] == "COMPLETED"
    assert result["source_job_id"] == "job"
    assert http.events[1:7] == [
        ("packets", "scanned", 1),
        ("packets", "matched", 1),
        ("packets", "exported", 1),
        ("packets", "omitted", 0),
        ("bytes", "source", result["scanned_source_bytes"]),
        ("bytes", "output", result["size_bytes"]),
    ]
    assert [e[1] for e in http.events[7:-1]] == ["filter", "write", "save", "total"]
    assert http.events[-1] == ("finish", result["id"])
    assert http.slots.acquire(blocking=False)
    http.slots.release()

    def reject(*args, **kwargs):
        pytest.fail("replay tried to acquire a slot")

    monkeypatch.setattr(http.slots, "acquire", reject)
    http.events.clear()
    replay = http.client.post(BASE, json=payload)
    assert replay.status_code == 201
    assert "location" not in replay.headers
    assert replay.json()["id"] == result["id"]
    assert http.events == ["actor", ("finish", result["id"])]
    assert http.client.get(replay.json()["download_url"]).content.endswith(
        bytes.fromhex("01020304")
    )


def test_unkeyed_sync_busy_rejects_before_allocating_lifecycle():
    http = sync_exports()
    with http.slots, pytest.raises(ApiError) as error:
        http.client.post(BASE, json={"job_id": "job"})
    assert (error.value.status, error.value.code) == (429, "PCAP_EXPORT_BUSY")
    assert http.events == ["actor"]
    assert not http.repo.pcap_export_jobs and not http.repo.exports


def test_sync_reservation_loser_releases_slot_before_waiting(monkeypatch):
    http = sync_exports()
    payload = {"job_id": "job", "idempotency_key": "winner"}
    first = http.client.post(BASE, json=payload)
    assert first.status_code == 201
    existing = first.json()["id"]
    get = http.queue.get
    observed = []

    def get_after_release(export_id):
        acquired = http.slots.acquire(blocking=False)
        observed.append((export_id, acquired))
        if acquired:
            http.slots.release()
        return get(export_id)

    def lose(*args, **kwargs):
        return {"id": existing, "status": "RUNNING"}, False

    monkeypatch.setattr(http.queue, "find_idempotent", lambda *args: None)
    monkeypatch.setattr(http.queue, "enqueue", lose)
    monkeypatch.setattr(http.queue, "get", get_after_release)
    http.events.clear()
    replay = http.client.post(BASE, json=payload)
    assert replay.status_code == 201 and replay.json()["id"] == existing
    assert observed == [(existing, True)]
    assert http.events == ["actor", ("finish", existing)]


@pytest.mark.parametrize(
    ("failure", "status", "code"),
    [
        (ValueError, 422, "PCAP_EXPORT_IDEMPOTENCY_CONFLICT"),
        (ExportSourceChangedError, 409, "PCAP_SOURCE_GENERATION_CHANGED"),
    ],
)
def test_sync_reservation_error_releases_slot_without_finishing(monkeypatch, failure, status, code):
    http = sync_exports()

    def fail(job, **kwargs):
        assert job["coalesce_fingerprint"] == f"unkeyed:{job['id']}"
        assert job["lease_token"] == f"sync:{job['id']}"
        assert job["attempt"] == job["max_attempts"] == 1
        raise failure("internal")

    monkeypatch.setattr(http.queue, "enqueue", fail)
    with pytest.raises(ApiError) as error:
        http.client.post(BASE, json={"job_id": "job"})
    assert (error.value.status, error.value.code) == (status, code)
    assert http.events == ["actor"]
    assert http.slots.acquire(blocking=False)
    http.slots.release()


@pytest.mark.parametrize(
    ("fault", "code"),
    [
        ("executor", "SOURCE_UNAVAILABLE"),
        ("cancel", "PCAP_EXPORT_CANCELLED"),
        ("storage", "PCAP_EXPORT_STORAGE_ERROR"),
        ("unexpected", "PCAP_EXPORT_FAILED"),
    ],
)
def test_sync_failure_terminalizes_then_compensates_only_staged_artifacts(monkeypatch, fault, code):
    http = sync_exports()
    retry = http.queue.retry_or_fail
    compensate = http.queue.compensate_artifact
    complete = http.queue.complete
    calls = []

    def record_retry(key, **kwargs):
        calls.append(("retry", key, kwargs["error_code"], kwargs["lease_token"]))
        return retry(key, **kwargs)

    def record_compensate(key, **kwargs):
        calls.append(("compensate", key, kwargs["attempt"], kwargs["lease_token"]))
        compensate(key, **kwargs)

    def fail_completion(key, **kwargs):
        if fault == "cancel":
            http.queue.cancel(key)
            return complete(key, **kwargs)
        if fault == "storage":
            raise ExportQueueStorageError("internal")
        raise RuntimeError("unexpected")

    def fail_execution(*args, **kwargs):
        raise ApiError(409, "SOURCE_UNAVAILABLE", "no source")

    monkeypatch.setattr(http.queue, "complete", fail_completion)
    monkeypatch.setattr(http.queue, "retry_or_fail", record_retry)
    monkeypatch.setattr(http.queue, "compensate_artifact", record_compensate)
    if fault == "executor":
        monkeypatch.setattr(http.executor, "execute", fail_execution)
    with pytest.raises(RuntimeError if fault == "unexpected" else ApiError) as error:
        http.client.post(BASE, json={"job_id": "job"})
    if isinstance(error.value, ApiError):
        assert error.value.code == code
    (key,) = http.repo.pcap_export_jobs
    assert calls[0] == ("retry", key, code, f"sync:{key}")
    assert calls[1:] == ([] if fault == "executor" else [("compensate", key, 1, f"sync:{key}")])
    expected = "CANCELLED" if fault == "cancel" else "FAILED"
    assert http.repo.pcap_export_jobs[key]["status"] == expected
    assert not http.repo.exports and not http.repo.export_content
    assert http.events[-2][:2] == ("stage", "total")
    assert http.events[-1] == ("finish", key)
    assert http.slots.acquire(blocking=False)
    http.slots.release()


def test_router_keeps_route_names_order_and_read_only_repository_port():
    routes = []
    for route in Exports().router.routes:
        assert isinstance(route, APIRoute)
        routes.append((route.name, route.path, route.methods))
    assert routes == [
        ("create_pcap_export", BASE, {"POST"}),
        ("get_pcap_export", f"{BASE}/{{export_id}}", {"GET"}),
        ("cancel_pcap_export", f"{BASE}/{{export_id}}/cancel", {"POST"}),
        ("download_pcap_export", f"{BASE}/{{export_id}}/download", {"GET"}),
    ]
    port = get_type_hints(pcap_exports_router)["repo"]
    assert {
        n for n, _ in inspect.getmembers(port, inspect.isfunction) if not n.startswith("_")
    } == {
        "get_job_summary",
        "get_candidate",
        "snapshot_pcap_export_source",
        "get_export_metadata",
        "get_export",
        "open_export_stream",
    }
