from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from typing import Literal

import pytest
from prometheus_client import CollectorRegistry, generate_latest

from c2hunter_controller.config import Settings
from c2hunter_controller.pcap_export_metrics import PcapExportMetrics
from c2hunter_controller.pcap_export_queue import ExportQueueStorageError, PcapExportQueue
from c2hunter_controller.pcap_export_service import build_async_job
from c2hunter_controller.pcap_export_worker import (
    PcapExportWorker,
    TransientExportError,
    create_pcap_export_worker,
    parse_worker_command,
    worker_ready,
)
from c2hunter_controller.repositories import (
    ArtifactAlreadyExistsError,
    MemoryRepository,
    SQLiteRepository,
)
from c2hunter_controller.schemas import PcapExportCreate

from .test_pcap_offset_index_live import _save as save_live_segment
from .test_pcap_posting_selection import _capture, _udp_packet


def _job(job_id: str = "e1", *, key: str | None = "key", fingerprint: str = "fp") -> dict:
    now = datetime.now(UTC).isoformat()
    return {
        "id": job_id,
        "principal_scope": "local",
        "idempotency_key": key,
        "request_fingerprint": fingerprint,
        "coalesce_fingerprint": fingerprint,
        "job_id": "analysis-1",
        "source_job_id": "analysis-1",
        "source_generation": "a" * 64,
        "status": "QUEUED",
        "execution_mode": "ASYNC",
        "attempt": 0,
        "max_attempts": 3,
        "queued_at": now,
        "created_at": now,
        "updated_at": now,
        "next_attempt_at": now,
        "progress": {
            "phase": "QUEUED",
            "percent": 0,
            "scanned_source_bytes": 0,
            "scanned_packet_count": 0,
            "matched_packet_count": 0,
            "exported_packet_count": 0,
        },
    }


def test_worker_publishes_only_after_executor_returns_verified_artifact() -> None:
    queue = PcapExportQueue(MemoryRepository())
    queue.enqueue(_job(), capacity=2, per_principal_limit=2)
    worker = PcapExportWorker(
        queue,
        lambda job, checkpoint: {
            "id": job["id"],
            "sha256": "c" * 64,
            "size_bytes": 4,
            "capture_format": "PCAP",
            "filename": "x.pcap",
        },
    )
    assert worker.run_once() is True
    completed = queue.get("e1")
    assert completed is not None and completed["status"] == "COMPLETED"
    assert completed["progress"]["percent"] == 100


def test_worker_retries_only_typed_transient_failures() -> None:
    queue = PcapExportQueue(MemoryRepository())
    queue.enqueue(_job(), capacity=2, per_principal_limit=2)
    worker = PcapExportWorker(
        queue, lambda _job, _checkpoint: (_ for _ in ()).throw(TransientExportError("store"))
    )
    assert worker.run_once() is True
    assert queue.get("e1")["status"] == "QUEUED"  # type: ignore[index]

    other = _job("e2", key="key2", fingerprint="fp2")
    queue.enqueue(other, capacity=2, per_principal_limit=2)
    broken = PcapExportWorker(
        queue, lambda _job, _checkpoint: (_ for _ in ()).throw(ValueError("secret path"))
    )
    assert broken.run_once() is True
    failed = queue.get("e2")
    assert failed is not None and failed["status"] == "FAILED"
    assert "secret path" not in failed["error"]


def test_transient_completion_outage_compensates_staged_artifact_before_retry(monkeypatch) -> None:
    repository = MemoryRepository()
    repository.save_job({"id": "analysis-1", "status": "COMPLETED"})
    queue = PcapExportQueue(
        repository, metrics=PcapExportMetrics(CollectorRegistry(auto_describe=True))
    )
    queue.enqueue(_job(), capacity=2, per_principal_limit=2)

    def stage(job, _checkpoint):
        stored = repository.save_export(
            {
                "id": job["id"],
                "job_id": "analysis-1",
                "status": "COMPLETED",
                "published": False,
                "attempt": job["attempt"],
                "lease_token": job["lease_token"],
                "object_key": "attempt-owned",
            },
            b"pcap",
        )
        assert stored is not None
        return stored

    compensation_calls = 0
    original_compensate = queue.compensate_artifact
    original_count = repository.count_pcap_export_jobs_by_status

    def compensate(*args, **kwargs):
        nonlocal compensation_calls
        compensation_calls += 1
        return original_compensate(*args, **kwargs)

    def count():
        lifecycle = repository.pcap_export_jobs["e1"]
        if lifecycle.get("status") == "QUEUED" and lifecycle.get("attempt") == 1:
            raise ExportQueueStorageError("metrics outage")
        return original_count()

    monkeypatch.setattr(
        repository,
        "complete_pcap_export_job",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(ExportQueueStorageError("outage")),
    )
    monkeypatch.setattr(repository, "count_pcap_export_jobs_by_status", count)
    monkeypatch.setattr(queue, "compensate_artifact", compensate)
    assert PcapExportWorker(queue, stage).run_once() is True
    assert compensation_calls == 1
    assert queue.get("e1")["status"] == "QUEUED"  # type: ignore[index]
    assert "e1" not in repository.exports


def test_post_commit_outage_preserves_object_keyless_published_winner() -> None:
    class CommittedThenOutageRepository(MemoryRepository):
        def complete_pcap_export_job(self, export_id: str, **kwargs) -> bool:
            assert super().complete_pcap_export_job(export_id, **kwargs) is True
            raise ExportQueueStorageError("ambiguous post-commit outage")

    repository = CommittedThenOutageRepository()
    repository.save_job({"id": "analysis-1", "status": "COMPLETED"})
    queue = PcapExportQueue(repository)
    queue.enqueue(_job(), capacity=2, per_principal_limit=2)

    def stage(job, _checkpoint):
        stored = repository.save_export(
            {
                "id": job["id"],
                "job_id": "analysis-1",
                "status": "COMPLETED",
                "published": False,
                "attempt": job["attempt"],
                "lease_token": job["lease_token"],
            },
            b"pcap",
        )
        assert stored is not None
        return stored

    assert PcapExportWorker(queue, stage).run_once() is True
    lifecycle = queue.get("e1")
    assert lifecycle is not None and lifecycle["status"] == "COMPLETED"
    artifact = repository.get_export_metadata("e1")
    assert artifact is not None and artifact["published"] is True
    retained = repository.get_export("e1")
    assert retained is not None and retained[1] == b"pcap"


def test_successful_completion_is_not_compensated_when_followup_read_fails(monkeypatch) -> None:
    repository = MemoryRepository()
    repository.save_job({"id": "analysis-1", "status": "COMPLETED"})
    queue = PcapExportQueue(
        repository, metrics=PcapExportMetrics(CollectorRegistry(auto_describe=True))
    )
    queue.enqueue(_job(), capacity=2, per_principal_limit=2)

    def stage(job, _checkpoint):
        stored = repository.save_export(
            {
                "id": job["id"],
                "job_id": "analysis-1",
                "status": "COMPLETED",
                "published": False,
                "attempt": job["attempt"],
                "lease_token": job["lease_token"],
                "object_key": "published-winner",
            },
            b"pcap",
        )
        assert stored is not None
        return stored

    original_get = repository.get_pcap_export_job

    def get(export_id):
        lifecycle = repository.pcap_export_jobs.get(export_id)
        if lifecycle is not None and lifecycle.get("status") == "COMPLETED":
            raise ExportQueueStorageError("post-completion read outage")
        return original_get(export_id)

    compensation_calls = 0
    original_compensate = queue.compensate_artifact

    def compensate(*args, **kwargs):
        nonlocal compensation_calls
        compensation_calls += 1
        return original_compensate(*args, **kwargs)

    monkeypatch.setattr(repository, "get_pcap_export_job", get)
    monkeypatch.setattr(queue, "compensate_artifact", compensate)

    assert PcapExportWorker(queue, stage).run_once() is True
    assert compensation_calls == 0
    assert repository.pcap_export_jobs["e1"]["status"] == "COMPLETED"
    assert repository.exports["e1"]["published"] is True
    assert repository.export_content["e1"] == b"pcap"


def test_unexpected_completion_failure_compensates_staged_artifact(monkeypatch) -> None:
    repository = MemoryRepository()
    repository.save_job({"id": "analysis-1", "status": "COMPLETED"})
    queue = PcapExportQueue(repository)
    queue.enqueue(_job(), capacity=2, per_principal_limit=2)

    def stage(job, _checkpoint):
        stored = repository.save_export(
            {
                "id": job["id"],
                "job_id": "analysis-1",
                "status": "COMPLETED",
                "published": False,
                "attempt": job["attempt"],
                "lease_token": job["lease_token"],
                "object_key": "unexpected-failure",
            },
            b"pcap",
        )
        assert stored is not None
        return stored

    compensation_calls = 0
    original_compensate = queue.compensate_artifact

    def compensate(*args, **kwargs):
        nonlocal compensation_calls
        compensation_calls += 1
        return original_compensate(*args, **kwargs)

    monkeypatch.setattr(
        queue,
        "complete",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(ValueError("unexpected")),
    )
    monkeypatch.setattr(queue, "compensate_artifact", compensate)

    assert PcapExportWorker(queue, stage).run_once() is True
    assert compensation_calls == 1
    assert queue.get("e1")["status"] == "FAILED"  # type: ignore[index]
    assert "e1" not in repository.exports


def test_worker_factory_executes_stored_canonical_request_with_shared_executor(monkeypatch) -> None:
    repository = MemoryRepository()
    queue = PcapExportQueue(repository)
    queued = _job()
    queued.update(
        canonical_request={"job_id": "analysis-1", "port": 443},
        effective_limits={},
        source_manifest=[],
    )
    monkeypatch.setattr(repository, "validate_pcap_export_admission", lambda _job: True)
    queue.enqueue(queued, capacity=2, per_principal_limit=2)
    seen: dict = {}

    def execute(self, payload, stage_seconds, **kwargs):
        seen.update(payload=payload, kwargs=kwargs, stage_seconds=stage_seconds)
        return {"id": "e1", "sha256": "c" * 64, "size_bytes": 4}

    monkeypatch.setattr(
        "c2hunter_controller.pcap_export_worker.PcapExportExecutor.execute", execute
    )
    monkeypatch.setattr(repository, "validate_pcap_export_source", lambda _job: True)

    worker = create_pcap_export_worker(repository, Settings(environment="test"))
    assert worker.run_once() is True
    assert seen["payload"] == PcapExportCreate(job_id="analysis-1", port=443)
    assert seen["kwargs"]["export_id"] == "e1"
    assert seen["kwargs"]["source_snapshot"]["lease_token"]
    assert callable(seen["kwargs"]["check_cancelled"])
    assert seen["kwargs"]["check_deadline"] is seen["kwargs"]["check_cancelled"]


def test_attempt_artifact_is_hidden_until_cas_and_removed_after_cas_loss(monkeypatch) -> None:
    repository = MemoryRepository()
    repository.save_job({"id": "analysis-1", "status": "COMPLETED"})
    queue = PcapExportQueue(repository)
    queue.enqueue(_job(), capacity=2, per_principal_limit=2)

    def stage(job, _checkpoint):
        artifact = repository.save_export(
            {
                "id": job["id"],
                "job_id": "analysis-1",
                "status": "COMPLETED",
                "published": False,
                "attempt": job["attempt"],
                "lease_token": job["lease_token"],
                "object_key": "attempt-owned",
            },
            b"pcap",
        )
        assert artifact is not None
        assert repository.get_export_metadata(job["id"]) is None
        return artifact

    worker = PcapExportWorker(queue, stage)
    monkeypatch.setattr(queue, "complete", lambda *args, **kwargs: False)
    assert worker.run_once() is True
    assert repository.get_export_metadata("e1") is None
    assert "e1" not in repository.exports


def test_cancellation_after_staging_compensates_exact_attempt_artifact() -> None:
    repository = MemoryRepository()
    repository.save_job({"id": "analysis-1", "status": "COMPLETED"})
    queue = PcapExportQueue(repository)
    queue.enqueue(_job(), capacity=2, per_principal_limit=2)

    def stage(job, _checkpoint):
        artifact = repository.save_export(
            {
                "id": job["id"],
                "job_id": "analysis-1",
                "status": "COMPLETED",
                "published": False,
                "attempt": job["attempt"],
                "lease_token": job["lease_token"],
                "object_key": "cancelled-attempt",
            },
            b"pcap",
        )
        assert artifact is not None
        queue.cancel(job["id"], reason="operator")
        return artifact

    assert PcapExportWorker(queue, stage).run_once() is True
    assert queue.get("e1")["status"] == "CANCELLED"  # type: ignore[index]
    assert "e1" not in repository.exports


def test_cancellation_winning_inside_completion_compensates_staged_artifact(
    monkeypatch,
) -> None:
    repository = MemoryRepository()
    repository.save_job({"id": "analysis-1", "status": "COMPLETED"})
    queue = PcapExportQueue(repository)
    queue.enqueue(_job(), capacity=2, per_principal_limit=2)

    def stage(job, _checkpoint):
        artifact = repository.save_export(
            {
                "id": job["id"],
                "job_id": "analysis-1",
                "status": "COMPLETED",
                "published": False,
                "attempt": job["attempt"],
                "lease_token": job["lease_token"],
                "object_key": "completion-race",
            },
            b"sensitive-pcap",
        )
        assert artifact is not None
        return artifact

    original_complete = queue.complete

    def cancel_then_complete(export_id, **kwargs):
        queue.cancel(export_id, reason="operator")
        return original_complete(export_id, **kwargs)

    monkeypatch.setattr(queue, "complete", cancel_then_complete)

    assert PcapExportWorker(queue, stage).run_once() is True
    lifecycle = queue.get("e1")
    assert lifecycle is not None and lifecycle["status"] == "CANCELLED"
    assert "e1" not in repository.exports
    assert "e1" not in repository.export_content


def test_cleanup_failure_does_not_replace_cancellation_as_primary_outcome(monkeypatch) -> None:
    repository = MemoryRepository()
    queue = PcapExportQueue(repository)
    queue.enqueue(_job(), capacity=2, per_principal_limit=2)

    def stage(job, _checkpoint):
        queue.cancel(job["id"], reason="operator")
        return {"id": job["id"], "object_key": "exports/staged.pcap", "published": False}

    monkeypatch.setattr(
        queue,
        "compensate_artifact",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("private cleanup failure")),
    )

    assert PcapExportWorker(queue, stage).run_once() is True
    terminal = queue.get("e1")
    assert terminal is not None and terminal["status"] == "CANCELLED"
    assert terminal["error_code"] == "PCAP_EXPORT_CANCELLED"


def test_worker_run_recovers_before_readiness_and_stops_gracefully(monkeypatch) -> None:
    queue = PcapExportQueue(MemoryRepository())
    calls: list[str] = []
    monkeypatch.setattr(queue, "recover_expired", lambda: calls.append("recover") or 0)
    monkeypatch.setattr(queue, "claim", lambda **_kwargs: calls.append("claim") or None)
    stopped = Event()
    stopped.set()

    worker = PcapExportWorker(queue, lambda _job, _checkpoint: {})
    worker.run(stopped)
    assert calls == ["recover"]


def test_idle_worker_retries_late_orphans_with_fixed_delay_after_failure(monkeypatch) -> None:
    repository = MemoryRepository()
    queue = PcapExportQueue(repository)
    stopped = Event()
    elapsed = 0
    wakeups = iter((29, 30, 301, 329, 330, 360, 390))
    maintenance = []
    cleanup = repository.cleanup_pcap_export_orphans

    def wait(timeout):
        nonlocal elapsed
        elapsed = next(wakeups)
        if elapsed == 29:  # Both orphans appeared after startup.
            for key in ("a", "b"):
                repository.exports[key] = {
                    "object_key": key,
                    "published": False,
                    "created_at": "2000-01-01T00:00:00+00:00",
                }
        if elapsed == 390:
            stopped.set()
        return stopped.is_set()

    def sweep(*, now, max_age_seconds, limit):
        nonlocal elapsed
        maintenance.append((elapsed, max_age_seconds, limit, len(repository.exports)))
        if elapsed == 30:
            elapsed = 300  # A slow failed pass must not trigger catch-up sweeps.
            raise ExportQueueStorageError("temporary outage")
        return cleanup(now=now, max_age_seconds=max_age_seconds, limit=limit)

    monkeypatch.setattr(stopped, "wait", wait)
    monkeypatch.setattr(queue, "recover_expired", lambda: maintenance.append("recover") or 0)
    monkeypatch.setattr(queue, "retain_terminal", lambda **kw: maintenance.append("retain") or [])
    monkeypatch.setattr(repository, "cleanup_pcap_export_orphans", sweep)
    worker = PcapExportWorker(
        queue,
        lambda *_: {},
        orphan_max_age_seconds=90,
        orphan_cleanup_batch_size=1,
        monotonic_clock=lambda: elapsed,
    )
    worker.run(stopped)

    assert maintenance == [
        "recover",
        "retain",
        (0, 90, 1, 0),
        (30, 90, 1, 2),
        (330, 90, 1, 2),
        (360, 90, 1, 1),
    ]
    assert not repository.exports


def test_busy_worker_sweeps_between_exports_and_honors_stop_during_cleanup(monkeypatch) -> None:
    queue = PcapExportQueue(MemoryRepository())
    queue.enqueue(_job(), capacity=2, per_principal_limit=2)
    queue.enqueue(_job("e2", key="key2", fingerprint="fp2"), capacity=2, per_principal_limit=2)
    stopped = Event()
    elapsed = 0
    events = []

    def execute(job, checkpoint):
        nonlocal elapsed
        events.append(job["id"])
        elapsed += 300
        return {"id": job["id"], "sha256": "c" * 64, "size_bytes": 4}

    def sweep(**kwargs):
        events.append(elapsed)
        if elapsed:
            stopped.set()
        return []

    monkeypatch.setattr(queue, "cleanup_orphans", sweep)
    monkeypatch.setattr(stopped, "wait", lambda timeout: stopped.set())
    PcapExportWorker(queue, execute, monotonic_clock=lambda: elapsed).run(stopped)

    assert events == [0, "e1", 300]
    pending = queue.get("e2")
    assert pending is not None and pending["status"] == "QUEUED"


def test_real_worker_executes_shared_executor_and_publishes_after_cas() -> None:
    repository = MemoryRepository()
    timestamp = datetime.now(UTC).isoformat()
    repository.create_job(
        {
            "id": "analysis-1",
            "idempotency_key": "analysis-key",
            "status": "COMPLETED",
            "mode": "LIVE",
            "sensor_ids": ["sensor-a"],
            "internal_networks": ["10.0.0.0/8"],
            "capture": {"store_pcap": False},
            "flow_records": [
                {
                    "timestamp": timestamp,
                    "source_ip": "10.0.0.1",
                    "destination_ip": "203.0.113.1",
                    "source_port": 50000,
                    "destination_port": 443,
                    "protocol": "UDP",
                    "direction": "OUTBOUND",
                    "sensor_id": "sensor-a",
                    "raw_packet_hex": "00" * 14,
                    "raw_packet_index": 0,
                    "raw_packet_interface_id": 0,
                    "raw_packet_link_type": 1,
                    "raw_packet_captured_length": 14,
                    "raw_packet_original_length": 14,
                }
            ],
            "created_at": timestamp,
        }
    )
    settings = Settings(environment="test")
    request = {"job_id": "analysis-1"}
    limits = {
        "source_scan_max_bytes": int(settings.pcap_export_scan_max_bytes or 0),
        "source_scan_max_packets": int(settings.pcap_export_scan_max_packets or 0),
        "output_max_bytes": int(settings.pcap_export_max_bytes or 0),
    }
    snapshot = repository.snapshot_pcap_export_source("analysis-1", request, limits)
    assert snapshot is not None
    queued = build_async_job(
        settings=settings,
        principal_scope="local",
        requested_job_id="analysis-1",
        snapshot=snapshot,
        candidate_id=None,
        idempotency_key="worker-integration",
    )
    PcapExportQueue(repository).enqueue(queued, capacity=2, per_principal_limit=2)

    assert create_pcap_export_worker(repository, settings).run_once() is True

    lifecycle = repository.get_pcap_export_job(queued["id"])
    assert lifecycle is not None and lifecycle["status"] == "COMPLETED"
    artifact = repository.get_export_metadata(queued["id"])
    assert artifact is not None and artifact["published"] is True
    assert isinstance(artifact["lease_token"], str) and lifecycle["lease_token"] is None


def _enqueue_live_export(repository: SQLiteRepository, settings: Settings, port: int) -> str:
    save_live_segment(repository, _capture(_udp_packet("10.0.0.1", "203.0.113.8", 40_000, 443)))
    parent = repository.get_job_summary("live-1")
    assert parent is not None
    repository.save_job_metadata(
        {
            **parent,
            "status": "COMPLETED",
            "sensor_ids": ["sensor-1"],
            "internal_networks": ["10.0.0.0/8"],
        }
    )
    request = {"job_id": "live-1", "include_filters": [{"source_port": port}]}
    snapshot = repository.snapshot_pcap_export_source("live-1", request, {})
    assert snapshot is not None and len(snapshot["source_manifest"]) == 1
    job = build_async_job(
        settings=settings,
        principal_scope="local",
        requested_job_id="live-1",
        snapshot=snapshot,
        candidate_id=None,
        idempotency_key="worker-retention",
    )
    queued, created = PcapExportQueue(repository).enqueue(job, capacity=2, per_principal_limit=1)
    assert created
    return queued["id"]


def _durable_export(path: Path, export_id: str) -> tuple:
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as reader:
        return reader.execute(
            "SELECT (SELECT data FROM objects WHERE kind='export' AND id=?1), "
            "(SELECT content FROM export_blobs WHERE export_id=?1), "
            "(SELECT data FROM pcap_export_jobs WHERE export_id=?1)",
            (export_id,),
        ).fetchone()


@pytest.mark.parametrize("port, status", [(40_000, "COMPLETED"), (45_000, "FAILED")])
def test_sqlite_worker_preserves_artifact_until_terminal_retention(
    tmp_path: Path, monkeypatch, port: int, status: str
) -> None:
    path = tmp_path / "exports.db"
    settings = Settings(environment="test")
    age = settings.pcap_export_orphan_max_age_seconds
    retention = settings.pcap_export_terminal_retention_seconds
    assert 90 < age < retention - 60
    elapsed = 0
    stopped = Event()
    observations = []
    registry = CollectorRegistry()
    metrics = PcapExportMetrics(registry)

    class WorkerClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(seconds=elapsed)

    def wait(timeout):
        nonlocal elapsed
        observations.append(_durable_export(path, export_id))
        if elapsed == age + 60:
            stopped.set()
        else:
            elapsed = age - 60 if not elapsed else age + 60
        return stopped.is_set()

    monkeypatch.setattr("c2hunter_controller.pcap_export_worker.datetime", WorkerClock)
    monkeypatch.setattr(stopped, "wait", wait)
    with closing(SQLiteRepository(path)) as repository:
        export_id = _enqueue_live_export(repository, settings, port)
        worker = create_pcap_export_worker(repository, settings, metrics=metrics)
        worker.monotonic_clock = lambda: elapsed
        worker.run(stopped)
        before, young, aged = observations
        metadata, blob, lifecycle = before
        artifact, job = json.loads(metadata), json.loads(lifecycle)
        assert isinstance(blob, bytes) and len(blob) == artifact["size_bytes"]
        assert "object_key" not in artifact and "object_key" not in job
        assert artifact["status"] == job["status"] == status
        assert artifact["published"] is (status == "COMPLETED")
        if status == "FAILED":
            assert job["error_code"] == "PCAP_NO_MATCH"
        assert young == before
        assert aged == before

    with closing(SQLiteRepository(path)) as reopened:
        assert not create_pcap_export_worker(reopened, settings, metrics=metrics).run_once()
        assert _durable_export(path, export_id) == before
        counter = "c2hunter_pcap_export_orphan_cleanup_total"
        assert registry.get_sample_value(counter, {"result": "success"}) == 4
        assert registry.get_sample_value(counter, {"result": "failure"}) is None
        completed = datetime.fromisoformat(job["completed_at"])
        assert reopened.retain_pcap_export_jobs(
            now=completed + timedelta(seconds=retention + 1),
            max_age_seconds=retention,
            max_count=settings.pcap_export_terminal_max_count,
            max_artifact_bytes=settings.pcap_export_terminal_max_artifact_bytes,
        ) == [export_id]
        assert _durable_export(path, export_id) == (None, None, None)


@pytest.mark.parametrize(
    "port,aged,io",
    [(40_000, True, "streaming"), (40_000, False, "legacy"), (45_000, True, "streaming")],
)
def test_sqlite_worker_restarts_after_staging_before_completion(
    tmp_path: Path, monkeypatch, port: int, aged: bool, io: Literal["streaming", "legacy"]
) -> None:
    path = tmp_path / "interrupted.db"
    settings = Settings(environment="test", pcap_artifact_io=io)
    with closing(SQLiteRepository(path)) as first:
        export_id = _enqueue_live_export(first, settings, port)
        worker = create_pcap_export_worker(first, settings)
        claim = worker.queue.claim(lease_seconds=60)
        assert claim is not None and claim["attempt"] == 1
        staged = worker.executor(claim, lambda **_: None)
        metadata, content, lifecycle = _durable_export(path, export_id)
        assert json.loads(metadata) == staged and staged["published"] is False
        assert json.loads(lifecycle)["status"] == "RUNNING" and isinstance(content, bytes)
        assert first.get_export(export_id) is None

    age = settings.pcap_export_orphan_max_age_seconds
    assert age > 90
    elapsed = age + 90 if aged else 90

    class RestartClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(seconds=elapsed)

    monkeypatch.setattr("c2hunter_controller.pcap_export_store.datetime", RestartClock)
    monkeypatch.setattr("c2hunter_controller.pcap_export_worker.datetime", RestartClock)
    with closing(SQLiteRepository(path)) as second:
        restarted = create_pcap_export_worker(second, settings)
        assert restarted.run_once()
        winner = _durable_export(path, export_id)
        job = json.loads(winner[2])
        assert job["attempt"] == 2 and job["lease_token"] is None
        success = port == 40_000
        assert job["status"] == ("COMPLETED" if success else "FAILED")
        assert job["error_code"] == (None if success else "PCAP_NO_MATCH")
        artifact = json.loads(winner[0])
        assert artifact["attempt"] == 2 and artifact["lease_token"] != claim["lease_token"]
        assert artifact["sha256"] == job["sha256"] == staged["sha256"] and winner[1] == content
        assert artifact["published"] is success
        assert second.get_export(export_id) == ((artifact, content) if success else None)
        old = {"attempt": 1, "lease_token": claim["lease_token"], "artifact": staged}
        assert not restarted.queue.complete(export_id, **old)
        restarted.queue.compensate_artifact(export_id, **old)
        with pytest.raises(ArtifactAlreadyExistsError):
            second.save_export(staged, content)
        assert _durable_export(path, export_id) == winner


@pytest.mark.parametrize("port", [40_000, 45_000])
def test_sqlite_worker_lost_completion_reply_preserves_retained_copy(
    tmp_path: Path, monkeypatch, port: int
) -> None:
    path = tmp_path / "lost-reply.db"
    settings = Settings(environment="test")
    committed = []
    with closing(SQLiteRepository(path)) as repository:
        export_id = _enqueue_live_export(repository, settings, port)
        complete = repository.complete_pcap_export_job

        def lose_reply(key, **kwargs):
            assert complete(key, **kwargs)
            committed.append(_durable_export(path, key))
            raise ExportQueueStorageError("completion reply lost")

        monkeypatch.setattr(repository, "complete_pcap_export_job", lose_reply)
        assert create_pcap_export_worker(repository, settings).run_once()
        [before] = committed
        artifact, job = json.loads(before[0]), json.loads(before[2])
        assert isinstance(before[1], bytes) and artifact["size_bytes"] == len(before[1])
        assert artifact["sha256"] == job["sha256"]
        assert job["status"] == ("COMPLETED" if port == 40_000 else "FAILED")
        assert job["error_code"] == (None if port == 40_000 else "PCAP_NO_MATCH")
        assert _durable_export(path, export_id) == before

    with closing(SQLiteRepository(path)) as reopened:
        # A late compensator may not have the full completion reply either.
        reopened.compensate_pcap_export_artifact(
            export_id, attempt=1, lease_token=artifact["lease_token"], artifact={"id": export_id}
        )
        assert not create_pcap_export_worker(reopened, settings).run_once()
        assert _durable_export(path, export_id) == before
        assert (reopened.get_export(export_id) is not None) is (port == 40_000)


def test_worker_readiness_is_fail_closed() -> None:
    repository = MemoryRepository()
    assert worker_ready(repository) is True
    repository.ready = lambda: (_ for _ in ()).throw(RuntimeError("database unavailable"))  # type: ignore[method-assign]
    assert worker_ready(repository) is False


def test_worker_cli_supports_run_readiness_and_health() -> None:
    assert parse_worker_command([]) == "run"
    assert parse_worker_command(["run"]) == "run"
    assert parse_worker_command(["readiness"]) == "readiness"
    assert parse_worker_command(["healthcheck"]) == "healthcheck"


def test_worker_maintenance_retains_terminal_jobs_and_cleans_orphans_fail_open() -> None:
    repository = MemoryRepository()
    registry = CollectorRegistry()
    metrics = PcapExportMetrics(registry)
    queue = PcapExportQueue(repository, metrics=metrics)
    calls: list[str] = []
    repository.retain_pcap_export_jobs = (  # type: ignore[method-assign]
        lambda **_kwargs: calls.append("retention") or []
    )
    repository.cleanup_pcap_export_orphans = (  # type: ignore[method-assign]
        lambda **_kwargs: calls.append("cleanup") or ["exports/orphan.pcap"]
    )
    worker = PcapExportWorker(queue, lambda _job, _checkpoint: {})

    assert worker.run_once() is False
    assert calls == ["retention", "cleanup"]
    assert (
        'c2hunter_pcap_export_orphan_cleanup_total{result="success"} 1.0'
        in generate_latest(registry).decode()
    )

    repository.cleanup_pcap_export_orphans = (  # type: ignore[method-assign]
        lambda **_kwargs: (_ for _ in ()).throw(RuntimeError("private cleanup failure"))
    )
    assert worker.run_once() is False
    assert (
        'c2hunter_pcap_export_orphan_cleanup_total{result="failure"} 1.0'
        in generate_latest(registry).decode()
    )
