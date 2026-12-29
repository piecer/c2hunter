from __future__ import annotations

import hashlib
import os
import struct
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from concurrent.futures import CancelledError, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import psycopg
import pytest
from minio.error import S3Error
from psycopg.errors import ForeignKeyViolation

from c2hunter_controller.config import Settings
from c2hunter_controller.pcap_export_queue import (
    ExportPrincipalLimitError,
    ExportQueueFullError,
    ExportQueueStorageError,
    ExportSourceChangedError,
)
from c2hunter_controller.pcap_export_service import (
    PcapExportDependencies,
    PcapExportExecutor,
    build_async_job,
)
from c2hunter_controller.pcap_export_worker import create_pcap_export_worker
from c2hunter_controller.pcap_indexed_export import (
    CaptureByteRange,
    CaptureRangeMissing,
    CaptureRangeShortRead,
    CaptureRangeUnavailable,
    CaptureRangeVersionDrift,
    create_indexed_match_factory_from_settings,
)
from c2hunter_controller.pcap_offset_index import (
    IndexAvailability,
    SourceIndexBinding,
    build_live_segment_index,
    build_offline_upload_index,
)
from c2hunter_controller.pcap_posting_index import (
    PostingIndexAvailability,
    build_source_posting_index,
)
from c2hunter_controller.production import MinioBlobStore, PostgresRepository
from c2hunter_controller.queueing import RedisControllerQueue
from c2hunter_controller.repositories import ArtifactStorageError
from c2hunter_controller.schemas import PcapExportCreate
from c2hunter_controller.storage import ClickHouseFlowStore

pytestmark = pytest.mark.skipif(
    os.getenv("C2HUNTER_RUN_STORAGE_INTEGRATION") != "1",
    reason="set C2HUNTER_RUN_STORAGE_INTEGRATION=1 with dependency URLs",
)

sys.path.insert(0, str(Path(__file__).parents[2] / "sensor" / "worker" / "src"))
from c2hunter_worker.queue import RedisQueue  # noqa: E402

_postgres_integration = pytest.mark.skipif(
    os.getenv("C2HUNTER_RUN_STORAGE_INTEGRATION") != "1" or not os.getenv("C2HUNTER_DATABASE_URL"),
    reason=(
        "set C2HUNTER_RUN_STORAGE_INTEGRATION=1 and C2HUNTER_DATABASE_URL "
        "for real PostgreSQL integration tests"
    ),
)

_postgres_minio_integration = pytest.mark.skipif(
    os.getenv("C2HUNTER_RUN_STORAGE_INTEGRATION") != "1"
    or not all(
        os.getenv(name)
        for name in (
            "C2HUNTER_DATABASE_URL",
            "C2HUNTER_S3_ENDPOINT",
            "C2HUNTER_S3_ACCESS_KEY",
            "C2HUNTER_S3_SECRET_KEY",
        )
    ),
    reason=(
        "set C2HUNTER_RUN_STORAGE_INTEGRATION=1 with PostgreSQL and MinIO "
        "connection variables for the live structural-index integration test"
    ),
)


@pytest.fixture(scope="module", autouse=True)
def initialize_postgres_schema() -> None:
    """Integration fixtures provision explicitly; runtime never migrates."""
    repo = PostgresRepository(os.environ["C2HUNTER_DATABASE_URL"], cast(MinioBlobStore, None))
    repo.initialize_schema()


def _release_and_drain_publication_probe(
    *,
    release: Callable[[], None],
    interrupt: Callable[[], None],
    publication: Any,
    executor: Any,
    result_timeout: float,
) -> None:
    """Release the source lock before bounded future/executor cleanup."""
    release_error: BaseException | None = None
    try:
        release()
    except BaseException as exc:
        release_error = exc

    completed = True
    if publication is not None:
        publication.cancel()
        try:
            publication.result(timeout=result_timeout)
        except CancelledError:
            pass
        except FutureTimeoutError:
            interrupt()
            try:
                publication.result(timeout=result_timeout)
            except CancelledError:
                pass
            except FutureTimeoutError:
                completed = False
            except Exception:
                pass
        except Exception:
            pass
    executor.shutdown(wait=completed, cancel_futures=True)
    if not completed:
        raise AssertionError("publication worker did not stop after connection cancellation")
    if release_error is not None:
        raise release_error


def _assert_minio_object_missing(blob: MinioBlobStore, object_key: str) -> None:
    """Require authoritative provider not-found from both read and metadata paths."""
    operations = (
        ("read", lambda: blob.get(object_key)),
        ("stat", lambda: blob.client.stat_object(blob.bucket, object_key)),
    )
    for operation_name, operation in operations:
        try:
            operation()
        except S3Error as exc:
            assert exc.code in {"NoSuchKey", "NoSuchObject", "NoSuchVersion"}, (
                f"MinIO {operation_name} failed for {object_key} with non-missing code {exc.code}"
            )
        else:
            pytest.fail(f"MinIO {operation_name} unexpectedly found deleted object {object_key}")


def _stage9_capture() -> bytes:
    payload = b"stage9-live"
    return (
        struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65_535, 1)
        + struct.pack("<IIII", 1_700_000_000, 123, len(payload), len(payload))
        + payload
    )


def _stage12_capture(*, port_base: int = 40_000, packet_count: int = 6) -> bytes:
    """Build parseable deterministic Ethernet/IPv4/UDP packets for sparse reads."""
    capture = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65_535, 1))
    for index in range(packet_count):
        payload = bytes([index + 1]) * (24 + index)
        udp = struct.pack("!HHHH", port_base + index, 443, 8 + len(payload), 0) + payload
        source = bytes((10, 0, 0, index + 1))
        destination = bytes((203, 0, 113, 77))
        ip = struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), index, 0, 64, 17, 0, source, destination
        )
        packet = bytes.fromhex("0200000000020200000000010800") + ip + udp
        capture.extend(struct.pack("<IIII", 1_700_000_000 + index, index, len(packet), len(packet)))
        capture.extend(packet)
    return bytes(capture)


def _pcap_export_job(
    export_id: str,
    *,
    principal: str,
    key: str,
    fingerprint: str,
) -> dict[str, Any]:
    queued_at = datetime.now(UTC).isoformat()
    return {
        "id": export_id,
        "principal_scope": principal,
        "idempotency_key": key,
        "request_fingerprint": fingerprint,
        "coalesce_fingerprint": fingerprint,
        "job_id": f"analysis-{export_id}",
        "source_job_id": f"source-{export_id}",
        "source_generation": "a" * 64,
        "status": "QUEUED",
        "attempt": 0,
        "max_attempts": 3,
        "queued_at": queued_at,
        "next_attempt_at": queued_at,
        "progress": {"phase": "QUEUED", "percent": 0},
    }


def _postgres_repositories(count: int) -> list[PostgresRepository]:
    repositories: list[PostgresRepository] = []
    try:
        for _ in range(count):
            repository = PostgresRepository(
                os.environ["C2HUNTER_DATABASE_URL"],
                cast(MinioBlobStore, SimpleNamespace(delete=lambda _key: None, ready=lambda: True)),
            )
            repositories.append(repository)
            assert repository.ready()
            with repository.connection.cursor() as cursor:
                cursor.execute("SELECT set_config('statement_timeout', %s, false)", ("15s",))
                cursor.execute("SELECT set_config('lock_timeout', %s, false)", ("15s",))
            repository.connection.commit()
        return repositories
    except Exception:
        for repository in repositories:
            repository.close()
        raise


def _race_enqueue(
    repositories: list[PostgresRepository],
    jobs: list[dict[str, Any]],
    *,
    capacity: int,
    per_principal_limit: int,
) -> list[tuple[dict[str, Any], bool] | Exception]:
    barrier = threading.Barrier(len(jobs), timeout=10)

    def enqueue(
        repository: PostgresRepository, job: dict[str, Any]
    ) -> tuple[dict[str, Any], bool] | Exception:
        try:
            barrier.wait()
            return repository.enqueue_pcap_export_job(
                job, capacity=capacity, per_principal_limit=per_principal_limit
            )
        except Exception as exc:
            return exc

    with ThreadPoolExecutor(max_workers=len(jobs)) as executor:
        futures = [
            executor.submit(enqueue, repository, job)
            for repository, job in zip(repositories, jobs, strict=True)
        ]
        return [future.result(timeout=20) for future in futures]


def _delete_pcap_export_jobs(repository: PostgresRepository, export_ids: list[str]) -> None:
    try:
        with repository.connection.cursor() as cursor:
            cursor.execute("DELETE FROM pcap_export_jobs WHERE export_id=ANY(%s)", (export_ids,))
        repository.connection.commit()
    except Exception:
        repository.connection.rollback()
        raise


def _cleanup_pcap_export_case(
    repositories: list[PostgresRepository], export_ids: list[str]
) -> None:
    try:
        _delete_pcap_export_jobs(repositories[0], export_ids)
    finally:
        for repository in repositories:
            repository.close()


def test_postgres_minio_clickhouse_and_redis_durable_vertical_path() -> None:
    suffix = uuid.uuid4().hex
    blob = MinioBlobStore(
        os.environ["C2HUNTER_S3_ENDPOINT"],
        os.environ["C2HUNTER_S3_ACCESS_KEY"],
        os.environ["C2HUNTER_S3_SECRET_KEY"],
        os.getenv("C2HUNTER_S3_BUCKET", f"c2hunter-{suffix}"),
    )
    blob.put(f"probe/{suffix}", b"pcap")
    repository = PostgresRepository(os.environ["C2HUNTER_DATABASE_URL"], blob)
    assert repository.ready()
    repository.upsert_sensor({"sensor_id": suffix, "name": "integration"})
    assert repository.get_sensor(suffix) == {"sensor_id": suffix, "name": "integration"}

    flow_store = ClickHouseFlowStore(
        os.environ["C2HUNTER_CLICKHOUSE_URL"],
        database=os.getenv("C2HUNTER_CLICKHOUSE_DATABASE", "c2hunter"),
        username=os.getenv("C2HUNTER_CLICKHOUSE_USER", "default"),
        password=os.getenv("C2HUNTER_CLICKHOUSE_PASSWORD", ""),
    )
    # Stay within the table's rolling TTL even after background merges.
    observed = datetime.now(UTC).replace(microsecond=0)
    record = {
        "sensor_id": suffix,
        "timestamp": observed.isoformat(),
        "source_ip": "10.0.0.1",
        "destination_ip": "203.0.113.1",
        "protocol": "TCP",
        "direction": "OUTBOUND",
        "packet_count": 1,
        "total_bytes": 60,
    }
    assert flow_store.ingest_batch(suffix, "batch-1", [record]) == (True, 1)
    assert flow_store.ingest_batch(suffix, "batch-1", [record]) == (False, 1)
    snapshot = flow_store.snapshot([suffix], observed, observed + timedelta(minutes=1))
    assert snapshot.records == (record,)

    jobs_key = f"c2hunter:test:{suffix}:jobs"
    results_key = f"c2hunter:test:{suffix}:results"
    controller = RedisControllerQueue(
        os.environ["C2HUNTER_REDIS_URL"], jobs_key=jobs_key, results_key=results_key
    )
    worker = RedisQueue(
        os.environ["C2HUNTER_REDIS_URL"], jobs_key=jobs_key, results_key=results_key
    )
    assert controller.ready()
    controller.enqueue({"id": suffix, "payload": {"flow_records": list(snapshot.records)}})
    claimed = worker.receive(timeout=1)
    assert claimed is not None
    worker.complete(
        claimed["receipt"],
        {"job_id": suffix, "status": "COMPLETED", "result": {"candidates": []}},
    )
    result = controller.claim_result(timeout=1)
    assert result is not None and result["job_id"] == suffix
    controller.ack_result(result["receipt"])
    assert controller.client.llen(controller.processing_key) == 0
    assert worker.client.llen(worker.processing_key) == 0
    worker.close()
    controller.client.close()


@_postgres_integration
@pytest.mark.parametrize(
    ("limit_kind", "expected_error"),
    [
        ("global", ExportQueueFullError),
        ("principal", ExportPrincipalLimitError),
    ],
)
def test_real_postgres_simultaneous_first_inserts_never_exceed_capacity(
    limit_kind: str, expected_error: type[Exception]
) -> None:
    admitted_limit = 3
    worker_count = admitted_limit + 1
    scope = f"stage8-capacity-{limit_kind}-{uuid.uuid4().hex}"
    jobs = [
        _pcap_export_job(
            f"{scope}-export-{index}",
            principal=scope if limit_kind == "principal" else f"{scope}-principal-{index}",
            key=f"{scope}-key-{index}",
            fingerprint=f"{scope}-fingerprint-{index}",
        )
        for index in range(worker_count)
    ]
    repositories = _postgres_repositories(worker_count)
    try:
        baseline = sum(repositories[0].count_pcap_export_jobs_by_status().values())
        outcomes = _race_enqueue(
            repositories,
            jobs,
            capacity=baseline + (admitted_limit if limit_kind == "global" else worker_count),
            per_principal_limit=(worker_count if limit_kind == "global" else admitted_limit),
        )

        created = [outcome for outcome in outcomes if isinstance(outcome, tuple)]
        rejected = [outcome for outcome in outcomes if isinstance(outcome, Exception)]
        assert len(created) == admitted_limit
        assert all(was_created for _stored, was_created in created)
        assert len(rejected) == 1
        assert isinstance(rejected[0], expected_error)
    finally:
        _cleanup_pcap_export_case(repositories, [job["id"] for job in jobs])


@_postgres_integration
def test_real_postgres_simultaneous_same_key_replays_one_created_winner() -> None:
    worker_count = 6
    scope = f"stage8-replay-{uuid.uuid4().hex}"
    jobs = [
        _pcap_export_job(
            f"{scope}-export-{index}",
            principal=scope,
            key=f"{scope}-key",
            fingerprint=f"{scope}-fingerprint",
        )
        for index in range(worker_count)
    ]
    repositories = _postgres_repositories(worker_count)
    try:
        baseline = sum(repositories[0].count_pcap_export_jobs_by_status().values())
        outcomes = _race_enqueue(
            repositories,
            jobs,
            capacity=baseline + 1,
            per_principal_limit=1,
        )

        assert all(isinstance(outcome, tuple) for outcome in outcomes), outcomes
        stored = [outcome for outcome in outcomes if isinstance(outcome, tuple)]
        assert sum(created for _job, created in stored) == 1
        assert len({job["id"] for job, _created in stored}) == 1
    finally:
        _cleanup_pcap_export_case(repositories, [job["id"] for job in jobs])


@_postgres_integration
def test_real_postgres_simultaneous_same_key_different_fingerprints_conflict() -> None:
    worker_count = 6
    scope = f"stage8-conflict-{uuid.uuid4().hex}"
    jobs = [
        _pcap_export_job(
            f"{scope}-export-{index}",
            principal=scope,
            key=f"{scope}-key",
            fingerprint=f"{scope}-fingerprint-{index}",
        )
        for index in range(worker_count)
    ]
    repositories = _postgres_repositories(worker_count)
    try:
        baseline = sum(repositories[0].count_pcap_export_jobs_by_status().values())
        outcomes = _race_enqueue(
            repositories,
            jobs,
            capacity=baseline + 1,
            per_principal_limit=1,
        )

        winners = [outcome for outcome in outcomes if isinstance(outcome, tuple)]
        conflicts = [outcome for outcome in outcomes if isinstance(outcome, ValueError)]
        assert len(winners) == 1 and winners[0][1] is True
        assert len(conflicts) == worker_count - 1
        assert all(str(conflict) == "idempotency_conflict" for conflict in conflicts)
        assert len(winners) + len(conflicts) == worker_count
    finally:
        _cleanup_pcap_export_case(repositories, [job["id"] for job in jobs])


@_postgres_integration
def test_real_postgres_source_delete_and_enqueue_are_atomic() -> None:
    suffix = uuid.uuid4().hex
    repositories = _postgres_repositories(2)
    parent_id = f"stage8-admission-parent-{suffix}"
    export_id = f"stage8-admission-export-{suffix}"
    try:
        repositories[0].create_job(
            {
                "id": parent_id,
                "idempotency_key": parent_id,
                "status": "COMPLETED",
                "mode": "PCAP_UPLOAD",
                "sensor_ids": ["uploaded"],
                "source": {
                    "packet_bytes_retained": True,
                    "size_bytes": 0,
                    "sha256": "0" * 64,
                    "packet_count": 0,
                },
            }
        )
        canonical_request = {"job_id": parent_id}
        limits: dict[str, int] = {}
        snapshot = repositories[0].snapshot_pcap_export_source(parent_id, canonical_request, limits)
        assert snapshot is not None
        queued = _pcap_export_job(
            export_id,
            principal=f"stage8-admission-{suffix}",
            key=f"stage8-admission-key-{suffix}",
            fingerprint=f"stage8-admission-fingerprint-{suffix}",
        )
        queued.update(
            job_id=parent_id,
            source_job_id=snapshot["source_job_id"],
            provenance_job_ids=snapshot["provenance_job_ids"],
            source_generation=snapshot["source_generation"],
            source_manifest=snapshot["source_manifest"],
            canonical_request=canonical_request,
            effective_limits=limits,
        )
        barrier = threading.Barrier(2, timeout=10)

        def admit() -> tuple[dict[str, Any], bool] | Exception:
            try:
                baseline = sum(repositories[0].count_pcap_export_jobs_by_status().values())
                barrier.wait()
                return repositories[0].enqueue_pcap_export_job(
                    queued, capacity=baseline + 1, per_principal_limit=1
                )
            except Exception as exc:
                return exc

        def delete() -> bool:
            barrier.wait()
            return repositories[1].delete_job(parent_id)

        with ThreadPoolExecutor(max_workers=2) as executor:
            admission_future = executor.submit(admit)
            deletion_future = executor.submit(delete)
            admitted = admission_future.result(timeout=20)
            deleted = deletion_future.result(timeout=20)

        if deleted:
            assert isinstance(admitted, ExportSourceChangedError)
        else:
            assert isinstance(admitted, tuple) and admitted[1] is True
    finally:
        try:
            _delete_pcap_export_jobs(repositories[0], [export_id])
            repositories[0].delete_job(parent_id)
        finally:
            for repository in repositories:
                repository.close()


@_postgres_minio_integration
def test_real_postgres_minio_structural_index_publication_read_and_source_delete() -> None:
    suffix = uuid.uuid4().hex
    job_id = f"stage9-structural-index-{suffix}"
    capture = _stage9_capture()
    capture_sha256 = hashlib.sha256(capture).hexdigest()
    blob = MinioBlobStore(
        os.environ["C2HUNTER_S3_ENDPOINT"],
        os.environ["C2HUNTER_S3_ACCESS_KEY"],
        os.environ["C2HUNTER_S3_SECRET_KEY"],
        os.getenv("C2HUNTER_S3_BUCKET", "c2hunter"),
    )
    assert blob.ready()
    repository = PostgresRepository(os.environ["C2HUNTER_DATABASE_URL"], blob)
    created = False
    try:
        stored, was_created = repository.create_job(
            {
                "id": job_id,
                "idempotency_key": f"stage9-structural-index-{suffix}",
                "status": "COMPLETED",
                "mode": "PCAP_UPLOAD",
                "sensor_ids": ["uploaded"],
                "source": {
                    "packet_bytes_retained": True,
                    "size_bytes": len(capture),
                    "sha256": capture_sha256,
                    "packet_count": 1,
                    "capture_format": "PCAP",
                },
            }
        )
        assert was_created and stored["id"] == job_id
        created = True
        repository.save_job_capture(job_id, capture)
        durable_version = repository.get_capture_source_version(job_id)
        assert durable_version is not None
        assert durable_version.object_key.startswith(f"captures/{job_id}/")
        assert durable_version.object_key.endswith(".pcap")
        assert blob.get(durable_version.object_key) == capture
        assert durable_version.source_size_bytes == len(capture)
        assert durable_version.source_sha256 == capture_sha256
        binding = SourceIndexBinding(
            source_kind="PCAP_UPLOAD",
            source_id=job_id,
            source_version_id=durable_version.source_version_id,
            source_size_bytes=len(capture),
            source_sha256=capture_sha256,
            capture_format="PCAP",
        )

        assert build_offline_upload_index(
            repository,
            job_id,
            max_packets=10,
            max_interfaces=4,
            batch_size=2,
        )
        lookup = repository.get_structural_index(binding)
        assert lookup.availability is IndexAvailability.READY
        assert lookup.snapshot is not None
        assert lookup.snapshot.binding == binding
        assert len(lookup.snapshot.interfaces) == 1
        assert len(lookup.snapshot.packets) == 1

        assert repository.delete_retained_source(job_id)
        created = False
        assert repository.get_job_summary(job_id) is None
        assert repository.open_job_capture(job_id) is None
        assert repository.get_capture_source_version(job_id) is None
        assert repository.get_structural_index(binding).availability is IndexAvailability.MISSING
    finally:
        if created:
            repository.delete_retained_source(job_id)
        repository.close()


@_postgres_minio_integration
def test_real_postgres_minio_live_segment_index_lease_recovery_publication_and_job_delete() -> None:
    suffix = uuid.uuid4().hex
    sensor_id = f"stage10-live-sensor-{suffix}"
    job_id = f"stage10-live-job-{suffix}"
    segment_id = f"stage10-live-segment-{suffix}"
    capture = _stage9_capture()
    capture_sha256 = hashlib.sha256(capture).hexdigest()
    object_key: str | None = None
    blob = MinioBlobStore(
        os.environ["C2HUNTER_S3_ENDPOINT"],
        os.environ["C2HUNTER_S3_ACCESS_KEY"],
        os.environ["C2HUNTER_S3_SECRET_KEY"],
        os.getenv("C2HUNTER_S3_BUCKET", "c2hunter"),
    )
    assert blob.ready()
    repository = PostgresRepository(os.environ["C2HUNTER_DATABASE_URL"], blob)
    created = False
    try:
        repository.upsert_sensor({"sensor_id": sensor_id, "name": "stage10-live"})
        stored_job, was_created = repository.create_job(
            {
                "id": job_id,
                "idempotency_key": f"stage10-live-{suffix}",
                "status": "CAPTURING",
                "mode": "LIVE",
                "sensor_ids": [sensor_id],
                "capture": {"store_pcap": True},
            }
        )
        assert was_created and stored_job["id"] == job_id
        created = True
        marker = datetime.now(UTC).isoformat()
        stored, status = repository.save_sensor_pcap_limited(
            {
                "id": segment_id,
                "sensor_id": sensor_id,
                "analysis_job_id": job_id,
                "filename": f"{segment_id}.pcap",
                "size_bytes": len(capture),
                "sha256": capture_sha256,
                "uploaded_at": marker,
                "index_requested_at": marker,
            },
            capture,
            None,
            require_open_job=True,
        )
        assert status == "OK" and stored is not None
        object_key = str(stored["object_key"])
        assert object_key.startswith(f"sensor-pcaps/{sensor_id}/{segment_id}/")
        assert object_key.endswith(".pcap")
        assert object_key != f"sensor-pcaps/{sensor_id}/{segment_id}.pcap"
        assert stored["index_intent_state"] == "PENDING"
        assert blob.get(object_key) == capture

        admission = repository.admit_live_segment_index(segment_id, capacity=1, max_attempts=3)
        assert admission.value == "QUEUED"
        abandoned = repository.claim_live_segment_index(lease_seconds=120)
        assert abandoned is not None and abandoned.attempt == 1 and abandoned.lease_token
        assert abandoned.spec.source_id == segment_id
        # PostgreSQL owns the lease clock. Expire only this attempt, not unrelated jobs.
        assert repository.recover_live_segment_indexes() == 0
        with repository.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE pcap_offset_index_jobs SET lease_expires_at=clock_timestamp()-"
                "interval '1 second' WHERE source_kind='LIVE_SEGMENT' AND source_id=%s "
                "AND status='RUNNING' AND attempt=%s AND lease_token=%s",
                (segment_id, abandoned.attempt, abandoned.lease_token),
            )
            assert cursor.rowcount == 1
        repository.connection.commit()
        assert repository.recover_live_segment_indexes() == 1
        claimed = repository.claim_live_segment_index(lease_seconds=120)
        assert claimed is not None and claimed.attempt == 2 and claimed.lease_token
        assert claimed.lease_token != abandoned.lease_token

        assert build_live_segment_index(
            repository,
            segment_id,
            max_packets=10,
            max_interfaces=4,
            batch_size=2,
            attempt=claimed.attempt,
            lease_token=claimed.lease_token,
        )
        version = repository.get_live_capture_source_version(segment_id)
        assert version is not None
        assert version.object_key == object_key
        assert version.source_size_bytes == len(capture)
        assert version.source_sha256 == capture_sha256
        binding = SourceIndexBinding(
            "LIVE_SEGMENT",
            segment_id,
            version.source_version_id,
            len(capture),
            capture_sha256,
            "PCAP",
        )
        lookup = repository.get_structural_index(binding)
        assert lookup.availability is IndexAvailability.READY
        assert lookup.snapshot is not None and lookup.snapshot.binding == binding
        assert len(lookup.snapshot.interfaces) == 1
        assert len(lookup.snapshot.packets) == 1
        task = repository.get_live_segment_index_task(segment_id)
        assert task is not None and task.status == "COMPLETED" and task.attempt == 2
        with repository.connection.cursor() as cursor:
            cursor.execute(
                "SELECT o.build_id,g.state,g.source_kind,g.source_id "
                "FROM pcap_offset_index_owners o JOIN pcap_offset_index_generations g "
                "ON g.build_id=o.build_id WHERE o.source_kind='LIVE_SEGMENT' AND o.source_id=%s",
                (segment_id,),
            )
            owner = cursor.fetchone()
        repository.connection.commit()
        assert owner is not None and owner[1:] == ("READY", "LIVE_SEGMENT", segment_id)

        assert repository.delete_job(job_id)
        created = False
        assert repository.get_job_summary(job_id) is None
        assert repository.get_sensor_pcap(segment_id) is None
        assert repository.get_live_segment_index_task(segment_id) is None
        assert repository.get_live_capture_source_version(segment_id) is None
        assert repository.get_structural_index(binding).availability is IndexAvailability.MISSING
        with repository.connection.cursor() as cursor:
            cursor.execute(
                "SELECT "
                "(SELECT COUNT(*) FROM pcap_offset_index_jobs "
                "WHERE source_kind='LIVE_SEGMENT' AND source_id=%s),"
                "(SELECT COUNT(*) FROM pcap_capture_source_versions "
                "WHERE source_kind='LIVE_SEGMENT' AND source_id=%s),"
                "(SELECT COUNT(*) FROM pcap_offset_index_owners "
                "WHERE source_kind='LIVE_SEGMENT' AND source_id=%s),"
                "(SELECT COUNT(*) FROM pcap_offset_index_generations "
                "WHERE source_kind='LIVE_SEGMENT' AND source_id=%s)",
                (segment_id, segment_id, segment_id, segment_id),
            )
            assert cursor.fetchone() == (0, 0, 0, 0)
        repository.connection.commit()
        with pytest.raises(S3Error):
            blob.get(object_key)
    finally:
        if created:
            repository.delete_job(job_id)
        repository.close()


@_postgres_minio_integration
def test_real_stage11_postgres_minio_posting_lifecycle_is_fenced_and_cascading() -> None:
    """Opt-in only: migration twice, upload/LIVE posting, reclaim, readback, and cascade."""
    suffix = uuid.uuid4().hex
    upload_id = f"stage11-upload-{suffix}"
    live_job_id = f"stage11-live-job-{suffix}"
    sensor_id = f"stage11-live-sensor-{suffix}"
    segment_id = f"stage11-live-segment-{suffix}"
    capture = _stage9_capture()
    digest = hashlib.sha256(capture).hexdigest()
    blob = MinioBlobStore(
        os.environ["C2HUNTER_S3_ENDPOINT"],
        os.environ["C2HUNTER_S3_ACCESS_KEY"],
        os.environ["C2HUNTER_S3_SECRET_KEY"],
        os.getenv("C2HUNTER_S3_BUCKET", "c2hunter"),
    )
    assert blob.ready()
    # Each facade runs the additive schema migration, proving a second application is safe.
    first = PostgresRepository(os.environ["C2HUNTER_DATABASE_URL"], blob)
    second = PostgresRepository(os.environ["C2HUNTER_DATABASE_URL"], blob)
    created_upload = False
    created_live = False
    build_ids: list[str] = []
    object_keys: list[str] = []

    def build_posting(
        repository: PostgresRepository, source: Any, parent: Any, stream: Any, name: str
    ):
        with stream:
            return build_source_posting_index(
                stream,
                source_version=source,
                parent=parent,
                internal_networks=["10.0.0.0/8"],
                build_id=name,
            )

    def publish_posting(
        repository: PostgresRepository, source: Any, parent: Any, posting: Any
    ) -> Any:
        assert repository.request_posting_index(source, parent) is not None
        assert repository.admit_posting_index(
            source.source_kind, source.source_id, capacity=8, max_attempts=3
        ).value in {"QUEUED", "COALESCED"}
        claim = repository.claim_posting_index(lease_seconds=120)
        assert claim is not None and claim.lease_token
        repository.begin_posting_index(
            posting, attempt=claim.attempt, lease_token=claim.lease_token
        )
        repository.stage_posting_index_chunks(
            posting.build_id,
            posting.generation.chunks,
            source_kind=source.source_kind,
            source_id=source.source_id,
            attempt=claim.attempt,
            lease_token=claim.lease_token,
        )
        assert repository.publish_posting_index(
            posting.build_id,
            source_version=source,
            parent=parent,
            attempt=claim.attempt,
            lease_token=claim.lease_token,
        )
        return claim

    try:
        with first.connection.cursor() as cursor:
            cursor.execute(
                "SELECT COUNT(*) FROM pg_constraint WHERE conrelid="
                "'pcap_posting_index_jobs'::regclass AND "
                "conname='pcap_posting_index_jobs_intent_parent_fkey'"
            )
            assert cursor.fetchone() == (1,)
        first.connection.commit()

        stored, was_created = first.create_job(
            {
                "id": upload_id,
                "idempotency_key": f"stage11-upload-{suffix}",
                "status": "COMPLETED",
                "mode": "PCAP_UPLOAD",
                "sensor_ids": ["uploaded"],
                "source": {
                    "packet_bytes_retained": True,
                    "size_bytes": len(capture),
                    "sha256": digest,
                    "packet_count": 1,
                    "capture_format": "PCAP",
                },
            }
        )
        assert was_created and stored["id"] == upload_id
        created_upload = True
        first.save_job_capture(upload_id, capture)
        assert build_offline_upload_index(
            first, upload_id, max_packets=10, max_interfaces=4, batch_size=2
        )
        upload_source = first.get_capture_source_version(upload_id)
        assert upload_source is not None
        upload_object_key = upload_source.object_key
        assert upload_object_key.startswith(f"captures/{upload_id}/")
        assert upload_object_key.endswith(".pcap")
        assert blob.get(upload_object_key) == capture
        object_keys.append(upload_object_key)
        upload_binding = SourceIndexBinding(
            upload_source.source_kind,
            upload_source.source_id,
            upload_source.source_version_id,
            upload_source.source_size_bytes,
            upload_source.source_sha256,
            "PCAP",
        )
        upload_parent_lookup = first.get_structural_index(upload_binding)
        assert upload_parent_lookup.snapshot is not None
        upload_parent = upload_parent_lookup.snapshot
        upload_stream = first.open_job_capture(upload_id)
        assert upload_stream is not None
        upload_posting = build_posting(
            first, upload_source, upload_parent, upload_stream, f"stage11-upload-posting-{suffix}"
        )
        build_ids.append(upload_posting.build_id)

        # Abandon attempt one, recover through the second facade, and publish attempt two.
        assert first.request_posting_index(upload_source, upload_parent) is not None
        with first.connection.cursor() as cursor:
            cursor.execute("SAVEPOINT stage11_composite_fk_mismatch")
            with pytest.raises(ForeignKeyViolation) as rejected:
                now = datetime.now(UTC)
                cursor.execute(
                    "INSERT INTO pcap_posting_index_jobs("
                    "source_kind,source_id,parent_structural_build_id,status,attempt,max_attempts,"
                    "next_attempt_at,queued_at,updated_at) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (
                        upload_source.source_kind,
                        upload_source.source_id,
                        f"{upload_parent.build_id}-mismatch",
                        "QUEUED",
                        0,
                        3,
                        now,
                        now,
                        now,
                    ),
                )
            assert rejected.value.sqlstate == "23503"
            cursor.execute("ROLLBACK TO SAVEPOINT stage11_composite_fk_mismatch")
            cursor.execute("RELEASE SAVEPOINT stage11_composite_fk_mismatch")
        first.connection.commit()
        assert (
            first.admit_posting_index(
                upload_source.source_kind, upload_source.source_id, capacity=8, max_attempts=3
            ).value
            == "QUEUED"
        )
        abandoned = first.claim_posting_index(lease_seconds=120)
        assert abandoned is not None and abandoned.lease_token
        with first.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE pcap_posting_index_jobs SET lease_expires_at=clock_timestamp()-"
                "make_interval(secs=>1) WHERE source_kind=%s AND source_id=%s",
                (upload_source.source_kind, upload_source.source_id),
            )
        first.connection.commit()
        assert second.recover_posting_indexes() == 1
        winner = second.claim_posting_index(lease_seconds=120)
        assert winner is not None and winner.attempt == 2 and winner.lease_token
        winner_lease_token = winner.lease_token
        assert winner_lease_token is not None
        assert winner_lease_token != abandoned.lease_token
        second.begin_posting_index(
            upload_posting, attempt=winner.attempt, lease_token=winner_lease_token
        )
        second.stage_posting_index_chunks(
            upload_posting.build_id,
            upload_posting.generation.chunks,
            source_kind=upload_source.source_kind,
            source_id=upload_source.source_id,
            attempt=winner.attempt,
            lease_token=winner_lease_token,
        )
        assert second.publish_posting_index(
            upload_posting.build_id,
            source_version=upload_source,
            parent=upload_parent,
            attempt=winner.attempt,
            lease_token=winner_lease_token,
        )
        upload_lookup = first.get_posting_index(upload_source, upload_parent)
        assert upload_lookup.availability is PostingIndexAvailability.READY
        assert upload_lookup.snapshot is not None

        first.upsert_sensor({"sensor_id": sensor_id, "name": "stage11-live"})
        live_job, was_created = first.create_job(
            {
                "id": live_job_id,
                "idempotency_key": f"stage11-live-{suffix}",
                "status": "CAPTURING",
                "mode": "LIVE",
                "sensor_ids": [sensor_id],
                "capture": {"store_pcap": True},
            }
        )
        assert was_created
        created_live = True
        marker = datetime.now(UTC).isoformat()
        live_segment, status = first.save_sensor_pcap_limited(
            {
                "id": segment_id,
                "sensor_id": sensor_id,
                "analysis_job_id": live_job_id,
                "filename": f"{segment_id}.pcap",
                "size_bytes": len(capture),
                "sha256": digest,
                "uploaded_at": marker,
                "index_requested_at": marker,
            },
            capture,
            None,
            require_open_job=True,
        )
        assert status == "OK" and live_segment is not None
        live_object_key = str(live_segment["object_key"])
        assert live_object_key.startswith(f"sensor-pcaps/{sensor_id}/{segment_id}/")
        assert live_object_key.endswith(".pcap")
        assert blob.get(live_object_key) == capture
        object_keys.append(live_object_key)
        assert (
            first.admit_live_segment_index(segment_id, capacity=8, max_attempts=3).value == "QUEUED"
        )
        structural_claim = first.claim_live_segment_index(now=datetime.now(UTC), lease_seconds=120)
        assert structural_claim is not None and structural_claim.lease_token
        assert build_live_segment_index(
            first,
            segment_id,
            max_packets=10,
            max_interfaces=4,
            batch_size=2,
            attempt=structural_claim.attempt,
            lease_token=structural_claim.lease_token,
        )
        live_source = first.get_live_capture_source_version(segment_id)
        assert live_source is not None
        assert live_source.object_key == live_object_key
        live_binding = SourceIndexBinding(
            live_source.source_kind,
            live_source.source_id,
            live_source.source_version_id,
            live_source.source_size_bytes,
            live_source.source_sha256,
            "PCAP",
        )
        live_parent_lookup = first.get_structural_index(live_binding)
        assert live_parent_lookup.snapshot is not None
        live_parent = live_parent_lookup.snapshot
        first.save_job_metadata({**live_job, "status": "COMPLETED"})
        live_opened = first.open_sensor_pcap(segment_id)
        assert live_opened is not None
        _version, live_stream = live_opened
        live_posting = build_posting(
            first, live_source, live_parent, live_stream, f"stage11-live-posting-{suffix}"
        )
        build_ids.append(live_posting.build_id)
        publish_posting(first, live_source, live_parent, live_posting)
        live_lookup = second.get_posting_index(live_source, live_parent)
        assert live_lookup.availability is PostingIndexAvailability.READY
        assert live_lookup.snapshot is not None

        failed_deletes = set(object_keys)

        def fail_first_delete(object_key: str) -> None:
            if object_key in failed_deletes:
                failed_deletes.remove(object_key)
                raise RuntimeError(f"forced first cleanup attempt for {object_key}")
            blob.delete(object_key)

        cleanup_blob = cast(MinioBlobStore, SimpleNamespace(delete=fail_first_delete))
        first.blob_store = cleanup_blob
        second.blob_store = cleanup_blob

        with second.connection.cursor() as cursor:
            cursor.execute("SET LOCAL lock_timeout TO '5s'")
            cursor.execute("SET LOCAL statement_timeout TO '10s'")
            cursor.execute("SELECT pg_backend_pid()")
            second_backend_pid = int(cursor.fetchone()[0])
        publication_started = threading.Event()

        def publish_while_deleting() -> bool:
            publication_started.set()
            return second.publish_posting_index(
                upload_posting.build_id,
                source_version=upload_source,
                parent=upload_parent,
                attempt=winner.attempt,
                lease_token=winner_lease_token,
            )

        executor = ThreadPoolExecutor(max_workers=1)
        publication = None
        lock_sources = first._lock_posting_lifecycle_for_sources

        def publish_after_lock(cursor: Any, kind: str, ids: list[str]) -> None:
            nonlocal publication
            assert kind == "PCAP_UPLOAD" and ids == [upload_id] and publication is None
            lock_sources(cursor, kind, ids)
            publication = executor.submit(publish_while_deleting)
            assert publication_started.wait(timeout=5)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                cursor.execute(
                    "SELECT pg_backend_pid() = ANY(pg_blocking_pids(%s))", (second_backend_pid,)
                )
                if cursor.fetchone() == (True,):
                    return
                time.sleep(0.02)
            pytest.fail("publication never blocked behind the deleting transaction")

        try:
            # Deletion must start idle and acquire its own real source locks.
            with pytest.MonkeyPatch.context() as patch:
                owner = _deletion_owner(first, patch)
                patch.setattr(owner, "_lock_posting_lifecycle_for_sources", publish_after_lock)
                assert first.delete_retained_source(upload_id)
            created_upload = False
            assert publication is not None
            assert publication.result(timeout=10) is False
        finally:
            _release_and_drain_publication_probe(
                release=first.connection.rollback,
                interrupt=second.connection.cancel,
                publication=publication,
                executor=executor,
                result_timeout=12,
            )

        assert second.delete_job(live_job_id)
        created_live = False
        with first.connection.cursor() as cursor:
            cursor.execute(
                "SELECT COUNT(*) FROM controller_objects WHERE kind='pcap_export_cleanup' "
                "AND data->>'object_key'=ANY(%s)",
                (object_keys,),
            )
            assert cursor.fetchone() == (2,)
        first.connection.commit()

        acknowledged = first.cleanup_pcap_export_orphans(
            now=datetime.now(UTC), max_age_seconds=0, limit=100
        )
        assert set(object_keys).issubset(acknowledged)
        source_predicate = (
            "((source_kind=%s AND source_id=%s) OR (source_kind=%s AND source_id=%s))"
        )
        source_params = (
            upload_source.source_kind,
            upload_source.source_id,
            live_source.source_kind,
            live_source.source_id,
        )
        with first.connection.cursor() as cursor:
            cursor.execute(
                "SELECT "
                f"(SELECT COUNT(*) FROM pcap_posting_index_intents WHERE {source_predicate}),"
                f"(SELECT COUNT(*) FROM pcap_posting_index_jobs WHERE {source_predicate}),"
                f"(SELECT COUNT(*) FROM pcap_posting_index_generations WHERE {source_predicate}),"
                f"(SELECT COUNT(*) FROM pcap_posting_index_owners WHERE {source_predicate}),"
                "(SELECT COUNT(*) FROM pcap_posting_index_chunks WHERE build_id=ANY(%s)),"
                f"(SELECT COUNT(*) FROM pcap_capture_source_versions WHERE {source_predicate}),"
                "(SELECT COUNT(*) FROM controller_objects WHERE "
                "(kind='job' AND id=ANY(%s)) OR (kind='sensor_pcap' AND id=%s)),"
                "(SELECT COUNT(*) FROM controller_objects WHERE kind='pcap_export_cleanup' "
                "AND data->>'object_key'=ANY(%s))",
                (
                    *source_params,
                    *source_params,
                    *source_params,
                    *source_params,
                    build_ids,
                    *source_params,
                    [upload_id, live_job_id],
                    segment_id,
                    object_keys,
                ),
            )
            assert cursor.fetchone() == (0, 0, 0, 0, 0, 0, 0, 0)
        first.connection.commit()
        assert failed_deletes == set()
        for object_key in object_keys:
            _assert_minio_object_missing(blob, object_key)
    finally:
        if created_upload:
            first.delete_retained_source(upload_id)
        if created_live:
            first.delete_job(live_job_id)
        second.close()
        first.close()


@_postgres_minio_integration
def test_real_stage12_postgres_minio_immutable_upload_and_live_exact_ranges() -> None:
    """Opt-in only: exact immutable range identity and typed failure distinctions."""
    suffix = uuid.uuid4().hex
    upload_id = f"stage12-range-upload-{suffix}"
    sensor_id = f"stage12-range-sensor-{suffix}"
    live_job_id = f"stage12-range-live-job-{suffix}"
    segment_id = f"stage12-range-segment-{suffix}"
    capture = _stage9_capture()
    digest = hashlib.sha256(capture).hexdigest()
    blob = MinioBlobStore(
        os.environ["C2HUNTER_S3_ENDPOINT"],
        os.environ["C2HUNTER_S3_ACCESS_KEY"],
        os.environ["C2HUNTER_S3_SECRET_KEY"],
        os.getenv("C2HUNTER_S3_BUCKET", "c2hunter"),
    )
    assert blob.ready()
    repository = PostgresRepository(os.environ["C2HUNTER_DATABASE_URL"], blob)
    upload_created = False
    live_created = False
    try:
        _stored, upload_created = repository.create_job(
            {
                "id": upload_id,
                "idempotency_key": upload_id,
                "status": "COMPLETED",
                "mode": "PCAP_UPLOAD",
                "sensor_ids": ["uploaded"],
                "source": {
                    "packet_bytes_retained": True,
                    "size_bytes": len(capture),
                    "sha256": digest,
                    "packet_count": 1,
                    "capture_format": "PCAP",
                },
            }
        )
        assert upload_created
        repository.save_job_capture(upload_id, capture)
        upload = repository.get_capture_source_version(upload_id)
        assert upload is not None
        assert upload.object_key.startswith(f"captures/{upload_id}/")
        assert upload.object_key.endswith(".pcap")
        assert upload.object_key != f"captures/{upload_id}.pcap"

        repository.upsert_sensor({"sensor_id": sensor_id, "name": "stage12-range"})
        _stored, live_created = repository.create_job(
            {
                "id": live_job_id,
                "idempotency_key": live_job_id,
                "status": "CAPTURING",
                "mode": "LIVE",
                "sensor_ids": [sensor_id],
                "capture": {"store_pcap": True},
            }
        )
        assert live_created
        segment, status = repository.save_sensor_pcap_limited(
            {
                "id": segment_id,
                "sensor_id": sensor_id,
                "analysis_job_id": live_job_id,
                "filename": f"{segment_id}.pcap",
                "size_bytes": len(capture),
                "sha256": digest,
                "uploaded_at": datetime.now(UTC).isoformat(),
            },
            capture,
            None,
            require_open_job=True,
        )
        assert status == "OK" and segment is not None
        # The source version becomes authoritative only at structural publication.
        assert repository.get_live_capture_source_version(segment_id) is None
        admission = repository.admit_live_segment_index(segment_id, capacity=1, max_attempts=3)
        assert admission.value == "QUEUED"
        claim = repository.claim_live_segment_index(lease_seconds=120)
        assert claim and claim.spec.source_id == segment_id and claim.lease_token
        assert build_live_segment_index(
            repository,
            segment_id,
            max_packets=10,
            max_interfaces=4,
            batch_size=2,
            attempt=claim.attempt,
            lease_token=claim.lease_token,
        )
        live = repository.get_live_capture_source_version(segment_id)
        assert live is not None
        assert live.object_key.startswith(f"sensor-pcaps/{sensor_id}/{segment_id}/")
        assert live.object_key.endswith(".pcap")
        assert live.object_key != f"sensor-pcaps/{sensor_id}/{segment_id}.pcap"

        for source in (upload, live):
            assert repository.read_capture_range(source, CaptureByteRange(0, 2)) == capture[:2]
            middle = len(capture) // 2
            assert (
                repository.read_capture_range(source, CaptureByteRange(middle, 3))
                == capture[middle : middle + 3]
            )
            assert (
                repository.read_capture_range(source, CaptureByteRange(len(capture) - 1, 1))
                == capture[-1:]
            )

        # Same immutable bytes still publish under a fresh generation key/version.
        repository.save_job_capture(upload_id, capture)
        replacement = repository.get_capture_source_version(upload_id)
        assert replacement is not None
        assert replacement.object_key != upload.object_key
        with pytest.raises(CaptureRangeVersionDrift):
            repository.read_capture_range(upload, CaptureByteRange(0, 1))

        real_blob = repository.blob_store
        repository.blob_store = cast(
            MinioBlobStore,
            SimpleNamespace(read_range=lambda *_args, **_kwargs: b""),
        )
        with pytest.raises(CaptureRangeShortRead):
            repository.read_capture_range(replacement, CaptureByteRange(0, 1))

        def unavailable(*_args: Any, **_kwargs: Any) -> bytes:
            raise CaptureRangeUnavailable("injected provider outage")

        repository.blob_store = cast(MinioBlobStore, SimpleNamespace(read_range=unavailable))
        with pytest.raises(CaptureRangeUnavailable, match="injected provider outage"):
            repository.read_capture_range(replacement, CaptureByteRange(0, 1))
        repository.blob_store = real_blob

        blob.delete(live.object_key)
        with pytest.raises(CaptureRangeMissing):
            repository.read_capture_range(live, CaptureByteRange(0, 1))
        assert repository.delete_job(live_job_id)
        live_created = False
        with pytest.raises(CaptureRangeMissing):
            repository.read_capture_range(live, CaptureByteRange(0, 1))
    finally:
        repository.blob_store = blob
        if upload_created:
            repository.delete_retained_source(upload_id)
        if live_created:
            repository.delete_job(live_job_id)
        repository.close()


@pytest.fixture
def live_export() -> Iterator[tuple[PostgresRepository, MinioBlobStore, Any, str, str, str]]:
    suffix = uuid.uuid4().hex
    blob = MinioBlobStore(
        os.environ["C2HUNTER_S3_ENDPOINT"],
        os.environ["C2HUNTER_S3_ACCESS_KEY"],
        os.environ["C2HUNTER_S3_SECRET_KEY"],
        os.getenv("C2HUNTER_S3_BUCKET", "c2hunter"),
    )
    repo = PostgresRepository(os.environ["C2HUNTER_DATABASE_URL"], blob)
    job_id = f"live-{suffix}"
    created = False
    try:
        _, created = repo.create_job(
            {"id": job_id, "idempotency_key": job_id, "mode": "LIVE", "status": "COMPLETED"}
        )
        assert created
        metadata = repo.save_export({"job_id": job_id, "id": suffix}, _stage12_capture())
        assert metadata and blob.get(metadata["object_key"]) == _stage12_capture()
        with psycopg.connect(repo.database_url, autocommit=True) as control:
            yield repo, blob, control, job_id, suffix, metadata["object_key"]
    finally:
        repo.close()
        if created:
            try:
                repo.delete_job(job_id)
            finally:
                repo.close()


def _deletion_owner(repo: PostgresRepository, patch: pytest.MonkeyPatch) -> PostgresRepository:
    owner = repo.for_background_worker()
    patch.setattr(repo, "for_background_worker", lambda: owner)
    return owner


def _cleanup_rows(control: Any, key: str) -> list[tuple[str, str | None]]:
    return control.execute(
        "SELECT id,data->>'state' FROM controller_objects WHERE kind='pcap_export_cleanup' "
        "AND data->>'object_key'=%s",
        (key,),
    ).fetchall()


def _queued_live_segment(
    repo: PostgresRepository, job_id: str, segment_id: str, *, content: bytes | None = None
) -> str:
    sensor = f"sensor-{segment_id}"
    repo.upsert_sensor({"sensor_id": sensor, "name": "deletion-order"})
    job = repo.get_job_summary(job_id)
    assert job
    repo.save_job_metadata(
        dict(
            job, sensor_ids=[sensor], capture={"store_pcap": True}, internal_networks=["10.0.0.0/8"]
        )
    )
    if content is None:
        content = _stage9_capture()
    stored = repo.save_sensor_pcap(
        {
            "id": segment_id,
            "sensor_id": sensor,
            "analysis_job_id": job_id,
            "filename": f"{segment_id}.pcap",
            "size_bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "uploaded_at": datetime.now(UTC).isoformat(),
        },
        content,
    )
    admission = repo.admit_live_segment_index(segment_id, capacity=1, max_attempts=2)
    assert admission.value == "QUEUED"
    return str(stored["object_key"])


@_postgres_minio_integration
def test_live_delete_waits_for_index_task_before_locking_segment(
    live_export: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, blob, control, job_id, export_id, key = live_export
    segment_id = f"segment-{export_id}"
    segment_key = _queued_live_segment(repo, job_id, segment_id)
    owner = _deletion_owner(repo, monkeypatch)
    pid = owner.connection.info.backend_pid
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            with control.transaction():
                # Failure and recovery both own the task before updating its segment.
                assert control.execute(
                    "SELECT 1 FROM pcap_offset_index_jobs WHERE source_kind='LIVE_SEGMENT' "
                    "AND source_id=%s FOR UPDATE",
                    (segment_id,),
                ).fetchone()
                deleted = pool.submit(repo.delete_job, job_id)
                deadline = time.monotonic() + 5
                while not control.execute(
                    "SELECT pg_backend_pid() = ANY(pg_blocking_pids(%s))", (pid,)
                ).fetchone()[0]:
                    assert not deleted.done() and time.monotonic() < deadline
                    time.sleep(0.01)
                # Observe the opposite lock edge without causing a real deadlock.
                assert control.execute(
                    "SELECT 1 FROM controller_objects WHERE kind='sensor_pcap' "
                    "AND id=%s FOR UPDATE NOWAIT",
                    (segment_id,),
                ).fetchone()
                repo._mark_live_index_intent(control, segment_id, "PENDING")
            assert deleted.result(timeout=10)
        assert repo.get_live_segment_index_task(segment_id) is None
        for target in (segment_key, key):
            assert not _cleanup_rows(control, target)
            _assert_minio_object_missing(blob, target)
    finally:
        owner.close()
        control.execute(
            "DELETE FROM controller_objects WHERE kind='sensor' AND id=%s",
            (f"sensor-{segment_id}",),
        )


@_postgres_minio_integration
def test_live_export_refuses_shared_object_before_cleanup(live_export: Any) -> None:
    repo, blob, control, job_id, export_id, key = live_export
    other = f"other-{export_id}"
    control.execute(
        "INSERT INTO controller_objects(kind,id,data) VALUES ('export',%s,%s)",
        (other, psycopg.types.json.Jsonb({"id": other, "job_id": other, "object_key": key})),
    )
    try:
        before = _cleanup_rows(control, key)
        with pytest.raises(ExportQueueStorageError):
            repo.delete_job(job_id)
        assert repo.get_job_summary(job_id) and repo.get_export(export_id)
        assert repo.get_export(other) and blob.get(key) == _stage12_capture()
        assert _cleanup_rows(control, key) == before
    finally:
        control.execute("DELETE FROM controller_objects WHERE kind='export' AND id=%s", (other,))
    assert repo.delete_job(job_id)
    _assert_minio_object_missing(blob, key)


def _restart_export_worker(repo: PostgresRepository, blob: MinioBlobStore) -> None:
    repo.close()
    restarted = PostgresRepository(repo.database_url, blob)
    try:
        create_pcap_export_worker(restarted, Settings(environment="test")).run_once()
    finally:
        restarted.close()


@_postgres_minio_integration
def test_live_deletion_survives_late_rollback_on_shared_session(
    live_export: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, blob, control, job_id, export_id, key = live_export
    shared = repo.connection
    audit = PostgresRepository._audit
    fired = []

    def interfere(owner: PostgresRepository, *args: Any) -> None:
        audit(owner, *args)
        if args[:2] == ("job-delete", job_id):
            # A prior publisher already captured this connection before releasing its lock.
            with ThreadPoolExecutor(max_workers=1) as pool:
                pool.submit(shared.rollback).result(timeout=5)
            fired.append(True)

    monkeypatch.setattr(PostgresRepository, "_audit", interfere)
    assert repo.delete_job(job_id)
    assert fired == [True]
    assert not control.execute(
        "SELECT kind FROM controller_objects WHERE id=ANY(%s)", ([job_id, export_id],)
    ).fetchall()
    assert control.execute(
        "SELECT count(*) FROM audit_events WHERE kind='job-delete' AND object_id=%s", (job_id,)
    ).fetchone() == (1,)
    _assert_minio_object_missing(blob, key)
    assert not _cleanup_rows(control, key)


@_postgres_minio_integration
def test_lost_delete_reply_during_other_export_upload(
    live_export: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, blob, control, job_id, _, key = live_export
    other = f"other-{uuid.uuid4().hex}"
    _, created = repo.create_job(
        {"id": other, "idempotency_key": other, "mode": "LIVE", "status": "COMPLETED"}
    )
    assert created
    shared = repo.connection
    upload = blob.put_stream
    commit = psycopg.Connection.commit
    fired = []

    def lose_reply(connection: Any) -> None:
        commit(connection)
        if not fired and not connection.autocommit:
            fired.append(True)
            raise psycopg.OperationalError("lost deletion commit reply")

    def overlap(*args: Any, **kwargs: Any) -> Any:
        result = upload(*args, **kwargs)
        with monkeypatch.context() as patch:
            patch.setattr(psycopg.Connection, "commit", lose_reply)
            assert repo.delete_job(job_id)
        return result

    try:
        with monkeypatch.context() as patch:
            patch.setattr(blob, "put_stream", overlap)
            stored = repo.save_export({"id": other, "job_id": other}, _stage9_capture())
        assert fired == [True] and not shared.closed and repo.connection is shared
        assert stored and blob.get(stored["object_key"]) == _stage9_capture()
        assert control.execute(
            "SELECT data->>'object_key' FROM controller_objects WHERE kind='export' AND id=%s",
            (other,),
        ).fetchone() == (stored["object_key"],)
        assert shared.info.transaction_status == psycopg.pq.TransactionStatus.IDLE
        assert _cleanup_rows(control, key)[0][1] == "READY"
        _restart_export_worker(repo, blob)
        _assert_minio_object_missing(blob, key)
        assert blob.get(stored["object_key"]) == _stage9_capture()
    finally:
        repo.close()
        repo.delete_job(other)


@_postgres_minio_integration
@pytest.mark.parametrize("committed", [True, False])
def test_live_export_uncertain_commit_requires_exact_receipt(
    live_export: Any, monkeypatch: pytest.MonkeyPatch, committed: bool
) -> None:
    repo, blob, control, job_id, export_id, key = live_export
    before = _cleanup_rows(control, key)
    # A previous deletion of the same ID is not evidence for this transaction.
    control.execute(
        "INSERT INTO audit_events(kind,object_id,occurred_at,data) "
        "VALUES('job-delete',%s,now(),'{\"deletion_id\":\"prior\"}')",
        (job_id,),
    )
    shared = repo.connection
    calls: list[str] = []

    def lose_reply() -> None:
        calls.append("commit")
        if committed:
            commit()
        raise psycopg.OperationalError("simulated lost reply")

    with monkeypatch.context() as patch:
        connection = _deletion_owner(repo, patch).connection
        commit = connection.commit
        patch.setattr(connection, "commit", lose_reply)
        patch.setattr(blob, "delete", lambda key: calls.append("delete"))
        if committed:
            assert repo.delete_job(job_id)
        else:
            with pytest.raises(ExportQueueStorageError):
                repo.delete_job(job_id)
    assert calls == ["commit"] and connection.closed
    assert not shared.closed and repo.connection is shared
    assert blob.get(key) == _stage12_capture()
    if committed:
        assert not repo.get_job_summary(job_id)
        assert _cleanup_rows(control, key) == [(before[0][0], "READY")]
        _restart_export_worker(repo, blob)
        assert not _cleanup_rows(control, key)
        _assert_minio_object_missing(blob, key)
    else:
        assert repo.get_job_summary(job_id) and repo.get_export(export_id)
        assert _cleanup_rows(control, key) == before


def _inventory(blob: MinioBlobStore) -> dict[str, tuple[Any, ...]]:
    return {
        obj.object_name: (obj.size, obj.etag, obj.last_modified)
        for obj in blob.client.list_objects(blob.bucket, recursive=True)
    }


@pytest.fixture
def surviving_exports(live_export: Any) -> Iterator[Callable[[], None]]:
    repo, blob, control, parent, suffix, target = live_export
    copies = []
    with ExitStack() as stack:
        for mode in ("REANALYSIS", "LIVE"):
            job_id = f"{mode}-{suffix}"
            source = parent if mode == "REANALYSIS" else job_id
            job = {"id": job_id, "idempotency_key": job_id, "mode": mode, "status": "COMPLETED"}
            if mode == "REANALYSIS":
                job["parent_job_id"] = parent
            _, created = repo.create_job(job)
            assert created
            stack.callback(repo.delete_job, job_id)
            body = _stage12_capture(packet_count=len(copies) + 1)
            export_id = f"copy-{job_id}"
            saved = repo.save_export(
                {"job_id": job_id, "id": export_id, "source_job_id": source}, body
            )
            assert saved and saved["source_job_id"] == source
            key = saved["object_key"]
            copies.append(
                (export_id, repo.get_export(export_id), key, body, _cleanup_rows(control, key))
            )
        before = _inventory(blob)
        assert target in before and all(row[2] in before for row in copies)
        del before[target]

        def verify() -> None:
            assert _inventory(blob) == before
            for export_id, original, key, body, cleanup in copies:
                assert original and repo.get_export(export_id) == original
                assert blob.get(key) == body
                assert _cleanup_rows(control, key) == cleanup

        yield verify


@_postgres_minio_integration
@pytest.mark.parametrize("fault", ["before_io", "provider", "ack"])
def test_live_export_restart_recovers_one_exact_cleanup(
    live_export: Any,
    surviving_exports: Callable[[], None],
    monkeypatch: pytest.MonkeyPatch,
    fault: str,
) -> None:
    repo, blob, control, job_id, export_id, key = live_export
    # This duplicate sorts first but does not own the original STAGED intent.
    alias = f"!alias-{export_id}"
    control.execute(
        "INSERT INTO controller_objects(kind,id,data) VALUES ('export',%s,%s)",
        (alias, psycopg.types.json.Jsonb({"id": alias, "job_id": job_id, "object_key": key})),
    )
    [(owner, state)] = _cleanup_rows(control, key)
    assert state == "STAGED"
    observations = []
    delete = blob.delete

    def observe_delete(target: str) -> None:
        visible = control.execute(
            "SELECT kind FROM controller_objects WHERE id=ANY(%s) ORDER BY kind",
            ([job_id, alias, export_id],),
        ).fetchall()
        audit = control.execute(
            "SELECT count(*) FROM audit_events WHERE kind='job-delete' AND object_id=%s",
            (job_id,),
        ).fetchone()
        observations.append((target, visible, audit, _cleanup_rows(control, target)))
        if fault == "provider":
            raise OSError("injected MinIO outage")
        delete(target)

    def commit_unless_ack() -> None:
        if observations:
            raise psycopg.OperationalError("injected ACK failure")
        commit()

    def stop_after_commit(_cleanup: Any) -> None:
        raise InterruptedError("stopped after commit")

    with monkeypatch.context() as patch:
        session = _deletion_owner(repo, patch)
        patch.setattr(blob, "delete", observe_delete)
        if fault == "before_io":
            patch.setattr(session, "_cleanup_deleted_job", stop_after_commit)
            with pytest.raises(InterruptedError, match="stopped after commit"):
                repo.delete_job(job_id)
            assert not observations
        else:
            if fault == "ack":
                commit = session.connection.commit
                patch.setattr(session.connection, "commit", commit_unless_ack)
            assert repo.delete_job(job_id)
            assert observations == [(key, [], (1,), [(owner, "DELETING")])]
    assert repo.get_job_summary(job_id) is None and repo.get_export_metadata(export_id) is None
    state = "READY" if fault == "before_io" else "DELETING"
    assert _cleanup_rows(control, key) == [(owner, state)]
    if fault == "ack":
        _assert_minio_object_missing(blob, key)
    else:
        assert blob.get(key) == _stage12_capture()
    _restart_export_worker(repo, blob)
    _assert_minio_object_missing(blob, key)
    assert not _cleanup_rows(control, key)
    assert not repo.delete_job(job_id)
    surviving_exports()


@_postgres_minio_integration
def test_running_export_worker_drains_deletion_accepted_after_startup(
    live_export: Any, surviving_exports: Callable[[], None], monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, blob, control, job_id, _, key = live_export
    stopped = threading.Event()
    elapsed = 0

    def idle(_timeout: float) -> bool:
        nonlocal elapsed
        if elapsed:
            stopped.set()
            return True
        assert blob.get(key) == _stage12_capture()
        with monkeypatch.context() as patch:
            patch.setattr(_deletion_owner(repo, patch), "_cleanup_deleted_job", lambda _: None)
            assert repo.delete_job(job_id)
        assert _cleanup_rows(control, key)[0][1] == "READY"
        elapsed = 30
        return False

    background = repo.for_background_worker()
    try:
        worker = create_pcap_export_worker(background, Settings(environment="test"))
        monkeypatch.setattr(worker, "monotonic_clock", lambda: elapsed)
        monkeypatch.setattr(stopped, "wait", idle)
        worker.run(stopped)
        assert elapsed == 30 and not _cleanup_rows(control, key)
        _assert_minio_object_missing(blob, key)
        surviving_exports()
    finally:
        background.close()


@_postgres_minio_integration
def test_live_export_audit_failure_rolls_back_cleanup(
    live_export: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, blob, control, job_id, export_id, key = live_export
    before = _cleanup_rows(control, key)
    deleted: list[str] = []

    def abort(*args: Any) -> None:
        audit(*args)
        owner.connection.execute("SELECT 1/0")

    with monkeypatch.context() as patch:
        owner = _deletion_owner(repo, patch)
        audit = owner._audit
        patch.setattr(blob, "delete", deleted.append)
        patch.setattr(owner, "_audit", abort)
        with pytest.raises(psycopg.errors.DivisionByZero):
            repo.delete_job(job_id)
    assert not deleted and _cleanup_rows(control, key) == before
    receipt = control.execute(
        "SELECT 1 FROM audit_events WHERE kind='job-delete' AND object_id=%s", (job_id,)
    ).fetchone()
    assert receipt is None
    assert repo.get_job_summary(job_id) and repo.get_export(export_id)
    assert blob.get(key) == _stage12_capture()
    assert repo.delete_job(job_id)
    _assert_minio_object_missing(blob, key)


@_postgres_minio_integration
@pytest.mark.parametrize("change", ["owner", "held", "different_key"])
def test_inline_cleanup_rechecks_obligation_after_commit(
    live_export: Any, monkeypatch: pytest.MonkeyPatch, change: str, caplog: pytest.LogCaptureFixture
) -> None:
    repo, blob, control, job_id, export_id, key = live_export
    [(cleanup_id, _)] = _cleanup_rows(control, key)
    owner = _deletion_owner(repo, monkeypatch)
    cleanup = owner._cleanup_deleted_job
    observed = []

    def intervene(items: list[tuple[str, str]]) -> None:
        observed.append(_cleanup_rows(control, key))
        if change == "owner":
            control.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES ('export',%s,%s)",
                (export_id, psycopg.types.json.Jsonb({"id": export_id, "object_key": key})),
            )
        else:
            update = {"state": "HELD"} if change == "held" else {"object_key": key + ".new"}
            control.execute(
                "UPDATE controller_objects SET data=data || %s::jsonb "
                "WHERE kind='pcap_export_cleanup' AND id=%s",
                (psycopg.types.json.Jsonb(update), cleanup_id),
            )
        cleanup(items)

    monkeypatch.setattr(owner, "_cleanup_deleted_job", intervene)
    try:
        if change == "different_key":
            blob.put(key + ".new", _stage9_capture())
        assert repo.delete_job(job_id)
        assert observed == [[(cleanup_id, "READY")]]
        reason = {
            "owner": "shared reference",
            "held": "reservation held",
            "different_key": "invalid key binding",
        }[change]
        assert f"PCAP cleanup held for {cleanup_id}: {reason}" in caplog.text
        assert blob.get(key) == _stage12_capture()
        expected = key + ".new" if change == "different_key" else key
        assert _cleanup_rows(control, expected) == [
            (cleanup_id, "HELD" if change == "held" else "READY")
        ]
        before = _inventory(blob)
        caplog.clear()
        _restart_export_worker(repo, blob)
        assert f"PCAP cleanup held for {cleanup_id}: {reason}" in caplog.text
        assert _inventory(blob) == before
        assert _cleanup_rows(control, expected) == [
            (cleanup_id, "HELD" if change == "held" else "READY")
        ]
        if change == "different_key":
            assert blob.get(expected) == _stage9_capture()
    finally:
        control.execute(
            "DELETE FROM controller_objects WHERE kind='export' AND id=%s", (export_id,)
        )
        control.execute(
            "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s",
            (cleanup_id,),
        )
        blob.delete(key)
        if change == "different_key":
            blob.delete(key + ".new")


@_postgres_minio_integration
@pytest.mark.parametrize("payload_owner", ["another-export", None, 42])
def test_live_export_refuses_conflicting_staged_owner(
    live_export: Any, payload_owner: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, blob, control, job_id, export_id, key = live_export
    [(owner, state)] = _cleanup_rows(control, key)
    assert state == "STAGED"
    change = (
        "UPDATE controller_objects SET data=data || %s::jsonb "
        "WHERE kind='pcap_export_cleanup' AND id=%s RETURNING data"
    )
    before = control.execute(
        change, (psycopg.types.json.Jsonb({"export_id": payload_owner}), owner)
    ).fetchone()
    deleted = []
    try:
        with monkeypatch.context() as patch:
            patch.setattr(blob, "delete", deleted.append)
            with pytest.raises(ExportQueueStorageError):
                repo.delete_job(job_id)
        assert not deleted and repo.get_job_summary(job_id) and repo.get_export(export_id)
        assert blob.get(key) == _stage12_capture()
        after = control.execute(
            "SELECT data FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s",
            (owner,),
        ).fetchone()
        assert after == before
        assert not control.execute(
            "SELECT 1 FROM audit_events WHERE kind='job-delete' AND object_id=%s", (job_id,)
        ).fetchall()
    finally:
        control.execute(change, (psycopg.types.json.Jsonb({"export_id": export_id}), owner))
    assert repo.delete_job(job_id)
    _assert_minio_object_missing(blob, key)


@_postgres_minio_integration
@pytest.mark.parametrize("conflict_kind", ["changed_key", "missing_key", "alias_owner"])
def test_live_delete_checks_staged_id_even_when_an_alias_sorts_first(
    live_export: Any, monkeypatch: pytest.MonkeyPatch, conflict_kind: str
) -> None:
    repo, blob, control, job_id, export_id, key = live_export
    alias = f"!alias-{export_id}"
    control.execute(
        "INSERT INTO controller_objects(kind,id,data) VALUES ('export',%s,%s)",
        (alias, psycopg.types.json.Jsonb({"id": alias, "job_id": job_id, "object_key": key})),
    )
    [(owner, state)] = _cleanup_rows(control, key)
    assert state == "STAGED" and owner == repo._pcap_cleanup_id(f"publication:{export_id}", key)
    alias_id = repo._pcap_cleanup_id(f"publication:{alias}", key)
    read = "SELECT kind,id,data FROM controller_objects WHERE id=ANY(%s) ORDER BY kind,id"
    ids = [job_id, alias, export_id, owner, alias_id]
    change = "UPDATE controller_objects SET data=%s WHERE kind='pcap_export_cleanup' AND id=%s"
    original = control.execute(read, ([owner],)).fetchone()[2]
    other_key = key + ".other"
    conflict = dict(original, object_key=other_key)
    if conflict_kind == "alias_owner":
        conflict = dict(original, export_id=alias)
    elif conflict_kind == "missing_key":
        del conflict["object_key"]
    blob.put(other_key, _stage9_capture())
    try:
        assert control.execute(change, (psycopg.types.json.Jsonb(conflict), owner)).rowcount == 1
        before = control.execute(read, (ids,)).fetchall()
        assert [row[1] for row in before if row[0] == "export"] == [alias, export_id]
        inventory = _inventory(blob)
        deleted = []
        with monkeypatch.context() as patch:
            patch.setattr(blob, "delete", deleted.append)
            with pytest.raises(ExportQueueStorageError):
                repo.delete_job(job_id)
        assert not deleted and control.execute(read, (ids,)).fetchall() == before
        assert not control.execute(
            "SELECT 1 FROM audit_events WHERE kind='job-delete' AND object_id=%s", (job_id,)
        ).fetchall()
        _restart_export_worker(repo, blob)
        assert control.execute(read, (ids,)).fetchall() == before
        assert _inventory(blob) == inventory
        assert blob.get(key) == _stage12_capture() and blob.get(other_key) == _stage9_capture()
    finally:
        control.execute(change, (psycopg.types.json.Jsonb(original), owner))
        blob.delete(other_key)
    assert repo.delete_job(job_id)
    _assert_minio_object_missing(blob, key)
    assert not control.execute(read, (ids,)).fetchall()


def _async_live_worker(live_export: Any, *, match: bool = True) -> tuple[Any, str]:
    repo, _, _, parent, suffix, _ = live_export
    _queued_live_segment(repo, parent, f"seg-{suffix}", content=_stage12_capture())
    request = {"job_id": parent, "include_filters": [{"source_port": 40_000 if match else 45_000}]}
    snapshot = repo.snapshot_pcap_export_source(parent, request, {})
    assert snapshot and len(snapshot["source_manifest"]) == 1
    settings = Settings(environment="test")
    job = build_async_job(
        settings=settings,
        principal_scope=suffix,
        requested_job_id=parent,
        snapshot=snapshot,
        candidate_id=None,
        idempotency_key=suffix,
    )
    _, created = repo.enqueue_pcap_export_job(job, capacity=8, per_principal_limit=1)
    assert created
    return create_pcap_export_worker(repo, settings), job["id"]


@_postgres_minio_integration
@pytest.mark.parametrize("case", ["completed", "no_match", "missing", "changed", "legacy"])
def test_parent_delete_and_retention_agree_on_async_copy(live_export: Any, case: str) -> None:
    repo, blob, control, parent, _, sync_key = live_export
    worker, export_id = _async_live_worker(live_export, match=case != "no_match")
    assert worker.run_once()
    result = repo.get_pcap_export_job(export_id)
    assert result and result["status"] == ("FAILED" if case == "no_match" else "COMPLETED")
    key = result["object_key"]
    body = blob.get(key)
    if case == "no_match":
        assert result["error_code"] == "PCAP_NO_MATCH"
        assert _cleanup_rows(control, key)[0][1] == "STAGED"
    else:
        assert body and not _cleanup_rows(control, key)
    if case in {"missing", "changed", "legacy"}:
        scope = f"job-delete:{parent}:{export_id}" if case == "legacy" else f"retention:{export_id}"
        blocker = repo._pcap_cleanup_id(scope, key)
        hold = {"state": "HELD"}
        if case == "changed":
            hold["object_key"] = key + ".other"
        control.execute(
            "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)",
            (blocker, psycopg.types.json.Jsonb(hold)),
        )
        try:
            before = _inventory(blob)
            with pytest.raises(ExportQueueStorageError):
                repo.delete_job(parent)
            assert repo.get_job_summary(parent) and repo.get_pcap_export_job(export_id) == result
            assert _inventory(blob) == before and blob.get(key) == body
            assert control.execute(
                "SELECT data FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s",
                (blocker,),
            ).fetchone() == (hold,)
        finally:
            control.execute(
                "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s",
                (blocker,),
            )
    control.execute(
        "UPDATE pcap_export_jobs SET completed_at=%s,data=data||%s WHERE export_id=%s",
        (
            "2000-01-01",
            psycopg.types.json.Jsonb({"completed_at": "2000-01-01T00:00:00Z"}),
            export_id,
        ),
    )
    _restart_export_worker(repo, blob)
    assert not repo.get_pcap_export_job(export_id) and not _cleanup_rows(control, key)
    _assert_minio_object_missing(blob, key)
    assert blob.get(sync_key) == _stage12_capture()


@_postgres_minio_integration
@pytest.mark.parametrize("case", ["own", "retention", "legacy"])
def test_async_cancellation_only_compensates_its_own_copy(
    live_export: Any, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    repo, blob, control, parent, _, sync_key = live_export
    worker, export_id = _async_live_worker(live_export)
    complete = repo.complete_pcap_export_job
    staged = []
    held = psycopg.types.json.Jsonb({"state": "HELD"})

    def cancel(*args: Any, **kwargs: Any) -> bool:
        key = kwargs["artifact"]["object_key"]
        [(owner, state)] = _cleanup_rows(control, key)
        assert state == "STAGED"
        scope = f"job-delete:{parent}:{export_id}" if case == "legacy" else f"retention:{export_id}"
        blocker = repo._pcap_cleanup_id(scope, key)
        staged.append((key, owner, blocker, blob.get(key)))
        if case != "own":
            control.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)",
                (blocker, held),
            )
        repo.cancel_pcap_export_job(export_id)
        return complete(*args, **kwargs)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(repo, "complete_pcap_export_job", cancel)
            assert worker.run_once()
        [(key, owner, blocker, content)] = staged
        assert repo.get_pcap_export_job(export_id)["status"] == "CANCELLED"
        if case == "own":
            assert not _cleanup_rows(control, key)
            _assert_minio_object_missing(blob, key)
        else:
            assert _cleanup_rows(control, key) == [(owner, "STAGED")]
            assert blob.get(key) == content
            assert control.execute(
                "SELECT data FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s",
                (blocker,),
            ).fetchone() == ({"state": "HELD"},)
        assert blob.get(sync_key) == _stage12_capture()
    finally:
        if staged and case != "own":
            control.execute(
                "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s",
                (staged[0][2],),
            )


@_postgres_minio_integration
@pytest.mark.parametrize("case", ["held", "restored", "winner_held", "ready"])
def test_lost_completion_reply_cannot_reclaim_another_cleanup(
    live_export: Any, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    repo, blob, control, parent, _, _ = live_export
    worker, export_id = _async_live_worker(live_export)
    complete = repo.complete_pcap_export_job
    compensate = repo.compensate_pcap_export_artifact
    restored = f"restored-{export_id}"
    published = []
    observed = []

    def lose_reply(*args: Any, **kwargs: Any) -> None:
        assert complete(*args, **kwargs)
        key = kwargs["artifact"]["object_key"]
        assert not _cleanup_rows(control, key)
        owner = repo._pcap_cleanup_id(f"publication:{export_id}", key)
        published.append((key, blob.get(key), owner))
        raise ExportQueueStorageError("lost completion reply")

    def intervene(*args: Any, **kwargs: Any) -> None:
        [(key, _, owner)] = published
        if case == "winner_held":
            control.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)",
                (owner, psycopg.types.json.Jsonb({"state": "HELD", "object_key": key})),
            )
        else:
            with monkeypatch.context() as patch:
                patch.setattr(_deletion_owner(repo, patch), "_cleanup_deleted_job", lambda _: None)
                assert repo.delete_job(parent)
            assert _cleanup_rows(control, key) == [(owner, "READY")]
            if case == "held":
                control.execute(
                    "UPDATE controller_objects SET data=data||%s WHERE kind='pcap_export_cleanup' "
                    "AND id=%s",
                    (psycopg.types.json.Jsonb({"state": "HELD"}), owner),
                )
            if case == "restored":
                data = {"object_key": key, "id": restored, "job_id": "other"}
                control.execute(
                    "INSERT INTO controller_objects(kind,id,data) VALUES ('export',%s,%s)",
                    (restored, psycopg.types.json.Jsonb(data)),
                )
        before = _cleanup_rows(control, key)
        compensate(*args, **kwargs)
        observed.append(before)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(repo, "complete_pcap_export_job", lose_reply)
            patch.setattr(repo, "compensate_pcap_export_artifact", intervene)
            assert worker.run_once()
        [(key, body, owner)] = published
        assert observed and observed[0] and _cleanup_rows(control, key) == observed[0]
        assert blob.get(key) == body
        _restart_export_worker(repo, blob)
        if case == "ready":
            _assert_minio_object_missing(blob, key)
            assert not _cleanup_rows(control, key)
        else:
            assert blob.get(key) == body and _cleanup_rows(control, key) == observed[0]
    finally:
        control.execute("DELETE FROM controller_objects WHERE kind='export' AND id=%s", (restored,))
        if published:
            owner = published[0][2]
            if case == "winner_held":
                control.execute(
                    "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s",
                    (owner,),
                )
            else:
                control.execute(
                    "UPDATE controller_objects SET data=data||%s WHERE kind='pcap_export_cleanup' "
                    "AND id=%s",
                    (psycopg.types.json.Jsonb({"state": "READY"}), owner),
                )
                _restart_export_worker(repo, blob)


@_postgres_minio_integration
@pytest.mark.parametrize("swept", [False, True])
def test_late_upload_compensates_only_after_committed_claim(
    live_export: Any, monkeypatch: pytest.MonkeyPatch, swept: bool
) -> None:
    repo, blob, control, parent, suffix, _ = live_export
    before = _inventory(blob)
    upload, delete = blob.put_stream, blob.delete
    observed = []
    export_id = f"late-{suffix}"

    def observe(key: str) -> None:
        observed.append((key, _cleanup_rows(control, key), repo.connection.info.transaction_status))
        delete(key)

    def late(key: str, *args: Any, **kwargs: Any) -> Any:
        if swept:
            assert repo.cleanup_pcap_export_orphans(
                now=datetime.now(UTC) + timedelta(days=1), max_age_seconds=60, limit=1
            ) == [key]
            assert not _cleanup_rows(control, key)
        result = upload(key, *args, **kwargs)
        monkeypatch.setattr(blob, "delete", observe)
        return result

    monkeypatch.setattr(blob, "put_stream", late)
    absent = {"id": export_id, "job_id": f"absent-{parent}"}
    assert repo.save_export(absent, _stage9_capture()) is None
    [(key, rows, status)] = observed
    assert rows == [(repo._pcap_cleanup_id(f"publication:{export_id}", key), "DELETING")]
    assert status == psycopg.pq.TransactionStatus.IDLE and not repo.connection.autocommit
    assert not _cleanup_rows(control, key) and _inventory(blob) == before
    _assert_minio_object_missing(blob, key)


@_postgres_minio_integration
def test_lost_synchronous_publication_reply_preserves_deletion_hold(
    live_export: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, blob, control, parent, suffix, _ = live_export
    export_id = f"sync-{suffix}"
    commit = repo.connection.commit
    published = []
    update = (
        "UPDATE controller_objects SET data=data||%s WHERE kind='pcap_export_cleanup' AND id=%s"
    )

    def lose_reply() -> None:
        commit()
        row = control.execute(
            "SELECT data->>'object_key' FROM controller_objects WHERE kind='export' AND id=%s",
            (export_id,),
        ).fetchone()
        if row is None or published:
            return
        key = row[0]
        with monkeypatch.context() as patch:
            patch.setattr(_deletion_owner(repo, patch), "_cleanup_deleted_job", lambda _: None)
            assert repo.delete_job(parent)
        [(owner, state)] = _cleanup_rows(control, key)
        assert state == "READY"
        control.execute(update, (psycopg.types.json.Jsonb({"state": "HELD"}), owner))
        published.append((key, owner))
        raise psycopg.OperationalError("lost export commit reply")

    with monkeypatch.context() as patch:
        patch.setattr(repo.connection, "commit", lose_reply)
        with pytest.raises(ArtifactStorageError):
            repo.save_export({"job_id": parent, "id": export_id}, _stage9_capture())
    [(key, owner)] = published
    try:
        _restart_export_worker(repo, blob)
        assert _cleanup_rows(control, key) == [(owner, "HELD")]
        assert blob.get(key) == _stage9_capture()
    finally:
        control.execute(update, (psycopg.types.json.Jsonb({"state": "READY"}), owner))
        _restart_export_worker(repo, blob)


def _expire_published_copy(control: Any, parent: str, export_id: str, key: str) -> None:
    # Model the committed async publication: the STAGED intent is already gone.
    [(publication, state)] = _cleanup_rows(control, key)
    assert state == "STAGED"
    control.execute(
        "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s", (publication,)
    )
    old = "2000-01-01T00:00:00Z"
    data = psycopg.types.json.Jsonb(
        {
            "id": export_id,
            "job_id": parent,
            "object_key": key,
            "status": "COMPLETED",
            "completed_at": old,
            "published": True,
        }
    )
    control.execute(
        "UPDATE controller_objects SET data=data||%s WHERE kind='export' AND id=%s",
        (data, export_id),
    )
    control.execute(
        "INSERT INTO pcap_export_jobs (export_id,principal_scope,request_fingerprint,"
        "coalesce_fingerprint,parent_job_id,source_job_id,source_generation,status,"
        "attempt,queued_at,completed_at,data) VALUES (%s,'test',%s,%s,%s,%s,'v',"
        "'COMPLETED',1,%s,%s,%s)",
        (export_id, export_id, export_id, parent, parent, old, old, data),
    )


@_postgres_minio_integration
@pytest.mark.parametrize("conflict", ["shared", "held", "retention", "publication"])
def test_worker_retention_preserves_protected_copy_and_expires_other(
    live_export: Any, conflict: str, caplog: pytest.LogCaptureFixture
) -> None:
    repo, blob, control, parent, export_id, key = live_export
    _expire_published_copy(control, parent, export_id, key)
    later = f"other-{export_id}"
    other_key = repo.save_export({"job_id": parent, "id": later}, _stage9_capture())["object_key"]
    _expire_published_copy(control, parent, later, other_key)
    kind = "export" if conflict == "shared" else "pcap_export_cleanup"
    blocker = repo._pcap_cleanup_id(f"{conflict}:{export_id}", key)
    data = {"object_key": key, "state": "HELD"}
    if conflict == "shared":
        data = {"id": blocker, "job_id": f"child-{parent}", "object_key": key}
    elif conflict == "publication":
        del data["object_key"]
    control.execute(
        "INSERT INTO controller_objects(kind,id,data) VALUES (%s,%s,%s)",
        (kind, blocker, psycopg.types.json.Jsonb(data)),
    )
    try:
        before = _inventory(blob)
        del before[other_key]
        metadata = repo.get_export_metadata(export_id)
        lifecycle = repo.get_pcap_export_job(export_id)
        assert metadata and lifecycle
        _restart_export_worker(repo, blob)
        assert _inventory(blob) == before and blob.get(key) == _stage12_capture()
        assert repo.get_export_metadata(export_id) == metadata
        assert repo.get_pcap_export_job(export_id) == lifecycle
        assert control.execute(
            "SELECT data FROM controller_objects WHERE kind=%s AND id=%s", (kind, blocker)
        ).fetchone() == (data,)
        assert any("held" in msg.lower() and export_id in msg for msg in caplog.messages)
        _assert_minio_object_missing(blob, other_key)
        assert not repo.get_pcap_export_job(later) and not repo.get_export_metadata(later)
        assert not _cleanup_rows(control, other_key)
    finally:
        control.execute("DELETE FROM controller_objects WHERE kind=%s AND id=%s", (kind, blocker))
    _restart_export_worker(repo, blob)
    _assert_minio_object_missing(blob, key)
    assert not _cleanup_rows(control, key) and not repo.get_pcap_export_job(export_id)


@_postgres_minio_integration
@pytest.mark.parametrize("phase", ["claim", "ack"])
def test_retention_rechecks_committed_reservation_on_claim_and_ack(
    live_export: Any, phase: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, blob, control, parent, export_id, key = live_export
    _expire_published_copy(control, parent, export_id, key)
    owner = repo._pcap_cleanup_id(f"retention:{export_id}", key)
    update = (
        "UPDATE controller_objects SET data=jsonb_set(data,'{state}',to_jsonb(%s::text)) "
        "WHERE kind='pcap_export_cleanup' AND id=%s AND data->>'object_key'=%s"
    )
    claims = []
    deleted = []
    commit = repo.connection.commit
    delete = blob.delete

    def observe_commit() -> None:
        commit()
        if not claims:
            claims.append(_cleanup_rows(control, key))
            if phase == "claim":
                control.execute(update, ("HELD", owner, key))

    def observe_delete(target: str) -> None:
        deleted.append((target, _cleanup_rows(control, key)))
        delete(target)
        control.execute(update, ("HELD", owner, key))

    with monkeypatch.context() as patch:
        patch.setattr(repo.connection, "commit", observe_commit)
        patch.setattr(blob, "delete", observe_delete)
        assert repo.retain_pcap_export_jobs(
            now=datetime.now(UTC), max_age_seconds=60, max_count=10, max_artifact_bytes=10**6
        ) == [export_id]
    assert claims == [[(owner, "READY")]]
    assert not repo.get_pcap_export_job(export_id) and not repo.get_export_metadata(export_id)
    assert _cleanup_rows(control, key) == [(owner, "HELD")]
    if phase == "claim":
        assert not deleted and blob.get(key) == _stage12_capture()
    else:
        assert deleted == [(key, [(owner, "DELETING")])]
        _assert_minio_object_missing(blob, key)
    assert control.execute(update, ("READY", owner, key)).rowcount == 1
    _restart_export_worker(repo, blob)
    assert not _cleanup_rows(control, key)
    _assert_minio_object_missing(blob, key)


@_postgres_minio_integration
def test_cleanup_reports_later_holds_without_spending_the_delete_limit(
    live_export: Any, caplog: pytest.LogCaptureFixture
) -> None:
    repo, blob, control, _, export_id, key = live_export
    blocked = [repo._pcap_cleanup_id(f"hold:{name}:{export_id}", key) for name in ("a", "b")]
    other = key + ".expired"
    ready = repo._pcap_cleanup_id(f"retention:{export_id}", other)
    blob.put(other, _stage9_capture())
    try:
        for owner, target, state in [(x, key, "HELD") for x in blocked] + [(ready, other, "READY")]:
            control.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)",
                (owner, psycopg.types.json.Jsonb({"object_key": target, "state": state})),
            )
        for expected, held in zip(([other], []), blocked, strict=True):
            caplog.clear()
            assert (
                repo.cleanup_pcap_export_orphans(now=datetime.now(UTC), max_age_seconds=60, limit=1)
                == expected
            )
            warnings = [msg for msg in caplog.messages if "PCAP cleanup held" in msg]
            assert warnings == [f"PCAP cleanup held for {held}: reservation held"]
        assert blob.get(key) == _stage12_capture()
        _assert_minio_object_missing(blob, other)
        assert not _cleanup_rows(control, other)
    finally:
        control.execute(
            "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=ANY(%s)",
            (blocked + [ready],),
        )
        blob.delete(other)


@_postgres_minio_integration
def test_legacy_job_cleanup_cannot_supersede_staged_owner(live_export: Any) -> None:
    repo, blob, control, job_id, export_id, key = live_export
    [(owner, state)] = _cleanup_rows(control, key)
    assert state == "STAGED"
    legacy = repo._pcap_cleanup_id(f"job-delete:{job_id}:{export_id}", key)
    control.execute(
        "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)",
        (legacy, psycopg.types.json.Jsonb({"object_key": key})),
    )
    try:
        control.execute(
            "DELETE FROM controller_objects WHERE kind='export' AND id=%s", (export_id,)
        )
        _restart_export_worker(repo, blob)
        assert set(_cleanup_rows(control, key)) == {(owner, "STAGED"), (legacy, None)}
        assert blob.get(key) == _stage12_capture()
    finally:
        control.execute(
            "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=ANY(%s)",
            ([owner, legacy],),
        )
        blob.delete(key)


@_postgres_minio_integration
@pytest.mark.parametrize("conflict", ["held", "wrong_id"])
def test_orphan_worker_respects_held_unpublished_copy(live_export: Any, conflict: str) -> None:
    repo, blob, control, _, export_id, key = live_export
    [(owner, _)] = _cleanup_rows(control, key)
    control.execute(
        "UPDATE controller_objects SET data=data || %s::jsonb WHERE kind='export' AND id=%s",
        (psycopg.types.json.Jsonb({"published": False, "created_at": "2000-01-01"}), export_id),
    )
    state = (
        "UPDATE controller_objects SET data=jsonb_set(data,'{state}',to_jsonb(%s::text)),id=%s "
        "WHERE kind='pcap_export_cleanup' AND id=%s"
    )
    actual_id = owner if conflict == "held" else f"unexpected:{owner}"
    actual_state = "HELD" if conflict == "held" else "STAGED"
    control.execute(state, (actual_state, actual_id, owner))
    try:
        _restart_export_worker(repo, blob)
        assert _cleanup_rows(control, key) == [(actual_id, actual_state)]
        assert blob.get(key) == _stage12_capture()
    finally:
        control.execute(state, ("STAGED", owner, actual_id))
    _restart_export_worker(repo, blob)
    _assert_minio_object_missing(blob, key)
    assert not _cleanup_rows(control, key)


@_postgres_minio_integration
@pytest.mark.parametrize("phase", ["unpublished", "ready"])
def test_worker_respects_retention_id_even_without_payload_key(
    live_export: Any, phase: str
) -> None:
    repo, blob, control, parent, export_id, key = live_export
    if phase == "unpublished":
        data = {"published": False, "created_at": "2000-01-01T00:00:00Z"}
        control.execute(
            "UPDATE controller_objects SET data=data||%s WHERE kind='export' AND id=%s",
            (psycopg.types.json.Jsonb(data), export_id),
        )
    else:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(_deletion_owner(repo, patch), "_cleanup_deleted_job", lambda _: None)
            assert repo.delete_job(parent)
    before = _cleanup_rows(control, key)
    blocker = repo._pcap_cleanup_id(f"retention:{export_id}", key)
    control.execute(
        "INSERT INTO controller_objects(kind,id,data) VALUES ('pcap_export_cleanup',%s,%s)",
        (blocker, psycopg.types.json.Jsonb({"state": "HELD"})),
    )
    try:
        _restart_export_worker(repo, blob)
        assert before and _cleanup_rows(control, key) == before
        assert blob.get(key) == _stage12_capture()
    finally:
        control.execute(
            "DELETE FROM controller_objects WHERE kind='pcap_export_cleanup' AND id=%s", (blocker,)
        )
    _restart_export_worker(repo, blob)
    _assert_minio_object_missing(blob, key)
    assert not _cleanup_rows(control, key)


@_postgres_minio_integration
def test_retry_cannot_replace_an_unpublished_copy_on_hold(live_export: Any) -> None:
    repo, blob, control, parent, export_id, key = live_export
    [(owner, _)] = _cleanup_rows(control, key)
    update = "UPDATE controller_objects SET data=data||%s WHERE kind=%s AND id=%s"
    control.execute(update, (psycopg.types.json.Jsonb({"published": False}), "export", export_id))
    control.execute(
        update, (psycopg.types.json.Jsonb({"state": "HELD"}), "pcap_export_cleanup", owner)
    )
    try:
        before = _inventory(blob)
        with pytest.raises(ArtifactStorageError):
            repo.save_export({"id": export_id, "job_id": parent}, _stage9_capture())
        _restart_export_worker(repo, blob)
        assert _inventory(blob) == before and blob.get(key) == _stage12_capture()
        assert _cleanup_rows(control, key) == [(owner, "HELD")]
    finally:
        control.execute(
            update, (psycopg.types.json.Jsonb({"state": "STAGED"}), "pcap_export_cleanup", owner)
        )
    replacement = repo.save_export({"id": export_id, "job_id": parent}, _stage9_capture())
    assert replacement and replacement["object_key"] != key
    assert _cleanup_rows(control, key) == [(owner, "READY")]
    assert blob.get(key) == _stage12_capture()
    _restart_export_worker(repo, blob)
    _assert_minio_object_missing(blob, key)
    assert not _cleanup_rows(control, key)
    assert repo.get_export(export_id) == (replacement, _stage9_capture())


@_postgres_minio_integration
@pytest.mark.parametrize("conflict", ["changed_key", "missing_key", "held"])
def test_unpublished_conflict_does_not_consume_cleanup_limit(
    live_export: Any, conflict: str
) -> None:
    repo, blob, control, job_id, export_id, key = live_export
    [(owner, state)] = _cleanup_rows(control, key)
    assert state == "STAGED" and owner == repo._pcap_cleanup_id(f"publication:{export_id}", key)
    control.execute(
        "UPDATE controller_objects SET data=data || %s WHERE kind='export' AND id=%s",
        (psycopg.types.json.Jsonb({"published": False, "created_at": "2000-01-01"}), export_id),
    )
    later_id = f"later-{export_id}"
    later = repo.save_export(
        {"job_id": job_id, "id": later_id, "published": False, "created_at": "2000-01-02"},
        _stage9_capture(),
    )
    assert later and blob.get(later["object_key"]) == _stage9_capture()
    later_key = later["object_key"]
    [(later_owner, state)] = _cleanup_rows(control, later_key)
    assert state == "STAGED" and later_owner != owner
    other_key = key + ".other"
    read = "SELECT data FROM controller_objects WHERE kind=%s AND id=%s"
    write = "UPDATE controller_objects SET data=%s WHERE kind='pcap_export_cleanup' AND id=%s"
    original = control.execute(read, ("pcap_export_cleanup", owner)).fetchone()[0]
    artifact = control.execute(read, ("export", export_id)).fetchone()[0]
    changed = dict(original, object_key=other_key)
    if conflict == "missing_key":
        del changed["object_key"]
    elif conflict == "held":
        changed = dict(original, state="HELD")
    blob.put(other_key, _stage9_capture())
    try:
        assert control.execute(write, (psycopg.types.json.Jsonb(changed), owner)).rowcount == 1
        expected = _inventory(blob)
        assert {key, other_key, later_key} <= expected.keys()
        del expected[later_key]
        for removed in ([later_key], []):
            result = repo.cleanup_pcap_export_orphans(
                now=datetime(2026, 1, 1, tzinfo=UTC), max_age_seconds=60, limit=1
            )
            assert result == removed
            assert control.execute(read, ("pcap_export_cleanup", owner)).fetchone() == (changed,)
            assert control.execute(read, ("export", export_id)).fetchone() == (artifact,)
            assert _inventory(blob) == expected
            assert blob.get(key) == _stage12_capture() and blob.get(other_key) == _stage9_capture()
        assert not control.execute(read, ("export", later_id)).fetchone()
        assert not control.execute(read, ("pcap_export_cleanup", later_owner)).fetchone()
        assert not _cleanup_rows(control, later_key)
        _assert_minio_object_missing(blob, later_key)
    finally:
        control.execute(write, (psycopg.types.json.Jsonb(original), owner))
        blob.delete(other_key)


@_postgres_minio_integration
@pytest.mark.parametrize("kind", ["export", "sensor_pcap"])
def test_live_export_retry_rechecks_references(live_export: Any, kind: str) -> None:
    repo, blob, control, job_id, export_id, key = live_export
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(_deletion_owner(repo, patch), "_cleanup_deleted_job", lambda _: None)
        assert repo.delete_job(job_id)
    before = _cleanup_rows(control, key)
    assert len(before) == 1 and before[0][1] == "READY"
    # Simulate independently restored metadata between commit and worker restart.
    other = f"restored-{export_id}"
    control.execute(
        "INSERT INTO controller_objects(kind,id,data) VALUES (%s,%s,%s)",
        (kind, other, psycopg.types.json.Jsonb({"id": other, "object_key": key})),
    )
    try:
        _restart_export_worker(repo, blob)
        assert _cleanup_rows(control, key) == before
        assert blob.get(key) == _stage12_capture()
    finally:
        control.execute("DELETE FROM controller_objects WHERE kind=%s AND id=%s", (kind, other))
    _restart_export_worker(repo, blob)
    assert not _cleanup_rows(control, key)
    _assert_minio_object_missing(blob, key)


@_postgres_minio_integration
def test_live_export_preserves_held_cleanup_intent(live_export: Any) -> None:
    repo, blob, control, job_id, export_id, key = live_export
    [(owner, _)] = _cleanup_rows(control, key)
    change = (
        "UPDATE controller_objects SET data=jsonb_set(data,'{state}',to_jsonb(%s::text)) "
        "WHERE kind='pcap_export_cleanup' AND id=%s AND data->>'object_key'=%s"
    )
    control.execute(change, ("HELD", owner, key))
    try:
        with pytest.raises(ExportQueueStorageError):
            repo.delete_job(job_id)
        assert _cleanup_rows(control, key) == [(owner, "HELD")]
        assert repo.get_export_metadata(export_id) and blob.get(key) == _stage12_capture()
    finally:
        control.execute(change, ("STAGED", owner, key))


@_postgres_minio_integration
def test_real_stage12_postgres_minio_active_factory_executor_parity_and_fallbacks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Opt-in only: production active sparse path and bounded all-source fallbacks."""
    suffix = uuid.uuid4().hex
    upload_id = f"stage12-active-upload-{suffix}"
    live_job_id = f"stage12-active-live-{suffix}"
    sensors = (f"stage12-sensor-a-{suffix}", f"stage12-sensor-b-{suffix}")
    segments = (f"stage12-segment-a-{suffix}", f"stage12-segment-b-{suffix}")
    upload_capture = _stage12_capture(port_base=41_000)
    captures = (_stage12_capture(), _stage12_capture())
    blob = MinioBlobStore(
        os.environ["C2HUNTER_S3_ENDPOINT"],
        os.environ["C2HUNTER_S3_ACCESS_KEY"],
        os.environ["C2HUNTER_S3_SECRET_KEY"],
        os.getenv("C2HUNTER_S3_BUCKET", "c2hunter"),
    )
    assert blob.ready()
    repository = PostgresRepository(os.environ["C2HUNTER_DATABASE_URL"], blob)
    upload_created = live_created = False
    source_keys: set[str] = set()
    export_ids: list[str] = []

    def publish_next() -> None:
        claim = repository.claim_posting_index(lease_seconds=120)
        assert claim is not None and claim.lease_token
        source = (
            repository.get_capture_source_version(claim.spec.source_id)
            if claim.spec.source_kind == "PCAP_UPLOAD"
            else repository.get_live_capture_source_version(claim.spec.source_id)
        )
        assert source is not None
        binding = SourceIndexBinding(
            source.source_kind,
            source.source_id,
            source.source_version_id,
            source.source_size_bytes,
            source.source_sha256,
            "PCAP",
        )
        lookup = repository.get_structural_index(binding)
        assert lookup.availability is IndexAvailability.READY and lookup.snapshot is not None
        opened = (
            repository.open_job_capture(source.source_id)
            if source.source_kind == "PCAP_UPLOAD"
            else repository.open_sensor_pcap(source.source_id)
        )
        assert opened is not None
        stream = opened if source.source_kind == "PCAP_UPLOAD" else opened[1]
        with stream:
            posting = build_source_posting_index(
                stream,
                source_version=source,
                parent=lookup.snapshot,
                internal_networks=["10.0.0.0/8"],
                build_id=f"stage12-posting-{source.source_id}-{suffix}",
            )
        repository.begin_posting_index(
            posting, attempt=claim.attempt, lease_token=claim.lease_token
        )
        repository.stage_posting_index_chunks(
            posting.build_id,
            posting.generation.chunks,
            source_kind=source.source_kind,
            source_id=source.source_id,
            attempt=claim.attempt,
            lease_token=claim.lease_token,
        )
        assert repository.publish_posting_index(
            posting.build_id,
            source_version=source,
            parent=lookup.snapshot,
            attempt=claim.attempt,
            lease_token=claim.lease_token,
        )
        assert (
            repository.get_posting_index(source, lookup.snapshot).availability
            is PostingIndexAvailability.READY
        )

    base_settings = Settings(
        environment="test",
        pcap_export_pipeline="streaming",
        pcap_export_max_bytes=1 << 20,
        pcap_export_scan_max_bytes=1 << 20,
        pcap_export_scan_max_packets=1_000,
    )

    def observe_sparse_reads(guard: pytest.MonkeyPatch) -> list[tuple[str, int, int]]:
        read = repository.read_capture_range
        ranges: list[tuple[str, int, int]] = []

        def reject_full(*_args: Any, **_kwargs: Any) -> Any:
            raise AssertionError("successful indexed path performed a full source read")

        def bounded(source: Any, byte_range: CaptureByteRange) -> bytes:
            assert byte_range.offset >= 0 and 0 < byte_range.length < source.source_size_bytes
            content = read(source, byte_range)
            assert len(content) == byte_range.length
            ranges.append((source.source_id, byte_range.offset, byte_range.length))
            return content

        for name in ("open_job_capture", "open_sensor_pcap", "get_job_capture", "get_sensor_pcap"):
            guard.setattr(repository, name, reject_full)
        guard.setattr(blob, "get", reject_full)
        guard.setattr(blob, "open", reject_full)
        guard.setattr(repository, "read_capture_range", bounded)
        return ranges

    def active_settings(max_gap: int = 1) -> Settings:
        return Settings(
            **{
                **base_settings.model_dump(),
                "pcap_posting_index_enabled": True,
                "pcap_indexed_export_mode": "active",
                "pcap_indexed_export_max_gap_bytes": max_gap,
                "pcap_indexed_export_max_source_fraction_numerator": 9,
                "pcap_indexed_export_max_source_fraction_denominator": 10,
            }
        )

    def execute(
        payload: PcapExportCreate,
        snapshot: dict[str, Any],
        export_id: str,
        *,
        active: bool,
        gap: int = 1,
    ) -> tuple[dict[str, Any], bytes]:
        settings = active_settings(gap) if active else base_settings
        dependencies = PcapExportDependencies(
            indexed_match_factory=create_indexed_match_factory_from_settings(repository, settings)
            if active
            else None
        )
        export_ids.append(export_id)
        result = PcapExportExecutor(repository, settings, dependencies).execute(
            payload, {}, export_id=export_id, source_snapshot=snapshot
        )
        stored = repository.get_export(export_id)
        assert stored is not None
        metadata, content = stored
        assert metadata["sha256"] == hashlib.sha256(content).hexdigest()
        assert metadata["size_bytes"] == len(content)
        assert result["sha256"] == metadata["sha256"]
        return result, content

    try:
        _stored, upload_created = repository.create_job(
            {
                "id": upload_id,
                "idempotency_key": upload_id,
                "status": "COMPLETED",
                "mode": "PCAP_UPLOAD",
                "sensor_ids": ["uploaded"],
                "internal_networks": ["10.0.0.0/8"],
                "source": {
                    "packet_bytes_retained": True,
                    "size_bytes": len(upload_capture),
                    "sha256": hashlib.sha256(upload_capture).hexdigest(),
                    "packet_count": 6,
                    "capture_format": "PCAP",
                },
            }
        )
        assert upload_created
        repository.save_job_capture(upload_id, upload_capture)
        upload_source = repository.get_capture_source_version(upload_id)
        assert upload_source is not None
        source_keys.add(upload_source.object_key)
        assert build_offline_upload_index(
            repository,
            upload_id,
            max_packets=100,
            max_interfaces=4,
            batch_size=8,
            request_postings=True,
            posting_queue_capacity=8,
            posting_max_attempts=3,
        )

        for sensor in sensors:
            repository.upsert_sensor({"sensor_id": sensor, "name": sensor})
        live_job, live_created = repository.create_job(
            {
                "id": live_job_id,
                "idempotency_key": live_job_id,
                "status": "CAPTURING",
                "mode": "LIVE",
                "sensor_ids": list(sensors),
                "internal_networks": ["10.0.0.0/8"],
                "capture": {"store_pcap": True},
            }
        )
        assert live_created
        for order, (segment_id, sensor, capture) in enumerate(
            zip(segments, sensors, captures, strict=True)
        ):
            marker = (datetime.now(UTC) + timedelta(microseconds=order)).isoformat()
            stored, status = repository.save_sensor_pcap_limited(
                {
                    "id": segment_id,
                    "sensor_id": sensor,
                    "analysis_job_id": live_job_id,
                    "filename": f"{segment_id}.pcap",
                    "size_bytes": len(capture),
                    "sha256": hashlib.sha256(capture).hexdigest(),
                    "uploaded_at": marker,
                    "index_requested_at": marker,
                },
                capture,
                None,
                require_open_job=True,
            )
            assert status == "OK" and stored is not None
            source_keys.add(str(stored["object_key"]))
        repository.save_job_metadata({**live_job, "status": "COMPLETED"})
        # A derived index may appear before admission or while an export is queued.
        request = {"job_id": live_job_id, "include_filters": [{"source_port": 40_000}]}
        admitted = repository.snapshot_pcap_export_source(live_job_id, request, {})
        assert admitted is not None and len(admitted["source_manifest"]) == 2
        pending = build_async_job(
            settings=base_settings,
            principal_scope=suffix,
            requested_job_id=live_job_id,
            snapshot=admitted,
            candidate_id=None,
            idempotency_key=suffix,
        )
        export_ids.append(pending["id"])
        for segment_id in segments:
            assert repository.get_live_capture_source_version(segment_id) is None
            assert (
                repository.admit_live_segment_index(segment_id, capacity=8, max_attempts=3).value
                == "QUEUED"
            )
            claim = repository.claim_live_segment_index(now=datetime.now(UTC), lease_seconds=120)
            assert claim is not None and claim.lease_token
            assert build_live_segment_index(
                repository,
                segment_id,
                max_packets=100,
                max_interfaces=4,
                batch_size=8,
                attempt=claim.attempt,
                lease_token=claim.lease_token,
                request_postings=True,
                posting_queue_capacity=8,
                posting_max_attempts=3,
            )
            assert repository.get_live_capture_source_version(segment_id) is not None
            assert repository.snapshot_pcap_export_source(live_job_id, request, {}) == admitted
            if segment_id == segments[0]:
                _, created = repository.enqueue_pcap_export_job(
                    pending, capacity=8, per_principal_limit=1
                )
                assert created
        assert repository.validate_pcap_export_admission(pending)
        for _ in range(3):
            publish_next()

        with monkeypatch.context() as guard:
            worker_ranges = observe_sparse_reads(guard)
            assert create_pcap_export_worker(repository, active_settings()).run_once()
        assert [source_id for source_id, _, _ in worker_ranges] == [
            entry["id"] for entry in admitted["source_manifest"]
        ]
        completed = repository.get_pcap_export_job(pending["id"])
        assert completed and completed["status"] == "COMPLETED"
        assert completed["source_generation"] == admitted["source_generation"]
        stored_export = repository.get_export(pending["id"])
        assert stored_export and stored_export[0]["exported_packet_count"] == 2

        for name, filters, gap in (
            ("sparse", [{"source_port": 40_000}, {"source_port": 40_005}], 1),
            ("coalesced", [{"source_port": 40_000}, {"source_port": 40_001}], 1 << 16),
        ):
            payload = PcapExportCreate(job_id=live_job_id, include_filters=filters)
            snapshot = repository.snapshot_pcap_export_source(
                live_job_id, payload.model_dump(mode="json", exclude_none=True), {}
            )
            assert snapshot is not None and len(snapshot["source_manifest"]) == 2
            assert snapshot["source_manifest"] == admitted["source_manifest"]
            sequential, sequential_bytes = execute(
                payload, snapshot, f"stage12-{name}-sequential-{suffix}", active=False
            )
            settings = active_settings(gap)
            indexed_export_id = f"stage12-{name}-indexed-{suffix}"
            export_ids.append(indexed_export_id)
            with monkeypatch.context() as guard:
                ranges = observe_sparse_reads(guard)
                indexed = PcapExportExecutor(
                    repository,
                    settings,
                    PcapExportDependencies(
                        indexed_match_factory=create_indexed_match_factory_from_settings(
                            repository, settings
                        )
                    ),
                ).execute(payload, {}, export_id=indexed_export_id, source_snapshot=snapshot)
            stored_indexed = repository.get_export(indexed_export_id)
            assert stored_indexed is not None
            metadata, indexed_bytes = stored_indexed
            assert ranges and {item[0] for item in ranges} == set(segments)
            assert indexed_bytes == sequential_bytes
            assert metadata["sha256"] == hashlib.sha256(sequential_bytes).hexdigest()
            for field in (
                "matched_packet_count",
                "exported_packet_count",
                "source_manifest",
                "source_capture_count",
            ):
                assert indexed[field] == sequential[field]

        payload = PcapExportCreate(job_id=live_job_id, include_filters=[{"source_port": 40_000}])
        snapshot = repository.snapshot_pcap_export_source(
            live_job_id, payload.model_dump(mode="json", exclude_none=True), {}
        )
        assert snapshot is not None
        baseline, baseline_bytes = execute(
            payload, snapshot, f"stage12-fallback-base-{suffix}", active=False
        )
        original_range = repository.read_capture_range
        for reason in ("short", "version", "outage"):
            attempts: list[CaptureByteRange] = []

            def fault(
                source: Any,
                byte_range: CaptureByteRange,
                *,
                _reason: str = reason,
                _attempts: list[CaptureByteRange] = attempts,
                _read: Callable[[Any, CaptureByteRange], bytes] = original_range,
            ) -> bytes:
                assert 0 < byte_range.length < source.source_size_bytes
                _attempts.append(byte_range)
                if _reason == "short":
                    return _read(source, byte_range)[:-1]
                if _reason == "version":
                    raise CaptureRangeVersionDrift("injected")
                raise CaptureRangeUnavailable("injected")

            monkeypatch.setattr(repository, "read_capture_range", fault)
            result, content = execute(
                payload, snapshot, f"stage12-fallback-{reason}-{suffix}", active=True
            )
            assert attempts and content == baseline_bytes
            assert result["source_manifest"] == baseline["source_manifest"]
        monkeypatch.setattr(repository, "read_capture_range", original_range)

        upload_payload = PcapExportCreate(
            job_id=upload_id, include_filters=[{"source_port": 41_000}]
        )
        stale = repository.snapshot_pcap_export_source(
            upload_id, upload_payload.model_dump(mode="json", exclude_none=True), {}
        )
        assert stale is not None
        assert stale["source_manifest"][0]["version_id"] == f"sha256:{upload_source.source_sha256}"
        repository.save_job_capture(upload_id, upload_capture)
        replacement = repository.get_capture_source_version(upload_id)
        assert replacement is not None and replacement.object_key not in source_keys
        source_keys.add(replacement.object_key)
        replaced, replaced_bytes = execute(
            upload_payload, stale, f"stage12-replaced-{suffix}", active=True
        )
        fresh = repository.snapshot_pcap_export_source(
            upload_id, upload_payload.model_dump(mode="json", exclude_none=True), {}
        )
        assert fresh == stale
        sequential, sequential_bytes = execute(
            upload_payload, fresh, f"stage12-replaced-sequential-{suffix}", active=False
        )
        assert replaced_bytes == sequential_bytes
        assert replaced["source_manifest"] == sequential["source_manifest"]

        live_exports: dict[str, str] = {}
        upload_exports: dict[str, str] = {}
        for export_id in export_ids:
            item = repository.get_export_metadata(export_id)
            assert item and item["job_id"] in (live_job_id, upload_id)
            owned = live_exports if item["job_id"] == live_job_id else upload_exports
            owned[export_id] = item["object_key"]
            assert hashlib.sha256(blob.get(item["object_key"])).hexdigest() == item["sha256"]
        assert pending["id"] in live_exports and len(live_exports) > 1 and upload_exports
        assert repository.delete_job(live_job_id)
        live_created = False
        for key in source_keys:
            if key.startswith("sensor-pcaps/"):
                _assert_minio_object_missing(blob, key)
        for export_id, key in live_exports.items():
            assert repository.get_export_metadata(export_id) is None
            _assert_minio_object_missing(blob, key)
        assert repository.get_pcap_export_job(pending["id"]) is None
        listed = {obj.object_name for obj in blob.client.list_objects(blob.bucket, recursive=True)}
        assert listed.isdisjoint(live_exports.values())
        assert listed.issuperset(upload_exports.values())
        assert blob.get(replacement.object_key) == upload_capture
        for export_id in upload_exports:
            assert repository.get_export(export_id) is not None
        with repository.connection.cursor() as cursor:
            cursor.execute(
                "SELECT id FROM controller_objects WHERE kind='pcap_export_cleanup' "
                "AND data->>'object_key'=ANY(%s)",
                (list(live_exports.values()),),
            )
            assert not cursor.fetchall()
        repository.connection.commit()
    finally:
        repository.blob_store = blob
        try:
            _delete_pcap_export_jobs(repository, export_ids)
        finally:
            if upload_created:
                repository.delete_retained_source(upload_id)
            if live_created:
                repository.delete_job(live_job_id)
            repository.cleanup_pcap_export_orphans(
                now=datetime.now(UTC),
                max_age_seconds=0,
                limit=max(100, len(export_ids) * 2),
            )
            repository.close()
