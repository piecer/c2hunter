"""Local LIVE segment queue and structural index publication under the caller lock."""

from __future__ import annotations

import json
import sqlite3
from _thread import RLock
from collections.abc import Callable
from copy import deepcopy
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from typing import Any, Protocol, TypeGuard

from c2hunter_analysis.pcap_index import StructuralInterfaceEntry, StructuralPacketEntry

from .pcap_offset_index import (
    CaptureSourceVersion,
    SourceIndexBinding,
    StructuralIndexSnapshot,
    structural_index_digest,
    validate_structural_index,
)
from .pcap_offset_index_queue import (
    IndexAdmission,
    LiveIndexTask,
    _mark_intent,
    eligible_live_segment,
    encode_task,
)
from .pcap_offset_index_queue import admit as admit_live_index
from .pcap_offset_index_queue import claim as claim_live_index
from .pcap_offset_index_queue import cleanup_terminal as cleanup_terminal_live_indexes
from .pcap_offset_index_queue import complete as complete_live_index
from .pcap_offset_index_queue import fail as fail_live_index
from .pcap_offset_index_queue import heartbeat as heartbeat_live_index
from .pcap_offset_index_queue import queue_depth as live_index_queue_depth
from .pcap_offset_index_queue import reconcile as reconcile_live_indexes
from .pcap_offset_index_queue import recover as recover_live_indexes
from .pcap_posting_index_queue import (
    PostingIndexIntent,
    PostingIndexIntentStatus,
    PostingIndexTaskSpec,
    PostingSourceKind,
)
from .pcap_posting_index_queue import _put_intent as put_posting_intent


class _LiveIndexRepositoryBackend(Protocol):
    _lock: RLock

    def get_job_summary(self, job_id: str) -> dict[str, Any] | None: ...

    def _posting_now(self) -> datetime: ...

    def get_posting_index_intent(
        self, source_kind: PostingSourceKind, source_id: str
    ) -> PostingIndexIntent | None: ...


class _SQLiteLiveIndexRepositoryBackend(_LiveIndexRepositoryBackend, Protocol):
    connection: sqlite3.Connection

    def _get(self, kind: str, object_id: str) -> dict[str, Any] | None: ...

    @staticmethod
    def _serialize(value: Any) -> str: ...


class _MemoryLiveIndexRepositoryBackend(_LiveIndexRepositoryBackend, Protocol):
    jobs: dict[str, dict[str, Any]]
    sensor_pcaps: dict[str, dict[str, Any]]
    capture_source_versions: dict[str, CaptureSourceVersion]
    structural_index_staging: dict[
        str, tuple[SourceIndexBinding, datetime, list[StructuralPacketEntry]]
    ]
    structural_index_generations: dict[str, StructuralIndexSnapshot]
    structural_index_owners: dict[tuple[str, str], str]
    live_segment_index_tasks: dict[str, LiveIndexTask]
    posting_index_intents: dict[tuple[str, str], PostingIndexIntent]


def _is_sqlite_live_index_backend(
    repository: _LiveIndexRepositoryBackend,
) -> TypeGuard[_SQLiteLiveIndexRepositoryBackend]:
    return isinstance(getattr(repository, "connection", None), sqlite3.Connection)


def _is_memory_live_index_backend(
    repository: _LiveIndexRepositoryBackend,
) -> TypeGuard[_MemoryLiveIndexRepositoryBackend]:
    return not hasattr(repository, "connection")


class LiveIndexOperations:
    def get_live_segment_index_metadata(
        self: _LiveIndexRepositoryBackend, source_id: str
    ) -> dict[str, Any] | None:
        """Return marked canonical metadata without retaining a repository lock."""
        with self._lock:
            if _is_sqlite_live_index_backend(self):
                segment = self._get("sensor_pcap", source_id)
                job = (
                    self._get("job", str(segment.get("analysis_job_id")))
                    if segment is not None
                    else None
                )
            else:
                if not _is_memory_live_index_backend(self):
                    raise TypeError("unsupported LIVE index repository backend")
                segment = deepcopy(self.sensor_pcaps.get(source_id))
                job = (
                    self.jobs.get(str(segment.get("analysis_job_id")))
                    if segment is not None
                    else None
                )
            if (
                segment is None
                or not segment.get("index_requested_at")
                or not eligible_live_segment(job, segment)
            ):
                return None
            return deepcopy(segment)

    def admit_live_segment_index(
        self, source_id: str, *, capacity: int, max_attempts: int
    ) -> IndexAdmission:
        return admit_live_index(self, source_id, capacity=capacity, max_attempts=max_attempts)

    def claim_live_segment_index(
        self, *, now: datetime, lease_seconds: int
    ) -> LiveIndexTask | None:
        return claim_live_index(self, now=now, lease_seconds=lease_seconds)

    def heartbeat_live_segment_index(
        self,
        source_id: str,
        *,
        attempt: int,
        lease_token: str,
        now: datetime,
        lease_seconds: int,
    ) -> bool:
        return heartbeat_live_index(
            self,
            source_id,
            attempt=attempt,
            lease_token=lease_token,
            now=now,
            lease_seconds=lease_seconds,
        )

    def complete_live_segment_index(
        self,
        source_id: str,
        *,
        attempt: int,
        lease_token: str,
        now: datetime | None = None,
    ) -> bool:
        return complete_live_index(
            self, source_id, attempt=attempt, lease_token=lease_token, now=now
        )

    def fail_live_segment_index(
        self,
        source_id: str,
        *,
        attempt: int,
        lease_token: str,
        transient: bool,
        error_code: str,
        now: datetime,
        retry_base_seconds: int,
    ) -> bool:
        return fail_live_index(
            self,
            source_id,
            attempt=attempt,
            lease_token=lease_token,
            transient=transient,
            error_code=error_code,
            now=now,
            retry_base_seconds=retry_base_seconds,
        )

    def recover_live_segment_indexes(self, *, now: datetime) -> int:
        return recover_live_indexes(self, now=now)

    def get_live_segment_index_queue_depth(self) -> dict[str, int]:
        return live_index_queue_depth(self)

    def cleanup_terminal_live_segment_indexes(self, *, before: datetime, limit: int) -> int:
        return cleanup_terminal_live_indexes(self, before=before, limit=limit)

    def reconcile_live_segment_indexes(
        self, *, capacity: int, max_attempts: int, limit: int
    ) -> int:
        return reconcile_live_indexes(
            self, capacity=capacity, max_attempts=max_attempts, limit=limit
        )

    def get_live_capture_source_version(
        self: _LiveIndexRepositoryBackend, source_id: str
    ) -> CaptureSourceVersion | None:
        if _is_sqlite_live_index_backend(self):
            row = self.connection.execute(
                "SELECT source_kind,source_id,object_key,source_version_id,source_size_bytes,"
                "source_sha256 FROM pcap_capture_source_versions "
                "WHERE source_kind='LIVE_SEGMENT' AND source_id=?",
                (source_id,),
            ).fetchone()
            return CaptureSourceVersion(*row) if row is not None else None
        if not _is_memory_live_index_backend(self):
            raise TypeError("unsupported LIVE index repository backend")
        return self.capture_source_versions.get(f"LIVE_SEGMENT:{source_id}")


def _source_changed(
    segment: dict[str, Any],
    job: dict[str, Any] | None,
    binding: SourceIndexBinding,
    source_version: CaptureSourceVersion,
    expected_key: str,
) -> bool:
    return (
        not eligible_live_segment(job, segment)
        or not segment.get("index_requested_at")
        or source_version
        != CaptureSourceVersion(
            "LIVE_SEGMENT",
            binding.source_id,
            expected_key,
            binding.source_version_id,
            binding.source_size_bytes,
            binding.source_sha256,
        )
        or int(segment.get("size_bytes", -1)) != binding.source_size_bytes
        or segment.get("sha256") != binding.source_sha256
    )


def _lease_changed(
    segment: dict[str, Any],
    binding: SourceIndexBinding,
    expected_key: str,
    task: LiveIndexTask,
    attempt: int,
    lease_token: str,
    now: datetime,
) -> bool:
    return (
        task.spec.source_kind != binding.source_kind
        or task.spec.source_id != binding.source_id
        or task.spec.sensor_id != segment.get("sensor_id")
        or task.spec.analysis_job_id != segment.get("analysis_job_id")
        or task.spec.object_key != expected_key
        or task.spec.source_size_bytes != binding.source_size_bytes
        or task.spec.source_sha256 != binding.source_sha256
        or task.status != "RUNNING"
        or task.attempt != attempt
        or task.lease_token != lease_token
        or task.lease_expires_at is None
        or task.lease_expires_at <= now
    )


def _read_staging(
    self: _LiveIndexRepositoryBackend, build_id: str
) -> tuple[SourceIndexBinding | None, datetime, tuple[StructuralPacketEntry, ...]]:
    if _is_sqlite_live_index_backend(self):
        generation = self.connection.execute(
            "SELECT binding,created_at FROM pcap_offset_index_generations "
            "WHERE build_id=? AND state='STAGING'",
            (build_id,),
        ).fetchone()
        packets = tuple(
            StructuralPacketEntry(**json.loads(row[0]))
            for row in self.connection.execute(
                "SELECT data FROM pcap_offset_index_packets WHERE build_id=? ORDER BY packet_index",
                (build_id,),
            ).fetchall()
        )
        created_at = (
            datetime.fromisoformat(generation[1]) if generation else datetime.now().astimezone()
        )
        stored_binding = SourceIndexBinding(**json.loads(generation[0])) if generation else None
    else:
        if not _is_memory_live_index_backend(self):
            raise TypeError("unsupported LIVE index repository backend")
        staged = self.structural_index_staging.get(build_id)
        stored_binding = staged[0] if staged else None
        created_at = staged[1] if staged else datetime.now().astimezone()
        packets = tuple(staged[2]) if staged else ()
    return stored_binding, created_at, packets


def _next_posting_intent(
    self: _LiveIndexRepositoryBackend,
    source_version: CaptureSourceVersion,
    snapshot: StructuralIndexSnapshot,
    posting_schema_version: int,
    posting_parser_contract_version: int,
    filter_contract_version: int,
) -> PostingIndexIntent | None:
    spec = replace(
        PostingIndexTaskSpec.from_binding(source_version, snapshot),
        posting_schema_version=posting_schema_version,
        posting_parser_contract_version=posting_parser_contract_version,
        filter_contract_version=filter_contract_version,
    )
    current = self.get_posting_index_intent(spec.source_kind, spec.source_id)
    if current is None or current.spec.identity != spec.identity:
        requested_at = self._posting_now()
        return PostingIndexIntent(
            spec,
            PostingIndexIntentStatus.PENDING,
            requested_at,
            requested_at,
        )
    return None


@dataclass(frozen=True, slots=True)
class LivePublication:
    build_id: str
    binding: SourceIndexBinding
    interfaces: tuple[StructuralInterfaceEntry, ...]
    packet_count: int
    source_version: CaptureSourceVersion
    attempt: int
    lease_token: str
    request_postings: bool
    posting_schema_version: int
    posting_parser_contract_version: int
    filter_contract_version: int


def _write_sqlite(
    self: _SQLiteLiveIndexRepositoryBackend,
    request: LivePublication,
    task: LiveIndexTask,
    now: datetime,
    snapshot: StructuralIndexSnapshot,
    posting_intent: PostingIndexIntent | None,
) -> bool:
    binding = request.binding
    build_id = request.build_id
    self.connection.execute(
        "INSERT INTO pcap_capture_source_versions("
        "source_kind,source_id,object_key,source_version_id,source_size_bytes,source_sha256"
        ") VALUES(?,?,?,?,?,?) ON CONFLICT(source_kind,source_id) DO NOTHING",
        (
            request.source_version.source_kind,
            request.source_version.source_id,
            request.source_version.object_key,
            request.source_version.source_version_id,
            request.source_version.source_size_bytes,
            request.source_version.source_sha256,
        ),
    )
    persisted_version = self.connection.execute(
        "SELECT source_kind,source_id,object_key,source_version_id,"
        "source_size_bytes,source_sha256 FROM pcap_capture_source_versions "
        "WHERE source_kind='LIVE_SEGMENT' AND source_id=?",
        (binding.source_id,),
    ).fetchone()
    if (
        persisted_version is None
        or CaptureSourceVersion(*persisted_version) != request.source_version
    ):
        return False
    self.connection.executemany(
        "INSERT INTO pcap_offset_index_interfaces(build_id,interface_ordinal,data) VALUES(?,?,?)",
        [
            (build_id, item.interface_ordinal, self._serialize(asdict(item)))
            for item in request.interfaces
        ],
    )
    self.connection.execute(
        "UPDATE pcap_offset_index_generations SET state='READY',packet_count=?,"
        "interface_count=?,index_sha256=? WHERE build_id=? AND state='STAGING'",
        (request.packet_count, len(request.interfaces), snapshot.index_sha256, build_id),
    )
    previous = self.connection.execute(
        "SELECT build_id FROM pcap_offset_index_owners WHERE source_kind=? AND source_id=?",
        (binding.source_kind, binding.source_id),
    ).fetchone()
    self.connection.execute(
        "INSERT INTO pcap_offset_index_owners("
        "source_kind,source_id,build_id) VALUES(?,?,?) "
        "ON CONFLICT(source_kind,source_id) "
        "DO UPDATE SET build_id=excluded.build_id",
        (binding.source_kind, binding.source_id, build_id),
    )
    if previous and previous[0] != build_id:
        self.connection.execute(
            "DELETE FROM pcap_offset_index_generations WHERE build_id=?", previous
        )
    completed = replace(
        task,
        status="COMPLETED",
        lease_token=None,
        lease_expires_at=None,
        updated_at=now,
    )
    cursor = self.connection.execute(
        "UPDATE pcap_offset_index_jobs SET status='COMPLETED',data=? "
        "WHERE source_kind='LIVE_SEGMENT' AND source_id=? AND status='RUNNING' "
        "AND json_extract(data,'$.attempt')=? "
        "AND json_extract(data,'$.lease_token')=? "
        "AND json_extract(data,'$.lease_expires_at')>?",
        (
            encode_task(completed),
            binding.source_id,
            request.attempt,
            request.lease_token,
            now.isoformat(),
        ),
    )
    if cursor.rowcount != 1:
        return False
    _mark_intent(self, binding.source_id, "COMPLETED")
    if posting_intent is not None:
        put_posting_intent(self, posting_intent)
    return True


def _commit_memory(
    self: _MemoryLiveIndexRepositoryBackend,
    request: LivePublication,
    task: LiveIndexTask,
    now: datetime,
    snapshot: StructuralIndexSnapshot,
    posting_intent: PostingIndexIntent | None,
) -> bool:
    binding = request.binding
    build_id = request.build_id
    # Marker creation is the only injected mapping operation in this branch;
    # perform it before publishing READY ownership or acknowledging the task.
    if posting_intent is not None:
        self.posting_index_intents[(binding.source_kind, binding.source_id)] = posting_intent
    self.capture_source_versions[f"LIVE_SEGMENT:{binding.source_id}"] = request.source_version
    previous = self.structural_index_owners.get((binding.source_kind, binding.source_id))
    self.structural_index_generations[build_id] = snapshot
    self.structural_index_owners[(binding.source_kind, binding.source_id)] = build_id
    self.structural_index_staging.pop(build_id, None)
    self.live_segment_index_tasks[binding.source_id] = replace(
        task,
        status="COMPLETED",
        lease_token=None,
        lease_expires_at=None,
        updated_at=now,
    )
    _mark_intent(self, binding.source_id, "COMPLETED")
    if previous and previous != build_id:
        self.structural_index_generations.pop(previous, None)
    return True


def _expected_object_key(segment: dict[str, Any] | None, binding: SourceIndexBinding) -> str:
    return (
        str(segment.get("object_key"))
        if segment and segment.get("object_key")
        else f"sensor-pcaps/{segment.get('sensor_id')}/{binding.source_id}.pcap"
        if segment
        else ""
    )


def publish_locked(
    self: _LiveIndexRepositoryBackend,
    request: LivePublication,
    read_task: Callable[[str], LiveIndexTask | None],
) -> bool:
    """The caller holds the repository lock; inspect the lease inside the writer transaction."""
    if _is_sqlite_live_index_backend(self):
        connection = self.connection
        # The instance lock cannot exclude other writers. A failed BEGIN gives us
        # no ownership of an existing caller transaction, so keep it outside try.
        connection.execute("BEGIN IMMEDIATE")
        try:
            segment = self._get("sensor_pcap", request.binding.source_id)
            published = _validate_and_publish(self, request, read_task, segment)
            if published:
                connection.commit()
            return published
        finally:
            if connection.in_transaction:
                connection.rollback()
    if not _is_memory_live_index_backend(self):
        raise TypeError("unsupported LIVE index repository backend")
    segment = self.sensor_pcaps.get(request.binding.source_id)
    return _validate_and_publish(self, request, read_task, segment)


def _validate_and_publish(
    self: _LiveIndexRepositoryBackend,
    request: LivePublication,
    read_task: Callable[[str], LiveIndexTask | None],
    segment: dict[str, Any] | None,
) -> bool:
    binding = request.binding
    job = self.get_job_summary(str(segment.get("analysis_job_id"))) if segment else None
    expected_key = _expected_object_key(segment, binding)
    task = read_task(binding.source_id)
    now = datetime.now(UTC)
    if (
        segment is None
        or _source_changed(segment, job, binding, request.source_version, expected_key)
        or task is None
        or _lease_changed(
            segment, binding, expected_key, task, request.attempt, request.lease_token, now
        )
    ):
        return False
    stored_binding, created_at, packets = _read_staging(self, request.build_id)
    snapshot = StructuralIndexSnapshot(
        request.build_id,
        binding,
        created_at,
        structural_index_digest(binding, request.interfaces, packets),
        request.interfaces,
        packets,
    )
    if (
        stored_binding != binding
        or len(packets) != request.packet_count
        or not validate_structural_index(snapshot)
    ):
        return False
    posting_intent = None
    if request.request_postings:
        posting_intent = _next_posting_intent(
            self,
            request.source_version,
            snapshot,
            request.posting_schema_version,
            request.posting_parser_contract_version,
            request.filter_contract_version,
        )
    if _is_sqlite_live_index_backend(self):
        return _write_sqlite(self, request, task, now, snapshot, posting_intent)
    if not _is_memory_live_index_backend(self):
        raise TypeError("unsupported LIVE index repository backend")
    return _commit_memory(self, request, task, now, snapshot, posting_intent)
