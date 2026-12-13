"""Posting index queue, reads and fenced publication for Memory and SQLite."""

from __future__ import annotations

import json
import sqlite3
from _thread import RLock
from collections.abc import Iterable
from copy import deepcopy
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, TypeGuard

from c2hunter_analysis.pcap_postings import (
    PostingChunk,
    PostingDimension,
    PostingGeneration,
    PostingQueryLimits,
)

from .pcap_offset_index import (
    CaptureSourceVersion,
    StructuralIndexParentIdentity,
    StructuralIndexSnapshot,
)
from .pcap_posting_index import (
    PostingIndexAvailability,
    PostingIndexBinding,
    PostingIndexIdentity,
    PostingIndexIdentityLookup,
    PostingIndexLookup,
    PostingIndexSnapshot,
    posting_index_identity,
    posting_index_identity_availability,
    validate_posting_index,
)
from .pcap_posting_index_queue import (
    PostingIndexAdmission,
    PostingIndexIntent,
    PostingIndexIntentStatus,
    PostingIndexTask,
    PostingIndexTaskSpec,
    PostingIndexTaskStatus,
    PostingSourceKind,
    is_posting_source_kind,
)
from .pcap_posting_index_queue import _encode as encode_posting_lifecycle
from .pcap_posting_index_queue import admit as admit_posting_task
from .pcap_posting_index_queue import claim as claim_posting_task
from .pcap_posting_index_queue import cleanup_terminal as cleanup_terminal_posting_tasks
from .pcap_posting_index_queue import fail as fail_posting_task
from .pcap_posting_index_queue import heartbeat as heartbeat_posting_task
from .pcap_posting_index_queue import owns_unexpired as owns_unexpired_posting_task
from .pcap_posting_index_queue import queue_depth as posting_queue_depth
from .pcap_posting_index_queue import reconcile as reconcile_posting_tasks
from .pcap_posting_index_queue import recover as recover_posting_tasks
from .pcap_posting_index_queue import request as request_posting_task
from .pcap_posting_index_queue import request_backfill as request_posting_backfill


def _posting_generation_metadata(generation: PostingGeneration) -> str:
    return json.dumps(
        {
            "schema_version": generation.schema_version,
            "parser_contract_version": generation.parser_contract_version,
            "filter_contract_version": generation.filter_contract_version,
            "packet_count": generation.packet_count,
            "supported_count": generation.supported_count,
            "membership_count": generation.membership_count,
            "distinct_key_count": generation.distinct_key_count,
            "chunk_count": len(generation.chunks),
            "encoded_byte_count": generation.encoded_byte_count,
            "complete_dimensions": sorted(item.value for item in generation.complete_dimensions),
            "digest": generation.digest,
            "binding_document": generation.binding_document.hex(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _posting_generation_from_metadata(
    metadata: str, chunks: tuple[PostingChunk, ...]
) -> PostingGeneration:
    value = json.loads(metadata)
    return PostingGeneration(
        int(value["schema_version"]),
        int(value["parser_contract_version"]),
        int(value["filter_contract_version"]),
        int(value["packet_count"]),
        int(value["supported_count"]),
        int(value["membership_count"]),
        int(value["distinct_key_count"]),
        int(value["encoded_byte_count"]),
        frozenset(PostingDimension(item) for item in value["complete_dimensions"]),
        chunks,
        str(value["digest"]),
        bytes.fromhex(str(value["binding_document"])),
    )


def _posting_identity_from_metadata(
    build_id: object,
    binding: object,
    created_at: object,
    metadata: object,
) -> PostingIndexIdentity:
    if (
        not isinstance(build_id, str)
        or not isinstance(binding, str)
        or not isinstance(created_at, str)
        or not isinstance(metadata, str)
    ):
        raise TypeError("posting identity metadata has invalid storage types")
    value = json.loads(metadata)
    integer_fields = (
        "schema_version",
        "parser_contract_version",
        "filter_contract_version",
        "packet_count",
        "supported_count",
        "membership_count",
        "distinct_key_count",
        "chunk_count",
        "encoded_byte_count",
    )
    if any(type(value.get(field)) is not int for field in integer_fields):
        raise TypeError("posting identity numeric metadata is invalid")
    dimensions = value.get("complete_dimensions")
    if not isinstance(dimensions, list) or not all(isinstance(item, str) for item in dimensions):
        raise TypeError("posting identity dimensions are invalid")
    digest = value.get("digest")
    binding_document = value.get("binding_document")
    if not isinstance(digest, str) or not isinstance(binding_document, str):
        raise TypeError("posting identity digest metadata is invalid")
    return PostingIndexIdentity(
        build_id,
        PostingIndexBinding(**json.loads(binding)),
        datetime.fromisoformat(created_at),
        value["schema_version"],
        value["parser_contract_version"],
        value["filter_contract_version"],
        value["packet_count"],
        value["supported_count"],
        value["membership_count"],
        value["distinct_key_count"],
        value["chunk_count"],
        value["encoded_byte_count"],
        tuple(sorted(dimensions)),
        digest,
        bytes.fromhex(binding_document),
    )


def _posting_chunks_from_rows(rows: Iterable[tuple[Any, ...]]) -> tuple[PostingChunk, ...]:
    return tuple(
        PostingChunk(
            PostingDimension(str(row[0])),
            bytes(row[1]),
            int(row[2]),
            int(row[3]),
            int(row[4]),
            int(row[5]),
            bytes(row[6]),
        )
        for row in rows
    )


def _posting_task_matches_snapshot(
    task: PostingIndexTask | None, snapshot: PostingIndexSnapshot
) -> bool:
    try:
        expected = PostingIndexTaskSpec(**asdict(snapshot.binding))
    except (TypeError, ValueError):
        return False
    return task is not None and task.spec == expected


def _aware_posting_time(value: datetime, *, field: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"posting {field} must be timezone-aware")
    return value.astimezone(UTC)


class _PostingIndexRepositoryBackend(Protocol):
    _lock: RLock

    def _posting_now(self) -> datetime: ...

    def get_posting_index_task(
        self, source_kind: PostingSourceKind, source_id: str
    ) -> PostingIndexTask | None: ...

    def get_posting_index_intent(
        self, source_kind: PostingSourceKind, source_id: str
    ) -> PostingIndexIntent | None: ...


class _SQLitePostingIndexRepositoryBackend(_PostingIndexRepositoryBackend, Protocol):
    connection: sqlite3.Connection


class _MemoryPostingIndexRepositoryBackend(_PostingIndexRepositoryBackend, Protocol):
    capture_source_versions: dict[str, CaptureSourceVersion]
    structural_index_generations: dict[str, StructuralIndexSnapshot]
    structural_index_owners: dict[tuple[str, str], str]
    posting_index_staging: dict[
        str, tuple[PostingIndexSnapshot, int, str, str | None, list[PostingChunk]]
    ]
    posting_index_generations: dict[str, PostingIndexSnapshot]
    posting_index_owners: dict[tuple[str, str, str], str]
    posting_index_intents: dict[tuple[str, str], PostingIndexIntent]
    posting_index_tasks: dict[tuple[str, str], PostingIndexTask]


def _is_sqlite_posting_index_backend(
    repository: _PostingIndexRepositoryBackend,
) -> TypeGuard[_SQLitePostingIndexRepositoryBackend]:
    return isinstance(getattr(repository, "connection", None), sqlite3.Connection)


def _is_memory_posting_index_backend(
    repository: _PostingIndexRepositoryBackend,
) -> TypeGuard[_MemoryPostingIndexRepositoryBackend]:
    return not hasattr(repository, "connection")


class PostingIndexQueueRepositoryMixin:
    _lock: RLock

    def _posting_now(self) -> datetime:
        raise NotImplementedError

    def request_posting_index(
        self,
        source_version: CaptureSourceVersion,
        parent: StructuralIndexSnapshot,
        *,
        requested_at: datetime | None = None,
    ) -> PostingIndexIntent | None:
        return request_posting_task(self, source_version, parent, requested_at=requested_at)

    def request_posting_index_backfill(self, *, limit: int) -> int:
        return request_posting_backfill(self, limit=limit)

    def get_posting_index_intent(
        self, source_kind: PostingSourceKind, source_id: str
    ) -> PostingIndexIntent | None:
        from .pcap_posting_index_queue import _get_intent

        with self._lock:
            return _get_intent(self, source_kind, source_id)

    def admit_posting_index(
        self,
        source_kind: PostingSourceKind,
        source_id: str,
        *,
        capacity: int,
        max_attempts: int,
        now: datetime | None = None,
    ) -> PostingIndexAdmission:
        return admit_posting_task(
            self, source_kind, source_id, capacity=capacity, max_attempts=max_attempts, now=now
        )

    def get_posting_index_task(
        self, source_kind: PostingSourceKind, source_id: str
    ) -> PostingIndexTask | None:
        from .pcap_posting_index_queue import _get_task

        with self._lock:
            return _get_task(self, source_kind, source_id)

    def claim_posting_index(
        self, *, now: datetime | None = None, lease_seconds: int
    ) -> PostingIndexTask | None:
        return claim_posting_task(self, now=now, lease_seconds=lease_seconds)

    def heartbeat_posting_index(
        self,
        source_kind: PostingSourceKind,
        source_id: str,
        *,
        attempt: int,
        lease_token: str,
        now: datetime | None = None,
        lease_seconds: int,
    ) -> bool:
        return heartbeat_posting_task(
            self,
            source_kind,
            source_id,
            attempt=attempt,
            lease_token=lease_token,
            now=now,
            lease_seconds=lease_seconds,
        )

    def fail_posting_index(
        self,
        source_kind: PostingSourceKind,
        source_id: str,
        *,
        attempt: int,
        lease_token: str,
        transient: bool,
        error_code: str,
        now: datetime | None = None,
        retry_base_seconds: int,
    ) -> bool:
        return fail_posting_task(
            self,
            source_kind,
            source_id,
            attempt=attempt,
            lease_token=lease_token,
            transient=transient,
            error_code=error_code,
            now=now,
            retry_base_seconds=retry_base_seconds,
        )

    def recover_posting_indexes(self, *, now: datetime | None = None) -> int:
        return recover_posting_tasks(self, now=now)

    def reconcile_posting_indexes(
        self,
        *,
        capacity: int,
        max_attempts: int,
        limit: int,
        now: datetime | None = None,
    ) -> int:
        return reconcile_posting_tasks(
            self, capacity=capacity, max_attempts=max_attempts, limit=limit, now=now
        )

    def get_posting_index_queue_depth(self) -> dict[str, int]:
        return posting_queue_depth(self)

    def cleanup_terminal_posting_indexes(self, *, max_age_seconds: int, limit: int) -> int:
        return cleanup_terminal_posting_tasks(self, max_age_seconds=max_age_seconds, limit=limit)

    def cleanup_stale_posting_indexes(
        self: _PostingIndexRepositoryBackend,
        *,
        max_age_seconds: int,
        limit: int,
    ) -> int:
        if limit <= 0 or max_age_seconds <= 0:
            raise ValueError("posting staging cleanup bounds must be positive")
        current = _aware_posting_time(self._posting_now(), field="cleanup time")
        cutoff = current - timedelta(seconds=max_age_seconds)
        with self._lock:
            if _is_sqlite_posting_index_backend(self):
                self.connection.execute("BEGIN IMMEDIATE")
                try:
                    rows = self.connection.execute(
                        "SELECT g.build_id FROM pcap_posting_index_generations g "
                        "WHERE g.state='STAGING' AND g.created_at<? "
                        "AND NOT EXISTS (SELECT 1 FROM pcap_posting_index_owners o "
                        "WHERE o.build_id=g.build_id) AND NOT EXISTS ("
                        "SELECT 1 FROM pcap_posting_index_jobs j WHERE "
                        "j.source_kind=g.source_kind AND j.source_id=g.source_id "
                        "AND j.parent_structural_build_id=g.parent_structural_build_id "
                        "AND j.status='RUNNING' AND j.attempt=g.builder_attempt "
                        "AND j.lease_token=g.lease_token AND j.lease_expires_at>?) "
                        "ORDER BY g.created_at,g.build_id LIMIT ?",
                        (cutoff.isoformat(), current.isoformat(), limit),
                    ).fetchall()
                    self.connection.executemany(
                        "DELETE FROM pcap_posting_index_generations "
                        "WHERE build_id=? AND state='STAGING'",
                        rows,
                    )
                    self.connection.commit()
                    return len(rows)
                except Exception:
                    self.connection.rollback()
                    raise
            if not _is_memory_posting_index_backend(self):
                raise TypeError("unsupported posting index repository backend")
            owners = set(self.posting_index_owners.values())
            selected = sorted(
                (
                    (staged[0].created_at, build_id)
                    for build_id, staged in self.posting_index_staging.items()
                    if staged[0].created_at < cutoff
                    and build_id not in owners
                    and not owns_unexpired_posting_task(
                        self.posting_index_tasks.get(
                            (staged[0].binding.source_kind, staged[0].binding.source_id)
                        ),
                        attempt=staged[1],
                        lease_token=staged[2],
                        now=current,
                    )
                )
            )[:limit]
            for _created_at, build_id in selected:
                self.posting_index_staging.pop(build_id, None)
            return len(selected)


class PostingIndexRepositoryMixin:
    """Additive Phase-A STAGING/READY posting repository contract.

    Publication here is an internal synchronous Phase-A seam. Durable task lease
    ownership and worker CAS deliberately remain Phase B responsibilities.
    """

    def begin_posting_index(
        self: _PostingIndexRepositoryBackend,
        snapshot: PostingIndexSnapshot,
        *,
        attempt: int,
        lease_token: str,
        now: datetime | None = None,
    ) -> None:
        if not lease_token or attempt <= 0:
            raise ValueError("posting task lease is required")
        # ``now`` is compatibility-only; durable creation time is repository-owned.
        staged_at = _aware_posting_time(self._posting_now(), field="begin time")
        if not is_posting_source_kind(snapshot.binding.source_kind):
            raise ValueError("posting source kind is invalid")
        key = (
            snapshot.binding.source_kind,
            snapshot.binding.source_id,
            snapshot.binding.parent_structural_build_id,
        )
        with self._lock:
            if _is_sqlite_posting_index_backend(self):
                self.connection.execute("BEGIN IMMEDIATE")
                try:
                    task = self.get_posting_index_task(key[0], key[1])
                    if not owns_unexpired_posting_task(
                        task,
                        attempt=attempt,
                        lease_token=lease_token,
                        now=self._posting_now(),
                    ) or not _posting_task_matches_snapshot(task, snapshot):
                        self.connection.rollback()
                        raise ValueError("posting task lease is not current")
                    owner = self.connection.execute(
                        "SELECT build_id FROM pcap_posting_index_owners "
                        "WHERE source_kind=? AND source_id=? AND parent_structural_build_id=?",
                        key,
                    ).fetchone()
                    self.connection.execute(
                        "INSERT INTO pcap_posting_index_generations("
                        "build_id,source_kind,source_id,parent_structural_build_id,state,binding,"
                        "created_at,generation_metadata,builder_attempt,lease_token,"
                        "expected_owner_build_id) VALUES(?,?,?,?,'STAGING',?,?,?,?,?,?)",
                        (
                            snapshot.build_id,
                            *key,
                            json.dumps(
                                asdict(snapshot.binding), sort_keys=True, separators=(",", ":")
                            ),
                            staged_at.isoformat(),
                            _posting_generation_metadata(snapshot.generation),
                            attempt,
                            lease_token,
                            str(owner[0]) if owner else None,
                        ),
                    )
                    self.connection.commit()
                    return
                except Exception:
                    self.connection.rollback()
                    raise
            if not _is_memory_posting_index_backend(self):
                raise TypeError("unsupported posting index repository backend")
            task = self.get_posting_index_task(key[0], key[1])
            if not owns_unexpired_posting_task(
                task,
                attempt=attempt,
                lease_token=lease_token,
                now=self._posting_now(),
            ) or not _posting_task_matches_snapshot(task, snapshot):
                raise ValueError("posting task lease is not current")
            owner = self.posting_index_owners.get(key)
            metadata_generation = replace(snapshot.generation, chunks=())
            metadata_snapshot = replace(
                snapshot, created_at=staged_at, generation=metadata_generation
            )
            self.posting_index_staging[snapshot.build_id] = (
                metadata_snapshot,
                attempt,
                lease_token,
                owner,
                [],
            )

    def stage_posting_index_chunks(
        self: _PostingIndexRepositoryBackend,
        build_id: str,
        chunks: tuple[PostingChunk, ...],
        *,
        source_kind: PostingSourceKind,
        source_id: str,
        attempt: int,
        lease_token: str,
        now: datetime | None = None,
    ) -> None:
        with self._lock:
            if _is_sqlite_posting_index_backend(self):
                self.connection.execute("BEGIN IMMEDIATE")
                try:
                    task = self.get_posting_index_task(source_kind, source_id)
                    generation = self.connection.execute(
                        "SELECT builder_attempt,lease_token FROM pcap_posting_index_generations "
                        "WHERE build_id=? AND source_kind=? AND source_id=? AND state='STAGING'",
                        (build_id, source_kind, source_id),
                    ).fetchone()
                    if not owns_unexpired_posting_task(
                        task,
                        attempt=attempt,
                        lease_token=lease_token,
                        now=self._posting_now(),
                    ) or generation != (attempt, lease_token):
                        self.connection.rollback()
                        raise ValueError("posting task lease is not current")
                    self.connection.executemany(
                        "INSERT INTO pcap_posting_index_chunks("
                        "build_id,dimension,canonical_value,chunk_ordinal,first_packet_index,"
                        "last_packet_index,membership_count,encoded_ordinals) "
                        "VALUES(?,?,?,?,?,?,?,?)",
                        [
                            (
                                build_id,
                                item.dimension.value,
                                sqlite3.Binary(item.value),
                                item.chunk_ordinal,
                                item.first_packet_index,
                                item.last_packet_index,
                                item.count,
                                sqlite3.Binary(item.encoded_ordinals),
                            )
                            for item in chunks
                        ],
                    )
                    self.connection.commit()
                    return
                except Exception:
                    self.connection.rollback()
                    raise
            if not _is_memory_posting_index_backend(self):
                raise TypeError("unsupported posting index repository backend")
            staged = self.posting_index_staging.get(build_id)
            task = self.get_posting_index_task(source_kind, source_id)
            if (
                staged is None
                or staged[1:3] != (attempt, lease_token)
                or staged[0].binding.source_kind != source_kind
                or staged[0].binding.source_id != source_id
                or not owns_unexpired_posting_task(
                    task,
                    attempt=attempt,
                    lease_token=lease_token,
                    now=self._posting_now(),
                )
            ):
                raise ValueError("posting task lease is not current")
            snapshot, stored_attempt, token, expected_owner, stored = staged
            stored.extend(chunks)
            self.posting_index_staging[build_id] = (
                snapshot,
                stored_attempt,
                token,
                expected_owner,
                stored,
            )

    def publish_posting_index(
        self: _PostingIndexRepositoryBackend,
        build_id: str,
        *,
        source_version: CaptureSourceVersion,
        parent: StructuralIndexSnapshot,
        attempt: int,
        lease_token: str,
        now: datetime | None = None,
    ) -> bool:
        if not is_posting_source_kind(source_version.source_kind):
            return False
        key = (source_version.source_kind, source_version.source_id, parent.build_id)
        with self._lock:
            authoritative_now = _aware_posting_time(self._posting_now(), field="publication time")
            if _is_sqlite_posting_index_backend(self):
                return _publish_sqlite(
                    self,
                    build_id,
                    source_version,
                    parent,
                    attempt,
                    lease_token,
                    key,
                    authoritative_now,
                )
            if not _is_memory_posting_index_backend(self):
                raise TypeError("unsupported posting index repository backend")
            return _publish_memory(
                self, build_id, source_version, parent, attempt, lease_token, key, authoritative_now
            )

    def get_posting_index_identity(
        self: _PostingIndexRepositoryBackend,
        source_version: CaptureSourceVersion,
        parent: StructuralIndexParentIdentity,
    ) -> PostingIndexIdentityLookup:
        key = (source_version.source_kind, source_version.source_id, parent.build_id)
        with self._lock:
            if _is_sqlite_posting_index_backend(self):
                row = self.connection.execute(
                    "SELECT owner.build_id,generation.binding,generation.created_at,"
                    "generation.generation_metadata,generation.state FROM "
                    "pcap_posting_index_owners AS owner LEFT JOIN "
                    "pcap_posting_index_generations AS generation ON "
                    "generation.build_id=owner.build_id WHERE owner.source_kind=? AND "
                    "owner.source_id=? AND owner.parent_structural_build_id=? LIMIT 1",
                    key,
                ).fetchone()
                if row is None:
                    return PostingIndexIdentityLookup(PostingIndexAvailability.MISSING)
                if row[1] is None or row[4] != "READY":
                    return PostingIndexIdentityLookup(PostingIndexAvailability.CORRUPT)
                try:
                    identity = _posting_identity_from_metadata(*row[:4])
                except (KeyError, TypeError, ValueError, json.JSONDecodeError):
                    return PostingIndexIdentityLookup(PostingIndexAvailability.CORRUPT)
            else:
                if not _is_memory_posting_index_backend(self):
                    raise TypeError("unsupported posting index repository backend")
                owner_id = self.posting_index_owners.get(key)
                if owner_id is None:
                    return PostingIndexIdentityLookup(PostingIndexAvailability.MISSING)
                snapshot = self.posting_index_generations.get(owner_id)
                if snapshot is None or snapshot.build_id != owner_id:
                    return PostingIndexIdentityLookup(PostingIndexAvailability.CORRUPT)
                identity = posting_index_identity(snapshot)
            availability = posting_index_identity_availability(
                identity, source_version=source_version, parent=parent
            )
            return PostingIndexIdentityLookup(
                availability,
                identity if availability is PostingIndexAvailability.READY else None,
            )

    def get_posting_index(
        self: _PostingIndexRepositoryBackend,
        source_version: CaptureSourceVersion,
        parent: StructuralIndexSnapshot,
        limits: PostingQueryLimits | None = None,
    ) -> PostingIndexLookup:
        key = (source_version.source_kind, source_version.source_id, parent.build_id)
        with self._lock:
            if _is_sqlite_posting_index_backend(self):
                owner = self.connection.execute(
                    "SELECT build_id FROM pcap_posting_index_owners "
                    "WHERE source_kind=? AND source_id=? AND parent_structural_build_id=?",
                    key,
                ).fetchone()
                if owner is None:
                    return PostingIndexLookup(PostingIndexAvailability.MISSING)
                generation_row = self.connection.execute(
                    "SELECT binding,created_at,generation_metadata,state "
                    "FROM pcap_posting_index_generations WHERE build_id=?",
                    (owner[0],),
                ).fetchone()
                if generation_row is None or generation_row[3] != "READY":
                    return PostingIndexLookup(PostingIndexAvailability.CORRUPT)
                try:
                    metadata = json.loads(generation_row[2])
                    metadata_chunk_count = metadata.get("chunk_count")
                    if metadata_chunk_count is None:
                        counted = self.connection.execute(
                            "SELECT COUNT(*) FROM pcap_posting_index_chunks WHERE build_id=?",
                            (owner[0],),
                        ).fetchone()
                        if counted is None:
                            return PostingIndexLookup(PostingIndexAvailability.CORRUPT)
                        chunk_count = int(counted[0])
                    else:
                        chunk_count = int(metadata_chunk_count)
                    if limits is not None and chunk_count > limits.max_directory_chunks:
                        return PostingIndexLookup(PostingIndexAvailability.RESOURCE_LIMIT)
                    chunk_limit = (
                        limits.max_directory_chunks + 1 if limits is not None else chunk_count + 1
                    )
                    rows = self.connection.execute(
                        "SELECT dimension,canonical_value,chunk_ordinal,first_packet_index,"
                        "last_packet_index,membership_count,encoded_ordinals "
                        "FROM pcap_posting_index_chunks WHERE build_id=? "
                        "ORDER BY dimension,canonical_value,chunk_ordinal LIMIT ?",
                        (owner[0], chunk_limit),
                    ).fetchall()
                    if len(rows) > chunk_count or (
                        limits is not None and len(rows) > limits.max_directory_chunks
                    ):
                        return PostingIndexLookup(PostingIndexAvailability.RESOURCE_LIMIT)
                    snapshot = PostingIndexSnapshot(
                        str(owner[0]),
                        PostingIndexBinding(**json.loads(generation_row[0])),
                        datetime.fromisoformat(generation_row[1]),
                        _posting_generation_from_metadata(
                            generation_row[2], _posting_chunks_from_rows(rows)
                        ),
                    )
                except (KeyError, TypeError, ValueError, json.JSONDecodeError):
                    return PostingIndexLookup(PostingIndexAvailability.CORRUPT)
            else:
                if not _is_memory_posting_index_backend(self):
                    raise TypeError("unsupported posting index repository backend")
                owner_id = self.posting_index_owners.get(key)
                if owner_id is None:
                    return PostingIndexLookup(PostingIndexAvailability.MISSING)
                memory_snapshot = self.posting_index_generations.get(owner_id)
                if memory_snapshot is None:
                    return PostingIndexLookup(PostingIndexAvailability.CORRUPT)
                if (
                    limits is not None
                    and len(memory_snapshot.generation.chunks) > limits.max_directory_chunks
                ):
                    return PostingIndexLookup(PostingIndexAvailability.RESOURCE_LIMIT)
                snapshot = memory_snapshot
            if snapshot.binding != PostingIndexBinding(
                source_version.source_kind,
                source_version.source_id,
                source_version.source_version_id,
                source_version.source_size_bytes,
                source_version.source_sha256,
                parent.binding.capture_format,
                parent.build_id,
                parent.index_sha256,
                parent.binding.schema_version,
                parent.binding.parser_contract_version,
            ):
                return PostingIndexLookup(PostingIndexAvailability.STALE)
            if not validate_posting_index(snapshot, source_version=source_version, parent=parent):
                return PostingIndexLookup(PostingIndexAvailability.CORRUPT)
            return PostingIndexLookup(PostingIndexAvailability.READY, snapshot)

    def abort_posting_index(
        self: _PostingIndexRepositoryBackend,
        build_id: str,
        *,
        source_kind: PostingSourceKind,
        source_id: str,
        parent_structural_build_id: str,
        attempt: int,
        lease_token: str,
    ) -> bool:
        if not is_posting_source_kind(source_kind) or attempt <= 0 or not lease_token:
            return False
        key = (source_kind, source_id)
        with self._lock:
            authoritative_now = self._posting_now()
            if _is_sqlite_posting_index_backend(self):
                self.connection.execute("BEGIN IMMEDIATE")
                try:
                    task = self.get_posting_index_task(*key)
                    intent = self.get_posting_index_intent(*key)
                    generation = self.connection.execute(
                        "SELECT source_kind,source_id,parent_structural_build_id,state,"
                        "builder_attempt,lease_token FROM pcap_posting_index_generations "
                        "WHERE build_id=?",
                        (build_id,),
                    ).fetchone()
                    eligible = (
                        owns_unexpired_posting_task(
                            task,
                            attempt=attempt,
                            lease_token=lease_token,
                            now=authoritative_now,
                        )
                        and task is not None
                        and intent is not None
                        and task.spec.identity == intent.spec.identity
                        and task.spec.parent_structural_build_id == parent_structural_build_id
                        and intent.spec.parent_structural_build_id == parent_structural_build_id
                        and intent.status
                        in {PostingIndexIntentStatus.PENDING, PostingIndexIntentStatus.DEFERRED}
                        and generation
                        == (
                            source_kind,
                            source_id,
                            parent_structural_build_id,
                            "STAGING",
                            attempt,
                            lease_token,
                        )
                    )
                    if not eligible:
                        self.connection.rollback()
                        return False
                    deleted = self.connection.execute(
                        "DELETE FROM pcap_posting_index_generations "
                        "WHERE build_id=? AND source_kind=? AND source_id=? "
                        "AND parent_structural_build_id=? AND state='STAGING' "
                        "AND builder_attempt=? AND lease_token=?",
                        (
                            build_id,
                            source_kind,
                            source_id,
                            parent_structural_build_id,
                            attempt,
                            lease_token,
                        ),
                    )
                    if deleted.rowcount != 1:
                        self.connection.rollback()
                        return False
                    self.connection.commit()
                    return True
                except Exception:
                    self.connection.rollback()
                    raise
            if not _is_memory_posting_index_backend(self):
                raise TypeError("unsupported posting index repository backend")
            task = self.posting_index_tasks.get(key)
            intent = self.posting_index_intents.get(key)
            staged = self.posting_index_staging.get(build_id)
            if (
                not owns_unexpired_posting_task(
                    task,
                    attempt=attempt,
                    lease_token=lease_token,
                    now=authoritative_now,
                )
                or task is None
                or intent is None
                or task.spec.identity != intent.spec.identity
                or task.spec.parent_structural_build_id != parent_structural_build_id
                or intent.spec.parent_structural_build_id != parent_structural_build_id
                or intent.status
                not in {PostingIndexIntentStatus.PENDING, PostingIndexIntentStatus.DEFERRED}
                or staged is None
                or staged[0].binding.source_kind != source_kind
                or staged[0].binding.source_id != source_id
                or staged[0].binding.parent_structural_build_id != parent_structural_build_id
                or staged[1:3] != (attempt, lease_token)
            ):
                return False
            self.posting_index_staging.pop(build_id)
            return True


def _sqlite_binding_changed(
    source_row: tuple[Any, ...] | None,
    structural_owner: tuple[Any, ...] | None,
    parent_row: tuple[Any, ...] | None,
    source_version: CaptureSourceVersion,
    parent: StructuralIndexSnapshot,
) -> bool:
    return (
        source_row is None
        or CaptureSourceVersion(*source_row) != source_version
        or structural_owner is None
        or str(structural_owner[0]) != parent.build_id
        or parent_row != (parent.index_sha256, "READY")
    )


def _commit_sqlite_generation(
    self: _SQLitePostingIndexRepositoryBackend,
    build_id: str,
    key: tuple[PostingSourceKind, str, str],
    authoritative_now: datetime,
    task: PostingIndexTask,
    intent: PostingIndexIntent,
    attempt: int,
    lease_token: str,
    current_owner: str | None,
) -> bool:
    generation_cas = self.connection.execute(
        "UPDATE pcap_posting_index_generations SET state='READY' "
        "WHERE build_id=? AND state='STAGING'",
        (build_id,),
    )
    owner_cas = self.connection.execute(
        "INSERT INTO pcap_posting_index_owners("
        "source_kind,source_id,parent_structural_build_id,build_id) "
        "VALUES(?,?,?,?) "
        "ON CONFLICT(source_kind,source_id,parent_structural_build_id) "
        "DO UPDATE SET build_id=excluded.build_id",
        (*key, build_id),
    )
    if current_owner and current_owner != build_id:
        self.connection.execute(
            "DELETE FROM pcap_posting_index_generations WHERE build_id=?",
            (current_owner,),
        )
    completed_task = replace(
        task,
        status=PostingIndexTaskStatus.COMPLETED,
        lease_token=None,
        lease_expires_at=None,
        updated_at=authoritative_now,
        error_code=None,
    )
    completed_intent = replace(
        intent,
        status=PostingIndexIntentStatus.COMPLETED,
        updated_at=authoritative_now,
        published_build_id=build_id,
        error_code=None,
    )
    task_cas = self.connection.execute(
        "UPDATE pcap_posting_index_jobs SET status='COMPLETED',lease_token=NULL,"
        "lease_expires_at=NULL,updated_at=?,data=? WHERE "
        "source_kind=? AND source_id=? "
        "AND parent_structural_build_id=? AND status='RUNNING' AND attempt=? "
        "AND lease_token=? AND lease_expires_at>?",
        (
            authoritative_now.isoformat(),
            encode_posting_lifecycle(completed_task),
            key[0],
            key[1],
            key[2],
            attempt,
            lease_token,
            authoritative_now.isoformat(),
        ),
    )
    intent_cas = self.connection.execute(
        "UPDATE pcap_posting_index_intents SET "
        "status='COMPLETED',updated_at=?,data=? "
        "WHERE source_kind=? AND source_id=? AND parent_structural_build_id=? "
        "AND status IN ('PENDING','DEFERRED')",
        (
            authoritative_now.isoformat(),
            encode_posting_lifecycle(completed_intent),
            key[0],
            key[1],
            key[2],
        ),
    )
    if any(cursor.rowcount != 1 for cursor in (generation_cas, owner_cas, task_cas, intent_cas)):
        self.connection.rollback()
        return False
    self.connection.commit()
    return True


def _publish_sqlite(
    self: _SQLitePostingIndexRepositoryBackend,
    build_id: str,
    source_version: CaptureSourceVersion,
    parent: StructuralIndexSnapshot,
    attempt: int,
    lease_token: str,
    key: tuple[PostingSourceKind, str, str],
    authoritative_now: datetime,
) -> bool:
    self.connection.execute("BEGIN IMMEDIATE")
    try:
        generation_row = self.connection.execute(
            "SELECT binding,created_at,generation_metadata,builder_attempt,lease_token,"
            "expected_owner_build_id FROM pcap_posting_index_generations "
            "WHERE build_id=? AND state='STAGING'",
            (build_id,),
        ).fetchone()
        task = self.get_posting_index_task(key[0], key[1])
        intent = self.get_posting_index_intent(key[0], key[1])
        source_row = self.connection.execute(
            "SELECT source_kind,source_id,object_key,source_version_id,"
            "source_size_bytes,source_sha256 FROM pcap_capture_source_versions "
            "WHERE source_kind=? AND source_id=?",
            key[:2],
        ).fetchone()
        structural_owner = self.connection.execute(
            "SELECT build_id FROM pcap_offset_index_owners WHERE source_kind=? AND source_id=?",
            key[:2],
        ).fetchone()
        parent_row = self.connection.execute(
            "SELECT index_sha256,state FROM pcap_offset_index_generations WHERE build_id=?",
            (parent.build_id,),
        ).fetchone()
        owner = self.connection.execute(
            "SELECT build_id FROM pcap_posting_index_owners "
            "WHERE source_kind=? AND source_id=? AND parent_structural_build_id=?",
            key,
        ).fetchone()
        if generation_row is None:
            self.connection.rollback()
            return False
        expected_owner = generation_row[5]
        current_owner = str(owner[0]) if owner else None
        if (
            int(generation_row[3]) != attempt
            or str(generation_row[4]) != lease_token
            or not owns_unexpired_posting_task(
                task,
                attempt=attempt,
                lease_token=lease_token,
                now=authoritative_now,
            )
            or intent is None
            or task is None
            or intent.spec.identity != task.spec.identity
            or intent.spec.parent_structural_build_id != parent.build_id
            or expected_owner != current_owner
            or _sqlite_binding_changed(
                source_row, structural_owner, parent_row, source_version, parent
            )
        ):
            self.connection.rollback()
            return False
        rows = self.connection.execute(
            "SELECT dimension,canonical_value,chunk_ordinal,first_packet_index,"
            "last_packet_index,membership_count,encoded_ordinals "
            "FROM pcap_posting_index_chunks WHERE build_id=? "
            "ORDER BY dimension,canonical_value,chunk_ordinal",
            (build_id,),
        ).fetchall()
        snapshot = PostingIndexSnapshot(
            build_id,
            PostingIndexBinding(**json.loads(generation_row[0])),
            datetime.fromisoformat(generation_row[1]),
            _posting_generation_from_metadata(generation_row[2], _posting_chunks_from_rows(rows)),
        )
        if not validate_posting_index(snapshot, source_version=source_version, parent=parent):
            self.connection.rollback()
            return False
        return _commit_sqlite_generation(
            self,
            build_id,
            key,
            authoritative_now,
            task,
            intent,
            attempt,
            lease_token,
            current_owner,
        )
    except Exception:
        self.connection.rollback()
        raise


def _memory_parent_changed(
    self: _MemoryPostingIndexRepositoryBackend,
    key: tuple[PostingSourceKind, str, str],
    current_parent: StructuralIndexSnapshot | None,
    parent: StructuralIndexSnapshot,
) -> bool:
    return (
        self.structural_index_owners.get(key[:2]) != parent.build_id
        or current_parent is None
        or current_parent.binding != parent.binding
        or current_parent.index_sha256 != parent.index_sha256
        or current_parent.interfaces != parent.interfaces
        or current_parent.packets != parent.packets
    )


def _commit_memory_generation(
    self: _MemoryPostingIndexRepositoryBackend,
    build_id: str,
    key: tuple[PostingSourceKind, str, str],
    authoritative_now: datetime,
    task: PostingIndexTask,
    intent: PostingIndexIntent,
    snapshot: PostingIndexSnapshot,
    current_owner: str | None,
) -> bool:
    generation_before = {
        generation_id: deepcopy(self.posting_index_generations[generation_id])
        for generation_id in {build_id, current_owner}
        if generation_id is not None and generation_id in self.posting_index_generations
    }
    generation_presence = {
        generation_id: generation_id in self.posting_index_generations
        for generation_id in {build_id, current_owner}
        if generation_id is not None
    }
    owner_present = key in self.posting_index_owners
    owner_before = deepcopy(self.posting_index_owners.get(key))
    lifecycle_key = key[:2]
    task_present = lifecycle_key in self.posting_index_tasks
    task_before = deepcopy(self.posting_index_tasks.get(lifecycle_key))
    intent_present = lifecycle_key in self.posting_index_intents
    intent_before = deepcopy(self.posting_index_intents.get(lifecycle_key))
    staging_present = build_id in self.posting_index_staging
    staging_before = deepcopy(self.posting_index_staging.get(build_id))

    def restore(mapping: dict[Any, Any], item_key: Any, present: bool, value: Any) -> None:
        if present:
            mapping[item_key] = deepcopy(value)
        else:
            mapping.pop(item_key, None)

    try:
        self.posting_index_generations[build_id] = snapshot
        self.posting_index_owners[key] = build_id
        self.posting_index_staging.pop(build_id, None)
        self.posting_index_tasks[lifecycle_key] = replace(
            task,
            status=PostingIndexTaskStatus.COMPLETED,
            lease_token=None,
            lease_expires_at=None,
            updated_at=authoritative_now,
            error_code=None,
        )
        self.posting_index_intents[lifecycle_key] = replace(
            intent,
            status=PostingIndexIntentStatus.COMPLETED,
            updated_at=authoritative_now,
            published_build_id=build_id,
            error_code=None,
        )
        if current_owner and current_owner != build_id:
            self.posting_index_generations.pop(current_owner, None)
    except Exception:
        for generation_id, present in generation_presence.items():
            restore(
                self.posting_index_generations,
                generation_id,
                present,
                generation_before.get(generation_id),
            )
        restore(self.posting_index_owners, key, owner_present, owner_before)
        restore(self.posting_index_tasks, lifecycle_key, task_present, task_before)
        restore(self.posting_index_intents, lifecycle_key, intent_present, intent_before)
        restore(self.posting_index_staging, build_id, staging_present, staging_before)
        raise
    return True


def _publish_memory(
    self: _MemoryPostingIndexRepositoryBackend,
    build_id: str,
    source_version: CaptureSourceVersion,
    parent: StructuralIndexSnapshot,
    attempt: int,
    lease_token: str,
    key: tuple[PostingSourceKind, str, str],
    authoritative_now: datetime,
) -> bool:
    staged = self.posting_index_staging.get(build_id)
    current_source = self.capture_source_versions.get(
        source_version.source_id
        if source_version.source_kind == "PCAP_UPLOAD"
        else f"LIVE_SEGMENT:{source_version.source_id}"
    )
    current_owner = self.posting_index_owners.get(key)
    current_parent = self.structural_index_generations.get(parent.build_id)
    task = self.get_posting_index_task(key[0], key[1])
    intent = self.get_posting_index_intent(key[0], key[1])
    if (
        staged is None
        or staged[1:3] != (attempt, lease_token)
        or staged[3] != current_owner
        or not owns_unexpired_posting_task(
            task,
            attempt=attempt,
            lease_token=lease_token,
            now=authoritative_now,
        )
        or task is None
        or intent is None
        or task.spec.identity != intent.spec.identity
        or intent.spec.parent_structural_build_id != parent.build_id
        or current_source != source_version
        or _memory_parent_changed(self, key, current_parent, parent)
    ):
        return False
    metadata_snapshot, _, _, _, chunks = staged
    snapshot = replace(
        metadata_snapshot,
        generation=replace(metadata_snapshot.generation, chunks=tuple(chunks)),
    )
    if not validate_posting_index(snapshot, source_version=source_version, parent=parent):
        return False
    return _commit_memory_generation(
        self, build_id, key, authoritative_now, task, intent, snapshot, current_owner
    )
