"""Posting generations, staging, publication, lookup and abort."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from typing import Any, cast

from c2hunter_analysis.pcap_postings import (
    PostingChunk,
    PostingDimension,
    PostingGeneration,
    PostingQueryLimits,
)

from c2hunter_controller.pcap_offset_index import (
    CaptureSourceVersion,
    StructuralIndexParentIdentity,
    StructuralIndexSnapshot,
)
from c2hunter_controller.pcap_posting_index import (
    PostingIndexAvailability,
    PostingIndexBinding,
    PostingIndexIdentity,
    PostingIndexIdentityLookup,
    PostingIndexLookup,
    PostingIndexSnapshot,
    posting_index_identity_availability,
    validate_posting_index,
)
from c2hunter_controller.pcap_posting_index_queue import PostingIndexTaskSpec, PostingSourceKind

from ._postgres_posting_rows import PostgresPostingRows
from ._postgres_session import PostgresSession, _serialize_shared_connection


class PostgresPostingStorage(PostgresSession, PostgresPostingRows):
    @staticmethod
    def _posting_chunks(rows: Iterable[tuple[Any, ...]]) -> tuple[PostingChunk, ...]:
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

    @classmethod
    def _posting_snapshot_from_generation(
        cls, row: tuple[Any, ...], chunks: tuple[PostingChunk, ...]
    ) -> PostingIndexSnapshot:
        binding = PostingIndexBinding(
            cast(Any, str(row[1])),
            str(row[2]),
            str(row[3]),
            int(row[4]),
            str(row[5]),
            cast(Any, str(row[6])),
            str(row[7]),
            str(row[8]),
            int(row[9]),
            int(row[10]),
            int(row[11]),
            int(row[12]),
            int(row[13]),
        )
        generation = PostingGeneration(
            int(row[11]),
            int(row[12]),
            int(row[13]),
            int(row[16]),
            int(row[17]),
            int(row[18]),
            int(row[19]),
            int(row[21]),
            frozenset(PostingDimension(str(value)) for value in row[22]),
            chunks,
            str(row[23]),
            bytes(row[24]),
        )
        return PostingIndexSnapshot(str(row[0]), binding, cast(datetime, row[15]), generation)

    @_serialize_shared_connection
    def begin_posting_index(
        self,
        snapshot: PostingIndexSnapshot,
        *,
        attempt: int,
        lease_token: str,
    ) -> None:
        if attempt <= 0 or not lease_token:
            raise ValueError("posting task lease is required")
        spec = PostingIndexTaskSpec(**snapshot.binding.__dict__)
        generation = snapshot.generation
        connection = self.connection
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT {self._POSTING_TASK_PROJECTION} FROM "  # noqa: S608 -- fixed internal projection
                    "pcap_posting_index_intents AS intent JOIN pcap_posting_index_jobs AS task "
                    "USING(source_kind,source_id) WHERE task.source_kind=%s "
                    "AND task.source_id=%s AND task.parent_structural_build_id=%s "
                    "AND task.status='RUNNING' AND task.attempt=%s AND task.lease_token=%s "
                    "AND task.lease_expires_at>clock_timestamp() FOR UPDATE OF intent,task",
                    (
                        spec.source_kind,
                        spec.source_id,
                        spec.parent_structural_build_id,
                        attempt,
                        lease_token,
                    ),
                )
                task_row = cursor.fetchone()
                if task_row is None or self._posting_task(task_row).spec != spec:
                    connection.rollback()
                    raise ValueError("posting task lease is not current")
                cursor.execute(
                    "SELECT build_id FROM pcap_posting_index_owners WHERE source_kind=%s "
                    "AND source_id=%s AND parent_structural_build_id=%s FOR UPDATE",
                    (spec.source_kind, spec.source_id, spec.parent_structural_build_id),
                )
                owner = cursor.fetchone()
                cursor.execute(
                    "INSERT INTO pcap_posting_index_generations(build_id,"
                    + self._POSTING_SPEC_COLUMNS
                    + ",state,created_at,packet_count,supported_count,membership_count,"
                    "distinct_key_count,chunk_count,encoded_byte_count,complete_dimensions,"
                    "posting_index_sha256,binding_document,builder_attempt,lease_token,"
                    "expected_owner_build_id) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,"
                    "%s,%s,'STAGING',clock_timestamp(),%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (
                        snapshot.build_id,
                        *self._posting_spec_values(spec),
                        generation.packet_count,
                        generation.supported_count,
                        generation.membership_count,
                        generation.distinct_key_count,
                        len(generation.chunks),
                        generation.encoded_byte_count,
                        [value.value for value in sorted(generation.complete_dimensions, key=str)],
                        generation.digest,
                        generation.binding_document,
                        attempt,
                        lease_token,
                        str(owner[0]) if owner else None,
                    ),
                )
                if cursor.rowcount != 1:
                    connection.rollback()
                    raise ValueError("posting generation was not created")
            connection.commit()
        except Exception:
            connection.rollback()
            raise

    @_serialize_shared_connection
    def stage_posting_index_chunks(
        self,
        build_id: str,
        chunks: tuple[PostingChunk, ...],
        *,
        source_kind: PostingSourceKind,
        source_id: str,
        attempt: int,
        lease_token: str,
    ) -> None:
        connection = self.connection
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT task.parent_structural_build_id FROM pcap_posting_index_jobs AS task "
                    "JOIN pcap_posting_index_intents AS intent USING(source_kind,source_id) "
                    "WHERE task.source_kind=%s AND task.source_id=%s AND task.status='RUNNING' "
                    "AND task.attempt=%s AND task.lease_token=%s "
                    "AND task.lease_expires_at>clock_timestamp() AND intent.status IN "
                    "('PENDING','DEFERRED') AND intent.parent_structural_build_id="
                    "task.parent_structural_build_id FOR UPDATE OF intent,task",
                    (source_kind, source_id, attempt, lease_token),
                )
                task_row = cursor.fetchone()
                if task_row is None:
                    connection.rollback()
                    raise ValueError("posting task lease is not current")
                cursor.execute(
                    "SELECT build_id FROM pcap_posting_index_generations WHERE build_id=%s "
                    "AND source_kind=%s AND source_id=%s AND parent_structural_build_id=%s "
                    "AND state='STAGING' AND builder_attempt=%s AND lease_token=%s FOR UPDATE",
                    (
                        build_id,
                        source_kind,
                        source_id,
                        str(task_row[0]),
                        attempt,
                        lease_token,
                    ),
                )
                if cursor.fetchone() is None:
                    connection.rollback()
                    raise ValueError("posting generation is not current")
                if chunks:
                    cursor.executemany(
                        "INSERT INTO pcap_posting_index_chunks(build_id,dimension,"
                        "canonical_value,chunk_ordinal,first_packet_index,last_packet_index,"
                        "membership_count,encoded_ordinals) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)",
                        [
                            (
                                build_id,
                                chunk.dimension.value,
                                chunk.value,
                                chunk.chunk_ordinal,
                                chunk.first_packet_index,
                                chunk.last_packet_index,
                                chunk.count,
                                chunk.encoded_ordinals,
                            )
                            for chunk in chunks
                        ],
                    )
            connection.commit()
        except Exception:
            connection.rollback()
            raise

    @_serialize_shared_connection
    def publish_posting_index(
        self,
        build_id: str,
        *,
        source_version: CaptureSourceVersion,
        parent: StructuralIndexSnapshot,
        attempt: int,
        lease_token: str,
    ) -> bool:
        if source_version.source_kind not in {"PCAP_UPLOAD", "LIVE_SEGMENT"}:
            return False
        key = (source_version.source_kind, source_version.source_id, parent.build_id)
        connection = self.connection
        try:
            with connection.cursor() as cursor:
                # Deterministic lock order: source -> structural owner/parent -> intent ->
                # exact task -> staging generation -> current posting owner.
                cursor.execute(
                    "SELECT source_kind,source_id,object_key,source_version_id,"
                    "source_size_bytes,source_sha256 FROM pcap_capture_source_versions "
                    "WHERE source_kind=%s AND source_id=%s FOR UPDATE",
                    key[:2],
                )
                source_row = cursor.fetchone()
                if source_row != (
                    source_version.source_kind,
                    source_version.source_id,
                    source_version.object_key,
                    source_version.source_version_id,
                    source_version.source_size_bytes,
                    source_version.source_sha256,
                ):
                    connection.rollback()
                    return False
                cursor.execute(
                    "SELECT owner.build_id,generation.index_sha256,generation.state "
                    "FROM pcap_offset_index_owners AS owner JOIN "
                    "pcap_offset_index_generations AS generation "
                    "ON generation.build_id=owner.build_id WHERE owner.source_kind=%s "
                    "AND owner.source_id=%s AND owner.build_id=%s "
                    "AND generation.state='READY' FOR UPDATE OF owner,generation",
                    key,
                )
                if cursor.fetchone() != (parent.build_id, parent.index_sha256, "READY"):
                    connection.rollback()
                    return False
                cursor.execute(
                    f"SELECT {self._POSTING_INTENT_COLUMNS} FROM "  # noqa: S608 -- fixed internal columns
                    "pcap_posting_index_intents WHERE source_kind=%s AND source_id=%s "
                    "AND parent_structural_build_id=%s AND status IN ('PENDING','DEFERRED') "
                    "FOR UPDATE",
                    key,
                )
                intent_row = cursor.fetchone()
                if intent_row is None:
                    connection.rollback()
                    return False
                intent = self._posting_intent(intent_row)
                cursor.execute(
                    f"SELECT {self._POSTING_TASK_PROJECTION} FROM "  # noqa: S608 -- fixed internal projection
                    "pcap_posting_index_intents AS intent JOIN pcap_posting_index_jobs AS task "
                    "USING(source_kind,source_id) WHERE task.source_kind=%s "
                    "AND task.source_id=%s AND task.parent_structural_build_id=%s "
                    "AND task.status='RUNNING' AND task.attempt=%s AND task.lease_token=%s "
                    "AND task.lease_expires_at>clock_timestamp() FOR UPDATE OF task",
                    (*key, attempt, lease_token),
                )
                task_row = cursor.fetchone()
                if task_row is None:
                    connection.rollback()
                    return False
                task = self._posting_task(task_row)
                cursor.execute(
                    "SELECT build_id,source_kind,source_id,source_version_id,"
                    "source_size_bytes,source_sha256,capture_format,parent_structural_build_id,"
                    "parent_structural_index_sha256,structural_schema_version,"
                    "structural_parser_contract_version,posting_schema_version,"
                    "posting_parser_contract_version,filter_contract_version,state,created_at,"
                    "packet_count,supported_count,membership_count,distinct_key_count,chunk_count,"
                    "encoded_byte_count,complete_dimensions,posting_index_sha256,binding_document,"
                    "builder_attempt,lease_token,expected_owner_build_id FROM "
                    "pcap_posting_index_generations WHERE build_id=%s AND source_kind=%s "
                    "AND source_id=%s AND parent_structural_build_id=%s AND state='STAGING' "
                    "FOR UPDATE",
                    (build_id, *key),
                )
                generation_row = cursor.fetchone()
                if generation_row is None:
                    connection.rollback()
                    return False
                cursor.execute(
                    "SELECT build_id FROM pcap_posting_index_owners WHERE source_kind=%s "
                    "AND source_id=%s AND parent_structural_build_id=%s FOR UPDATE",
                    key,
                )
                owner_row = cursor.fetchone()
                current_owner = str(owner_row[0]) if owner_row else None
                if (
                    intent.spec != task.spec
                    or task.spec != PostingIndexTaskSpec.from_binding(source_version, parent)
                    or int(generation_row[25]) != attempt
                    or str(generation_row[26]) != lease_token
                    or generation_row[27] != current_owner
                ):
                    connection.rollback()
                    return False
                cursor.execute(
                    "SELECT dimension,canonical_value,chunk_ordinal,first_packet_index,"
                    "last_packet_index,membership_count,encoded_ordinals FROM "
                    "pcap_posting_index_chunks WHERE build_id=%s ORDER BY "
                    "dimension,canonical_value,chunk_ordinal",
                    (build_id,),
                )
                chunk_rows: list[tuple[Any, ...]] = []
                while batch := cursor.fetchmany(1_000):
                    chunk_rows.extend(batch)
                snapshot = self._posting_snapshot_from_generation(
                    generation_row, self._posting_chunks(chunk_rows)
                )
                if len(chunk_rows) != int(generation_row[20]) or not validate_posting_index(
                    snapshot, source_version=source_version, parent=parent
                ):
                    connection.rollback()
                    return False
                cursor.execute(
                    "UPDATE pcap_posting_index_generations SET state='READY' WHERE "
                    "build_id=%s AND state='STAGING' AND builder_attempt=%s AND lease_token=%s",
                    (build_id, attempt, lease_token),
                )
                generation_count = cursor.rowcount
                if current_owner is None:
                    cursor.execute(
                        "INSERT INTO pcap_posting_index_owners(source_kind,source_id,"
                        "parent_structural_build_id,build_id) VALUES(%s,%s,%s,%s) "
                        "ON CONFLICT DO NOTHING",
                        (*key, build_id),
                    )
                else:
                    cursor.execute(
                        "INSERT INTO pcap_posting_index_owners(source_kind,source_id,"
                        "parent_structural_build_id,build_id) VALUES(%s,%s,%s,%s) ON CONFLICT("
                        "source_kind,source_id,parent_structural_build_id) DO UPDATE SET "
                        "build_id=excluded.build_id WHERE "
                        "pcap_posting_index_owners.build_id=%s",
                        (*key, build_id, current_owner),
                    )
                owner_count = cursor.rowcount
                cursor.execute(
                    "UPDATE pcap_posting_index_jobs SET status='COMPLETED',lease_token=NULL,"
                    "lease_expires_at=NULL,updated_at=clock_timestamp(),error_code=NULL WHERE "
                    "source_kind=%s AND source_id=%s AND parent_structural_build_id=%s "
                    "AND status='RUNNING' AND attempt=%s AND lease_token=%s "
                    "AND lease_expires_at>clock_timestamp()",
                    (*key, attempt, lease_token),
                )
                task_count = cursor.rowcount
                cursor.execute(
                    "UPDATE pcap_posting_index_intents SET status='COMPLETED',"
                    "updated_at=clock_timestamp(),published_build_id=%s,error_code=NULL,"
                    "terminal_attempt=%s,terminal_max_attempts=%s WHERE source_kind=%s "
                    "AND source_id=%s AND parent_structural_build_id=%s "
                    "AND status IN ('PENDING','DEFERRED')",
                    (build_id, task.attempt, task.max_attempts, *key),
                )
                intent_count = cursor.rowcount
                if (generation_count, owner_count, task_count, intent_count) != (1, 1, 1, 1):
                    connection.rollback()
                    return False
                if current_owner is not None and current_owner != build_id:
                    cursor.execute(
                        "DELETE FROM pcap_posting_index_generations WHERE build_id=%s",
                        (current_owner,),
                    )
            connection.commit()
            return True
        except Exception:
            connection.rollback()
            raise

    @_serialize_shared_connection
    def get_posting_index_identity(
        self,
        source_version: CaptureSourceVersion,
        parent: StructuralIndexParentIdentity,
    ) -> PostingIndexIdentityLookup:
        key = (source_version.source_kind, source_version.source_id, parent.build_id)
        connection = self.connection
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT owner.build_id,generation.source_kind,generation.source_id,"
                    "generation.source_version_id,generation.source_size_bytes,"
                    "generation.source_sha256,generation.capture_format,"
                    "generation.parent_structural_build_id,"
                    "generation.parent_structural_index_sha256,"
                    "generation.structural_schema_version,"
                    "generation.structural_parser_contract_version,"
                    "generation.posting_schema_version,"
                    "generation.posting_parser_contract_version,"
                    "generation.filter_contract_version,generation.state,"
                    "generation.created_at,generation.packet_count,"
                    "generation.supported_count,generation.membership_count,"
                    "generation.distinct_key_count,generation.chunk_count,"
                    "generation.encoded_byte_count,generation.complete_dimensions,"
                    "generation.posting_index_sha256,generation.binding_document FROM "
                    "pcap_posting_index_owners AS owner LEFT JOIN "
                    "pcap_posting_index_generations AS generation ON "
                    "generation.build_id=owner.build_id WHERE owner.source_kind=%s AND "
                    "owner.source_id=%s AND owner.parent_structural_build_id=%s LIMIT 1",
                    key,
                )
                row = cursor.fetchone()
            connection.commit()
            if row is None:
                return PostingIndexIdentityLookup(PostingIndexAvailability.MISSING)
            if row[1] is None or row[14] != "READY":
                return PostingIndexIdentityLookup(PostingIndexAvailability.CORRUPT)
            numeric_indexes = tuple(range(9, 14)) + tuple(range(16, 22))
            if (
                any(type(row[index]) is not int for index in numeric_indexes)
                or not isinstance(row[15], datetime)
                or not isinstance(row[22], list | tuple)
                or not all(isinstance(item, str) for item in row[22])
                or not isinstance(row[23], str)
                or not isinstance(row[24], bytes | bytearray | memoryview)
            ):
                return PostingIndexIdentityLookup(PostingIndexAvailability.CORRUPT)
            identity = PostingIndexIdentity(
                str(row[0]),
                PostingIndexBinding(
                    cast(Any, row[1]),
                    str(row[2]),
                    str(row[3]),
                    row[4],
                    str(row[5]),
                    cast(Any, row[6]),
                    str(row[7]),
                    str(row[8]),
                    row[9],
                    row[10],
                    row[11],
                    row[12],
                    row[13],
                ),
                row[15],
                row[11],
                row[12],
                row[13],
                row[16],
                row[17],
                row[18],
                row[19],
                row[20],
                row[21],
                tuple(sorted(row[22])),
                row[23],
                bytes(row[24]),
            )
            availability = posting_index_identity_availability(
                identity, source_version=source_version, parent=parent
            )
            return PostingIndexIdentityLookup(
                availability,
                identity if availability is PostingIndexAvailability.READY else None,
            )
        except (KeyError, TypeError, ValueError, OverflowError):
            connection.rollback()
            return PostingIndexIdentityLookup(PostingIndexAvailability.CORRUPT)
        except Exception:
            connection.rollback()
            raise

    @_serialize_shared_connection
    def get_posting_index(
        self,
        source_version: CaptureSourceVersion,
        parent: StructuralIndexSnapshot,
        limits: PostingQueryLimits | None = None,
    ) -> PostingIndexLookup:
        key = (source_version.source_kind, source_version.source_id, parent.build_id)
        connection = self.connection
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT build_id FROM pcap_posting_index_owners WHERE source_kind=%s "
                    "AND source_id=%s AND parent_structural_build_id=%s",
                    key,
                )
                owner = cursor.fetchone()
                if owner is None:
                    connection.commit()
                    return PostingIndexLookup(PostingIndexAvailability.MISSING)
                cursor.execute(
                    "SELECT source_kind,source_id,object_key,source_version_id,"
                    "source_size_bytes,source_sha256 FROM pcap_capture_source_versions "
                    "WHERE source_kind=%s AND source_id=%s",
                    key[:2],
                )
                source_row = cursor.fetchone()
                if source_row != (
                    source_version.source_kind,
                    source_version.source_id,
                    source_version.object_key,
                    source_version.source_version_id,
                    source_version.source_size_bytes,
                    source_version.source_sha256,
                ):
                    connection.commit()
                    return PostingIndexLookup(PostingIndexAvailability.STALE)
                cursor.execute(
                    "SELECT owner.build_id,generation.index_sha256,generation.state FROM "
                    "pcap_offset_index_owners AS owner JOIN pcap_offset_index_generations AS "
                    "generation ON generation.build_id=owner.build_id WHERE "
                    "owner.source_kind=%s AND owner.source_id=%s AND owner.build_id=%s",
                    key,
                )
                if cursor.fetchone() != (parent.build_id, parent.index_sha256, "READY"):
                    connection.commit()
                    return PostingIndexLookup(PostingIndexAvailability.STALE)
                cursor.execute(
                    "SELECT build_id,source_kind,source_id,source_version_id,source_size_bytes,"
                    "source_sha256,capture_format,parent_structural_build_id,"
                    "parent_structural_index_sha256,structural_schema_version,"
                    "structural_parser_contract_version,posting_schema_version,"
                    "posting_parser_contract_version,filter_contract_version,state,created_at,"
                    "packet_count,supported_count,membership_count,distinct_key_count,chunk_count,"
                    "encoded_byte_count,complete_dimensions,posting_index_sha256,binding_document,"
                    "builder_attempt,lease_token,expected_owner_build_id FROM "
                    "pcap_posting_index_generations WHERE build_id=%s AND state='READY'",
                    (owner[0],),
                )
                generation_row = cursor.fetchone()
                if generation_row is None:
                    connection.commit()
                    return PostingIndexLookup(PostingIndexAvailability.CORRUPT)
                chunk_count = int(generation_row[20])
                if limits is not None and chunk_count > limits.max_directory_chunks:
                    connection.commit()
                    return PostingIndexLookup(PostingIndexAvailability.RESOURCE_LIMIT)
                chunk_limit = (
                    limits.max_directory_chunks + 1 if limits is not None else chunk_count + 1
                )
                cursor.execute(
                    "SELECT dimension,canonical_value,chunk_ordinal,first_packet_index,"
                    "last_packet_index,membership_count,encoded_ordinals FROM "
                    "pcap_posting_index_chunks WHERE build_id=%s ORDER BY "
                    "dimension,canonical_value,chunk_ordinal LIMIT %s",
                    (owner[0], chunk_limit),
                )
                chunk_rows: list[tuple[Any, ...]] = []
                while batch := cursor.fetchmany(1_000):
                    chunk_rows.extend(batch)
                if len(chunk_rows) > chunk_count or (
                    limits is not None and len(chunk_rows) > limits.max_directory_chunks
                ):
                    connection.commit()
                    return PostingIndexLookup(PostingIndexAvailability.RESOURCE_LIMIT)
                snapshot = self._posting_snapshot_from_generation(
                    generation_row, self._posting_chunks(chunk_rows)
                )
            connection.commit()
            if len(chunk_rows) != int(generation_row[20]) or not validate_posting_index(
                snapshot, source_version=source_version, parent=parent
            ):
                return PostingIndexLookup(PostingIndexAvailability.CORRUPT)
            return PostingIndexLookup(PostingIndexAvailability.READY, snapshot)
        except (KeyError, TypeError, ValueError, OverflowError):
            connection.rollback()
            return PostingIndexLookup(PostingIndexAvailability.CORRUPT)
        except Exception:
            connection.rollback()
            raise

    @_serialize_shared_connection
    def abort_posting_index(
        self,
        build_id: str,
        *,
        source_kind: PostingSourceKind,
        source_id: str,
        parent_structural_build_id: str,
        attempt: int,
        lease_token: str,
    ) -> bool:
        if attempt <= 0 or not lease_token:
            return False
        connection = self.connection
        try:
            with connection.cursor() as cursor:
                self._lock_posting_lifecycle_for_sources(cursor, source_kind, [source_id])
                cursor.execute(
                    "DELETE FROM pcap_posting_index_generations AS generation USING "
                    "pcap_posting_index_jobs AS task,pcap_posting_index_intents AS intent "
                    "WHERE generation.build_id=%s AND generation.source_kind=%s "
                    "AND generation.source_id=%s AND generation.parent_structural_build_id=%s "
                    "AND generation.state='STAGING' AND generation.builder_attempt=%s "
                    "AND generation.lease_token=%s AND task.source_kind=generation.source_kind "
                    "AND task.source_id=generation.source_id AND task.parent_structural_build_id="
                    "generation.parent_structural_build_id AND task.status='RUNNING' "
                    "AND task.attempt=generation.builder_attempt AND task.lease_token="
                    "generation.lease_token AND task.lease_expires_at>clock_timestamp() "
                    "AND intent.source_kind=task.source_kind AND intent.source_id=task.source_id "
                    "AND intent.parent_structural_build_id=task.parent_structural_build_id "
                    "AND intent.status IN ('PENDING','DEFERRED')",
                    (
                        build_id,
                        source_kind,
                        source_id,
                        parent_structural_build_id,
                        attempt,
                        lease_token,
                    ),
                )
                deleted = cursor.rowcount == 1
                if not deleted:
                    connection.rollback()
                    return False
            connection.commit()
            return True
        except Exception:
            connection.rollback()
            raise
