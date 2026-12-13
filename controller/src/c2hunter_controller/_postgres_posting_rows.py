"""Shared posting projections, row conversion and lifecycle lock order."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from typing import Any, cast

from c2hunter_controller.pcap_posting_index_queue import (
    PostingIndexIntent,
    PostingIndexIntentStatus,
    PostingIndexTask,
    PostingIndexTaskSpec,
    PostingIndexTaskStatus,
    PostingSourceKind,
)


class PostgresPostingRows:
    _POSTING_SPEC_COLUMNS = (
        "source_kind,source_id,source_version_id,source_size_bytes,source_sha256,"
        "capture_format,parent_structural_build_id,parent_structural_index_sha256,"
        "structural_schema_version,structural_parser_contract_version,"
        "posting_schema_version,posting_parser_contract_version,filter_contract_version"
    )
    _POSTING_INTENT_COLUMNS = (
        _POSTING_SPEC_COLUMNS + ",status,requested_at,updated_at,published_build_id,error_code"
    )
    _POSTING_TASK_COLUMNS = (
        _POSTING_SPEC_COLUMNS
        + ",status,attempt,max_attempts,lease_token,lease_expires_at,next_attempt_at,"
        "queued_at,updated_at,error_code"
    )
    _POSTING_TASK_PROJECTION = (
        "intent."
        + _POSTING_SPEC_COLUMNS.replace(",", ",intent.")
        + ",task.status,task.attempt,task.max_attempts,task.lease_token,"
        "task.lease_expires_at,task.next_attempt_at,task.queued_at,task.updated_at,"
        "task.error_code"
    )

    @staticmethod
    def _posting_spec(row: tuple[Any, ...]) -> PostingIndexTaskSpec:
        return PostingIndexTaskSpec(
            source_kind=cast(PostingSourceKind, str(row[0])),
            source_id=str(row[1]),
            source_version_id=str(row[2]),
            source_size_bytes=int(row[3]),
            source_sha256=str(row[4]),
            capture_format=cast(Any, str(row[5])),
            parent_structural_build_id=str(row[6]),
            parent_structural_index_sha256=str(row[7]),
            structural_schema_version=int(row[8]),
            structural_parser_contract_version=int(row[9]),
            posting_schema_version=int(row[10]),
            posting_parser_contract_version=int(row[11]),
            filter_contract_version=int(row[12]),
        )

    @classmethod
    def _posting_intent(cls, row: tuple[Any, ...]) -> PostingIndexIntent:
        return PostingIndexIntent(
            cls._posting_spec(row),
            PostingIndexIntentStatus(str(row[13])),
            cast(datetime, row[14]),
            cast(datetime, row[15]),
            str(row[16]) if row[16] is not None else None,
            str(row[17]) if row[17] is not None else None,
        )

    @classmethod
    def _posting_task(cls, row: tuple[Any, ...]) -> PostingIndexTask:
        return PostingIndexTask(
            cls._posting_spec(row),
            PostingIndexTaskStatus(str(row[13])),
            int(row[14]),
            int(row[15]),
            str(row[16]) if row[16] is not None else None,
            cast(datetime | None, row[17]),
            cast(datetime, row[18]),
            cast(datetime, row[19]),
            cast(datetime, row[20]),
            str(row[21]) if row[21] is not None else None,
        )

    @staticmethod
    def _posting_spec_values(spec: PostingIndexTaskSpec) -> tuple[Any, ...]:
        return (
            spec.source_kind,
            spec.source_id,
            spec.source_version_id,
            spec.source_size_bytes,
            spec.source_sha256,
            spec.capture_format,
            spec.parent_structural_build_id,
            spec.parent_structural_index_sha256,
            spec.structural_schema_version,
            spec.structural_parser_contract_version,
            spec.posting_schema_version,
            spec.posting_parser_contract_version,
            spec.filter_contract_version,
        )

    @staticmethod
    def _lock_posting_lifecycle_for_sources(
        cursor: Any, source_kind: PostingSourceKind, source_ids: Iterable[str]
    ) -> None:
        """Lock exact posting rows in the one global PostgreSQL posting order.

        Every request, publication, abort, cleanup, structural replacement, and
        source deletion follows: canonical source/version -> structural
        owner/generation -> intent -> task -> posting generation -> posting owner.
        Object-store calls must happen only after the surrounding transaction commits.
        """
        selected_ids = sorted(set(source_ids))
        if not selected_ids:
            return
        params = (source_kind, selected_ids)
        cursor.execute(
            "SELECT source_id FROM pcap_capture_source_versions WHERE source_kind=%s "
            "AND source_id=ANY(%s) ORDER BY source_id FOR UPDATE",
            params,
        )
        cursor.fetchall()
        cursor.execute(
            "SELECT owner.source_id,owner.build_id FROM pcap_offset_index_owners AS owner "
            "JOIN pcap_offset_index_generations AS generation ON generation.build_id="
            "owner.build_id WHERE owner.source_kind=%s AND owner.source_id=ANY(%s) "
            "ORDER BY owner.source_id,owner.build_id FOR UPDATE OF owner,generation",
            params,
        )
        cursor.fetchall()
        cursor.execute(
            "SELECT source_id,build_id FROM pcap_offset_index_generations WHERE "
            "source_kind=%s AND source_id=ANY(%s) ORDER BY source_id,build_id FOR UPDATE",
            params,
        )
        cursor.fetchall()
        cursor.execute(
            "SELECT source_id,parent_structural_build_id FROM pcap_posting_index_intents "
            "WHERE source_kind=%s AND source_id=ANY(%s) ORDER BY source_id FOR UPDATE",
            params,
        )
        cursor.fetchall()
        cursor.execute(
            "SELECT source_id,parent_structural_build_id FROM pcap_posting_index_jobs "
            "WHERE source_kind=%s AND source_id=ANY(%s) ORDER BY source_id FOR UPDATE",
            params,
        )
        cursor.fetchall()
        cursor.execute(
            "SELECT source_id,parent_structural_build_id,build_id FROM "
            "pcap_posting_index_generations WHERE source_kind=%s AND source_id=ANY(%s) "
            "ORDER BY source_id,parent_structural_build_id,build_id FOR UPDATE",
            params,
        )
        cursor.fetchall()
        cursor.execute(
            "SELECT source_id,parent_structural_build_id,build_id FROM "
            "pcap_posting_index_owners WHERE source_kind=%s AND source_id=ANY(%s) "
            "ORDER BY source_id,parent_structural_build_id FOR UPDATE",
            params,
        )
        cursor.fetchall()
