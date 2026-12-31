from __future__ import annotations

import hashlib as hashlib
import io as io
import json
import logging
import math as math
import re as re
import secrets as secrets
import threading
import time as time
from collections.abc import Callable as Callable
from collections.abc import Iterable as Iterable
from collections.abc import Iterator
from contextlib import AbstractContextManager as AbstractContextManager
from contextlib import closing, contextmanager, suppress
from copy import deepcopy
from dataclasses import replace as replace
from datetime import UTC, datetime
from datetime import timedelta as timedelta
from functools import wraps as wraps
from typing import Any, cast
from typing import BinaryIO as BinaryIO
from uuid import uuid4 as uuid4

from c2hunter_analysis.pcap_index import (
    PCAP_OFFSET_INDEX_PARSER_CONTRACT_VERSION as PCAP_OFFSET_INDEX_PARSER_CONTRACT_VERSION,
)
from c2hunter_analysis.pcap_index import (
    PCAP_OFFSET_INDEX_SCHEMA_VERSION as PCAP_OFFSET_INDEX_SCHEMA_VERSION,
)
from c2hunter_analysis.pcap_index import StructuralInterfaceEntry as StructuralInterfaceEntry
from c2hunter_analysis.pcap_index import StructuralPacketEntry as StructuralPacketEntry
from c2hunter_analysis.pcap_postings import (
    PCAP_FILTER_CONTRACT_VERSION as PCAP_FILTER_CONTRACT_VERSION,
)
from c2hunter_analysis.pcap_postings import (
    PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION as PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION,
)
from c2hunter_analysis.pcap_postings import (
    PCAP_POSTING_INDEX_SCHEMA_VERSION as PCAP_POSTING_INDEX_SCHEMA_VERSION,
)
from c2hunter_analysis.pcap_postings import PostingChunk as PostingChunk
from c2hunter_analysis.pcap_postings import PostingDimension as PostingDimension
from c2hunter_analysis.pcap_postings import PostingGeneration as PostingGeneration
from c2hunter_analysis.pcap_postings import PostingQueryLimits as PostingQueryLimits

from c2hunter_controller import _baseline_storage as baseline_storage
from c2hunter_controller import _candidate_result_storage as candidate_result_storage
from c2hunter_controller import _candidate_workflow_storage as candidate_workflow_storage
from c2hunter_controller import _dashboard_storage as dashboard_storage
from c2hunter_controller import _detector_preset_storage as detector_preset_storage
from c2hunter_controller import historical_ai as historical_dto
from c2hunter_controller import historical_ai_sql as historical_sql
from c2hunter_controller import historical_ai_storage as historical_runs
from c2hunter_controller import historical_generation as baseline_values
from c2hunter_controller import job_candidate_window as candidate_window
from c2hunter_controller import minio_blob_store as _minio_blob_store
from c2hunter_controller import postgres_schema
from c2hunter_controller._postgres_schema import PostgresSchemaMixin as _PostgresSchemaMixin
from c2hunter_controller.baseline_admission import BaselineAdmission, BaselineLease
from c2hunter_controller.historical_baseline import QualityReview, ScopeConfig
from c2hunter_controller.pcap_export_store import TERMINAL_EXPORT_STATES as TERMINAL_EXPORT_STATES
from c2hunter_controller.pcap_export_store import (
    ExportPrincipalLimitError as ExportPrincipalLimitError,
)
from c2hunter_controller.pcap_export_store import ExportQueueFullError as ExportQueueFullError
from c2hunter_controller.pcap_export_store import ExportQueueStorageError as ExportQueueStorageError
from c2hunter_controller.pcap_export_store import (
    ExportSourceChangedError as ExportSourceChangedError,
)
from c2hunter_controller.pcap_indexed_export import CaptureByteRange as CaptureByteRange
from c2hunter_controller.pcap_indexed_export import CaptureRangeError as CaptureRangeError
from c2hunter_controller.pcap_indexed_export import CaptureRangeMissing as CaptureRangeMissing
from c2hunter_controller.pcap_indexed_export import CaptureRangeShortRead as CaptureRangeShortRead
from c2hunter_controller.pcap_indexed_export import (
    CaptureRangeUnavailable as CaptureRangeUnavailable,
)
from c2hunter_controller.pcap_indexed_export import (
    CaptureRangeVersionDrift as CaptureRangeVersionDrift,
)
from c2hunter_controller.pcap_offset_index import CaptureSourceVersion as CaptureSourceVersion
from c2hunter_controller.pcap_offset_index import IndexAvailability as IndexAvailability
from c2hunter_controller.pcap_offset_index import SourceIndexBinding as SourceIndexBinding
from c2hunter_controller.pcap_offset_index import StructuralIndexIdentity as StructuralIndexIdentity
from c2hunter_controller.pcap_offset_index import (
    StructuralIndexIdentityLookup as StructuralIndexIdentityLookup,
)
from c2hunter_controller.pcap_offset_index import StructuralIndexLookup as StructuralIndexLookup
from c2hunter_controller.pcap_offset_index import (
    StructuralIndexParentIdentity as StructuralIndexParentIdentity,
)
from c2hunter_controller.pcap_offset_index import StructuralIndexSnapshot as StructuralIndexSnapshot
from c2hunter_controller.pcap_offset_index import structural_index_digest as structural_index_digest
from c2hunter_controller.pcap_offset_index import (
    structural_index_identity_availability as structural_index_identity_availability,
)
from c2hunter_controller.pcap_offset_index import (
    validate_structural_index as validate_structural_index,
)
from c2hunter_controller.pcap_offset_index_queue import IndexAdmission as IndexAdmission
from c2hunter_controller.pcap_offset_index_queue import LiveIndexTask as LiveIndexTask
from c2hunter_controller.pcap_offset_index_queue import LiveIndexTaskSpec as LiveIndexTaskSpec
from c2hunter_controller.pcap_offset_index_queue import (
    eligible_live_segment as eligible_live_segment,
)
from c2hunter_controller.pcap_offset_index_queue import (
    live_index_task_status as live_index_task_status,
)
from c2hunter_controller.pcap_posting_index import (
    PostingIndexAvailability as PostingIndexAvailability,
)
from c2hunter_controller.pcap_posting_index import PostingIndexBinding as PostingIndexBinding
from c2hunter_controller.pcap_posting_index import PostingIndexIdentity as PostingIndexIdentity
from c2hunter_controller.pcap_posting_index import (
    PostingIndexIdentityLookup as PostingIndexIdentityLookup,
)
from c2hunter_controller.pcap_posting_index import PostingIndexLookup as PostingIndexLookup
from c2hunter_controller.pcap_posting_index import PostingIndexSnapshot as PostingIndexSnapshot
from c2hunter_controller.pcap_posting_index import (
    posting_index_identity_availability as posting_index_identity_availability,
)
from c2hunter_controller.pcap_posting_index import validate_posting_index as validate_posting_index
from c2hunter_controller.pcap_posting_index_queue import (
    PostingIndexAdmission as PostingIndexAdmission,
)
from c2hunter_controller.pcap_posting_index_queue import PostingIndexIntent as PostingIndexIntent
from c2hunter_controller.pcap_posting_index_queue import (
    PostingIndexIntentStatus as PostingIndexIntentStatus,
)
from c2hunter_controller.pcap_posting_index_queue import PostingIndexTask as PostingIndexTask
from c2hunter_controller.pcap_posting_index_queue import (
    PostingIndexTaskSpec as PostingIndexTaskSpec,
)
from c2hunter_controller.pcap_posting_index_queue import (
    PostingIndexTaskStatus as PostingIndexTaskStatus,
)
from c2hunter_controller.pcap_posting_index_queue import PostingSourceKind as PostingSourceKind
from c2hunter_controller.pcap_posting_index_queue import sanitize_error_code as sanitize_error_code
from c2hunter_controller.repositories import (
    ArtifactAlreadyExistsError as ArtifactAlreadyExistsError,
)
from c2hunter_controller.repositories import ArtifactMissingError as ArtifactMissingError
from c2hunter_controller.repositories import ArtifactProducerError as ArtifactProducerError
from c2hunter_controller.repositories import ArtifactStorageError as ArtifactStorageError
from c2hunter_controller.repositories import ArtifactWriteResult as ArtifactWriteResult
from c2hunter_controller.repositories import CaptureSource, Repository, _pcap_export_snapshot
from c2hunter_controller.repositories import (
    _claim_pcap_preparation_metadata as _claim_pcap_preparation_metadata,
)
from c2hunter_controller.repositories import (
    _exhaust_pcap_preparation_metadata as _exhaust_pcap_preparation_metadata,
)
from c2hunter_controller.repositories import (
    _job_matches_structural_binding as _job_matches_structural_binding,
)
from c2hunter_controller.repositories import _owns_pcap_preparation as _owns_pcap_preparation

from . import _postgres_export_queue, _postgres_session
from . import historical_read as historical_reader
from ._postgres_export_artifacts import PostgresExportArtifacts as _PostgresExportArtifacts
from ._postgres_export_queue import PostgresExportQueue as _PostgresExportQueue
from ._postgres_index_storage import PostgresIndexStorage as _PostgresIndexStorage
from ._postgres_job_capture import PostgresJobCapture as _PostgresJobCapture
from ._postgres_job_capture import _CapturePublishRejected as _CapturePublishRejected
from ._postgres_job_deletion import PostgresJobDeletion as _PostgresJobDeletion
from ._postgres_job_preparation import PostgresJobPreparation as _PostgresJobPreparation
from ._postgres_job_publication import PostgresJobPublication as _PostgresJobPublication
from ._postgres_job_storage import PostgresJobStorage as _PostgresJobStorage
from ._postgres_posting_queue import PostgresPostingQueue as _PostgresPostingQueue
from ._postgres_posting_storage import PostgresPostingStorage as _PostgresPostingStorage
from ._postgres_sensor_storage import PostgresSensorStorage as _PostgresSensorStorage
from ._postgres_session import _AI_TERMINAL_STATUSES as _AI_TERMINAL_STATUSES
from ._postgres_session import _JOB_TERMINAL_STATUSES as _JOB_TERMINAL_STATUSES
from ._postgres_session import _serialize_shared_connection as _serialize_shared_connection
from .ai_investigation_contract import SourceSnapshot
from .ai_job_investigation_schema import JobPreparation
from .pcap_attack_guidance_schema import project_job_guidance as project_job_guidance
from .pcap_attack_guidance_schema import validate_job_guidance as validate_job_guidance
from .repository_backend import PostgresBackend

logger = logging.getLogger(__name__)

MinioBlobStore = _minio_blob_store.MinioBlobStore
_MISSING_OBJECT_CODES = _minio_blob_store._MISSING_OBJECT_CODES
_is_missing_object_error = _minio_blob_store._is_missing_object_error

# Preserve the facade lookup after get_object and header processing, even for
# callers that construct a store before replacing CaptureSource.
_minio_blob_store.capture_source_factory = (
    lambda stream, version_id, *, release_conn: CaptureSource(
        stream, version_id, release_conn=release_conn
    )
)


# Resolve replaceable facade hooks inside the operation, after any earlier
# driver, serializer or audit callbacks have run.
_postgres_session.copy_record = lambda value: deepcopy(value)
_postgres_export_queue._pcap_export_snapshot = (
    lambda view, job_id, request, limits: _pcap_export_snapshot(view, job_id, request, limits)
)


class PostgresRepository(
    _PostgresSchemaMixin,
    _PostgresSensorStorage,
    _PostgresExportQueue,
    _PostgresExportArtifacts,
    _PostgresPostingQueue,
    _PostgresPostingStorage,
    _PostgresIndexStorage,
    _PostgresJobStorage,
    _PostgresJobPublication,
    _PostgresJobPreparation,
    _PostgresJobCapture,
    _PostgresJobDeletion,
    PostgresBackend,
    Repository,
):
    def control_baseline_scope(
        self, scope_id: str, request: baseline_values.ControlRequest, actor: str, now: datetime
    ) -> baseline_values.ControlResult:
        request, actor, now, digest = baseline_storage.control_arguments(
            scope_id, request, actor, now
        )
        with self._lock:
            return baseline_storage.sql_control(
                baseline_storage.publication_connection(self, postgres=True),
                scope_id,
                request,
                actor,
                now,
                digest,
                postgres=True,
            )

    def page_baseline_control_events(
        self, scope_id: str, offset: int = 0, limit: int = 20
    ) -> baseline_values.ControlPage:
        baseline_storage.control_page_arguments(scope_id, offset, limit)
        with self._lock:
            return baseline_storage.sql_events(
                baseline_storage.publication_connection(self, postgres=True),
                scope_id,
                offset,
                limit,
                postgres=True,
            )

    def publish_baseline_source(
        self,
        scope_id: str,
        request: baseline_values.ApprovalRequest,
        actor: str,
        now: datetime,
        *,
        admission: BaselineAdmission | None = None,
    ) -> baseline_values.PublicationResult:
        request, actor, now, digest = baseline_storage.approval_arguments(
            scope_id, request, actor, now
        )
        with BaselineLease(admission) as lease, self._lock, baseline_storage.approval_errors():
            return baseline_storage.sql_publish(
                baseline_storage.publication_connection(self, postgres=True),
                scope_id,
                request,
                actor,
                now,
                digest,
                postgres=True,
                admission=lease,
            )

    def page_baseline_sources(
        self, scope_id: str, generation_id: str, offset: int = 0, limit: int = 20
    ) -> baseline_values.SourcePage:
        baseline_storage.source_page_arguments(scope_id, generation_id, offset, limit)
        with self._lock:
            return baseline_storage.sql_sources(
                baseline_storage.publication_connection(self, postgres=True),
                scope_id,
                generation_id,
                offset,
                limit,
                postgres=True,
            )

    def create_baseline_scope(
        self, config: ScopeConfig, actor: str, now: datetime
    ) -> tuple[baseline_values.ScopeView, bool]:
        proposed = baseline_storage.new_scope(config, actor, now)
        with self._lock:
            return baseline_storage.sql_create(self.connection, proposed, postgres=True)

    def get_baseline_scope(self, scope_id: str) -> baseline_values.ScopeView | None:
        baseline_storage.scope_id(scope_id)
        with self._lock:
            return baseline_storage.sql_get(self.connection, scope_id, postgres=True)

    def page_baseline_scopes(self, offset: int = 0, limit: int = 20) -> baseline_values.ScopePage:
        baseline_storage.page_arguments(offset, limit)
        with self._lock:
            return baseline_storage.sql_page(self.connection, offset, limit, postgres=True)

    def preview_baseline_source(
        self, scope_id: str, job_id: str, expected_revision: int, purpose: historical_reader.Purpose
    ) -> baseline_values.SourcePreview:
        baseline_storage.preview_arguments(scope_id, job_id, expected_revision, purpose)
        with self._lock:
            return baseline_storage.sql_preview(
                self.connection, scope_id, job_id, expected_revision, purpose, postgres=True
            )

    """PostgreSQL JSONB control-plane repository with MinIO export blobs and audit rows."""

    _DETECTOR_PRESET_ADVISORY_LOCK = 112737

    def read_investigation_source(
        self,
        job_id: str,
        *,
        expected_source_sha256: str | None = None,
    ) -> SourceSnapshot:
        import psycopg
        from psycopg.pq import TransactionStatus

        from .ai_investigation_contract import InvestigationError
        from .ai_investigation_read import postgres_snapshot, validate_arguments

        validate_arguments(job_id, expected_source_sha256)
        with self._lock:
            try:
                connection = self.connection
                if (
                    connection.info.transaction_status != TransactionStatus.IDLE
                    or connection.autocommit
                ):
                    raise InvestigationError("SOURCE_BUSY")
                with connection.transaction(), connection.cursor() as cursor:
                    cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                    cursor.execute("SET LOCAL statement_timeout='5s'")
                    return postgres_snapshot(cursor, job_id, expected_source_sha256)
            except psycopg.errors.LockNotAvailable:
                raise InvestigationError("SOURCE_BUSY") from None
            except psycopg.Error:
                raise InvestigationError("SOURCE_STORAGE_UNAVAILABLE") from None

    def read_job_investigation_source(
        self,
        job_id: str,
        *,
        expected_source_sha256: str | None = None,
    ) -> JobPreparation:
        import psycopg
        from psycopg.pq import TransactionStatus

        from .ai_investigation_contract import InvestigationError
        from .ai_investigation_read import validate_arguments
        from .ai_job_investigation_read import postgres_preparation

        validate_arguments(job_id, expected_source_sha256)
        with self._lock:
            try:
                connection = self.connection
                if (
                    connection.info.transaction_status != TransactionStatus.IDLE
                    or connection.autocommit
                ):
                    raise InvestigationError("SOURCE_BUSY")
                with connection.transaction(), connection.cursor() as cursor:
                    cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                    cursor.execute("SET LOCAL statement_timeout='5s'")
                    return postgres_preparation(cursor, job_id, expected_source_sha256)
            except psycopg.errors.LockNotAvailable:
                raise InvestigationError("SOURCE_BUSY") from None
            except psycopg.Error:
                raise InvestigationError("SOURCE_STORAGE_UNAVAILABLE") from None

    def read_historical_source(
        self,
        job_id: str,
        *,
        purpose: historical_reader.Purpose,
        scope: ScopeConfig,
        quality_review: QualityReview | None,
    ) -> historical_reader.HistoricalReadSnapshot:
        historical_reader.validate_arguments(job_id, purpose, scope, quality_review)
        import psycopg
        from psycopg.pq import TransactionStatus

        with self._lock:
            try:
                connection = self.connection
                if (
                    connection.info.transaction_status != TransactionStatus.IDLE
                    or connection.autocommit
                ):
                    raise historical_reader.HistoricalReadError("BASELINE_BUSY")
                with connection.transaction(), connection.cursor() as cursor:
                    cursor.execute("SET LOCAL lock_timeout='5s'")
                    return historical_reader.postgres_snapshot(
                        cursor, job_id, purpose, scope, quality_review
                    )
            except psycopg.errors.LockNotAvailable:
                raise historical_reader.HistoricalReadError("BASELINE_BUSY") from None
            except psycopg.Error:
                raise historical_reader.HistoricalReadError(
                    "BASELINE_STORAGE_UNAVAILABLE"
                ) from None

    def __init__(self, database_url: str, blob_store: MinioBlobStore) -> None:
        self.database_url = database_url
        self._connection: Any = None
        self.blob_store = blob_store
        self._lock = threading.RLock()

    @contextmanager
    def _rollback_on_error(self) -> Iterator[None]:
        try:
            yield
        except Exception:
            self.connection.rollback()
            raise

    @property
    def connection(self) -> Any:
        with self._lock:
            if self._connection is not None and not self._connection.closed:
                return self._connection
            import psycopg

            connection = psycopg.connect(self.database_url, autocommit=False)
            try:
                with connection.cursor() as cursor:
                    postgres_schema.require_ready(cursor)
                connection.rollback()
            except BaseException:
                historical_sql.close_quarantined(connection)
                raise
            self._connection = connection
            return connection

    def close(self) -> None:
        with self._lock:
            if self._connection is not None and not self._connection.closed:
                self._connection.close()
            self._connection = None

    def for_background_worker(self) -> PostgresRepository:
        return PostgresRepository(self.database_url, self.blob_store)

    def _deletion_session(self) -> AbstractContextManager[PostgresRepository]:
        return closing(self.for_background_worker())

    @staticmethod
    def _sanitize_json_value(value: Any) -> Any:
        """Make arbitrary control-plane values safe for PostgreSQL text/jsonb."""
        if isinstance(value, str):
            # PostgreSQL text/jsonb cannot represent U+0000. Preserve its
            # presence as a visible escaped marker instead of dropping data.
            return value.replace("\x00", "\\x00")
        if isinstance(value, dict):
            return {
                key: PostgresRepository._sanitize_json_value(item) for key, item in value.items()
            }
        if isinstance(value, list | tuple):
            return [PostgresRepository._sanitize_json_value(item) for item in value]
        return value

    @staticmethod
    def _json(value: Any) -> str:
        return json.dumps(
            PostgresRepository._sanitize_json_value(value),
            separators=(",", ":"),
            default=str,
            ensure_ascii=False,
        )

    def ready(self) -> bool:
        return self.database_ready() and self.blob_store.ready()

    def database_ready(self) -> bool:
        with self._lock:
            try:
                with baseline_storage.transaction(
                    self.connection, postgres=True, snapshot=False
                ) as cursor:
                    postgres_schema.require_ready(cursor)
                    return True
            except Exception:
                return False

    @contextmanager
    def _shared_cursor(self) -> Iterator[Any]:
        """Fence legacy SQL and finish only transactions started by this operation.

        Nested helpers (notably audit writes) borrow their caller's transaction;
        the caller remains responsible for committing or rolling it back.
        Materialize results inside this context, before the owning commit.
        """
        from psycopg.pq import TransactionStatus

        with self._lock:
            connection = self.connection
            owned = (
                connection.info.transaction_status == TransactionStatus.IDLE
                and not connection.autocommit
            )
            try:
                with connection.cursor() as cursor:
                    yield cursor
                if owned:
                    connection.commit()
            except BaseException:
                if owned:
                    # Cleanup is best effort; keep the operation's original error.
                    with suppress(BaseException):
                        connection.rollback()
                raise

    def _audit(self, kind: str, object_id: str, value: Any) -> None:
        with self._shared_cursor() as cursor:
            cursor.execute(
                "INSERT INTO audit_events(kind,object_id,occurred_at,data) "
                "VALUES(%s,%s,%s,%s::jsonb)",
                (kind, object_id, datetime.now(UTC), self._json(value)),
            )

    def _put(self, kind: str, object_id: str, value: dict[str, Any]) -> dict[str, Any]:
        with self._shared_cursor() as cursor:
            cursor.execute(
                "INSERT INTO controller_objects(kind,id,data) VALUES(%s,%s,%s::jsonb) "
                "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
                (kind, object_id, self._json(value)),
            )
            self._audit(kind, object_id, value)
            return deepcopy(value)

    def _get(self, kind: str, object_id: str) -> dict[str, Any] | None:
        with self._shared_cursor() as cursor:
            cursor.execute(
                "SELECT data FROM controller_objects WHERE kind=%s AND id=%s", (kind, object_id)
            )
            row = cursor.fetchone()
            if not row:
                return None
            value = row[0]
            return value if isinstance(value, dict) else json.loads(value)

    def _list(self, kind: str) -> list[dict[str, Any]]:
        with self._shared_cursor() as cursor:
            cursor.execute("SELECT data FROM controller_objects WHERE kind=%s ORDER BY id", (kind,))
            rows = cursor.fetchall()
            return [row[0] if isinstance(row[0], dict) else json.loads(row[0]) for row in rows]

    # Keep a stable bound-method reference for the selective history reader.
    # An override or a reader rebound to another repository owns the whole list.
    _stock_list = _list

    def save_detector_weight_preset(self, preset: dict[str, Any]) -> dict[str, Any]:
        connection = self.connection
        with self._lock:
            detector_preset_storage.postgres_save(self, connection, preset)
        return deepcopy(preset)

    def get_detector_weight_preset(self, preset_id: str) -> dict[str, Any] | None:
        return self._get("detector-weight-preset", preset_id)

    def update_detector_weight_preset(
        self, preset_id: str, updates: dict[str, Any], *, set_as_default: bool = False
    ) -> dict[str, Any] | None:
        connection = self.connection
        with self._lock:
            return detector_preset_storage.postgres_update(
                self, connection, preset_id, updates, set_as_default=set_as_default
            )

    def list_detector_weight_presets(self) -> list[dict[str, Any]]:
        with self._lock:
            return self._list("detector-weight-preset")

    def delete_detector_weight_preset(self, preset_id: str) -> bool:
        connection = self.connection
        with self._lock:
            return detector_preset_storage.postgres_delete(self, connection, preset_id)

    def set_default_detector_weight_preset(self, preset_id: str) -> dict[str, Any] | None:
        connection = self.connection
        with self._lock:
            return detector_preset_storage.postgres_set_default(self, connection, preset_id)

    def save_candidates(self, job_id: str, candidates: list[dict[str, Any]]) -> None:
        connection = self.connection
        with self._lock:
            candidate_result_storage.postgres_save_candidates(
                self, job_id, candidates, connection=connection, timestamp=lambda: datetime.now(UTC)
            )

    def get_candidates(self, job_id: str) -> list[dict[str, Any]]:
        with self._shared_cursor() as cursor:
            return candidate_result_storage.postgres_get_candidates(self, job_id, cursor=cursor)

    @contextmanager
    def job_candidate_window(self, job_id: str) -> Iterator[candidate_window.WindowResult]:
        with self._shared_cursor() as cursor:
            yield candidate_window.postgres_window(cursor, job_id)

    def get_candidate(self, candidate_id: str) -> tuple[str, dict[str, Any]] | None:
        with self._shared_cursor() as cursor:
            return candidate_result_storage.postgres_get_candidate(
                self, candidate_id, cursor=cursor
            )

    def query_candidates(
        self,
        *,
        minimum_score: int = 0,
        severity: str | None = None,
        include_suppressed: bool = False,
    ) -> list[tuple[str, dict[str, Any]]]:
        return candidate_result_storage.postgres_query_candidates(
            self,
            minimum_score=minimum_score,
            severity=severity,
            include_suppressed=include_suppressed,
        )

    @staticmethod
    def _candidate_query_parts(
        minimum_score: int, severity: str | None, include_suppressed: bool
    ) -> tuple[list[str], list[Any]]:
        return candidate_result_storage.postgres_candidate_query_parts(
            minimum_score, severity, include_suppressed
        )

    def query_candidate_page(
        self,
        *,
        minimum_score: int,
        severity: str | None,
        include_suppressed: bool,
        sort: str,
        page: int,
        page_size: int,
    ) -> tuple[list[tuple[str, dict[str, Any]]], int]:
        return candidate_result_storage.postgres_query_candidate_page(
            self,
            minimum_score=minimum_score,
            severity=severity,
            include_suppressed=include_suppressed,
            sort=sort,
            page=page,
            page_size=page_size,
            copy_value=lambda value: deepcopy(value),
        )

    def query_candidate_refs(
        self,
        *,
        minimum_score: int,
        severity: str | None,
        include_suppressed: bool,
    ) -> list[tuple[str, bool]]:
        return candidate_result_storage.postgres_query_candidate_refs(
            self,
            minimum_score=minimum_score,
            severity=severity,
            include_suppressed=include_suppressed,
        )

    def candidate_workflow_counts(
        self,
        *,
        minimum_score: int,
        severity: str | None,
        include_suppressed: bool,
    ) -> dict[str, int]:
        return candidate_workflow_storage.postgres_candidate_workflow_counts(
            self,
            minimum_score=minimum_score,
            severity=severity,
            include_suppressed=include_suppressed,
        )

    def create_ai_run(self, run: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        from .historical_ai_storage import reject_generic_historical

        reject_generic_historical(run)
        connection = self.connection
        with self._lock:
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT pg_advisory_xact_lock(hashtextextended('pcap-export-admission',0))"
                    )
                    cursor.execute(
                        "INSERT INTO ai_analysis_runs"
                        "(run_id,analysis_job_id,idempotency_key,created_at,data) "
                        "VALUES(%s,%s,%s,%s,%s::jsonb) "
                        "ON CONFLICT(analysis_job_id,idempotency_key) DO NOTHING "
                        "RETURNING data",
                        (
                            run["id"],
                            run["analysis_job_id"],
                            run["idempotency_key"],
                            run["created_at"],
                            self._json(run),
                        ),
                    )
                    row = cursor.fetchone()
                    if row is None:
                        existing = historical_sql.RunSQL(cursor, True).get(
                            "analysis_job_id=? AND idempotency_key=?",
                            (run["analysis_job_id"], run["idempotency_key"]),
                        )
                        if existing is None:
                            raise RuntimeError("AI run idempotency conflict could not be read")
                        historical_runs.require(
                            historical_runs.OWNER_KEY not in existing,
                            "BASELINE_IDEMPOTENCY_CONFLICT",
                        )
                        connection.commit()
                        return existing, False
                    cursor.execute(
                        "INSERT INTO audit_events(kind,object_id,occurred_at,data) "
                        "VALUES('ai-run',%s,%s,%s::jsonb)",
                        (run["id"], datetime.now(UTC), self._json(run)),
                    )
                connection.commit()
                return deepcopy(run), True
            except Exception:
                connection.rollback()
                raise

    @contextmanager
    def _historical_connection(self) -> Iterator[Any]:
        with self._lock:
            connection = self.connection
            try:
                yield connection
            except historical_runs.HistoricalStorageOutcomeUnknown:
                self._connection = None
                historical_sql.close_quarantined(connection)
                raise

    def _confirm_historical_run(self, run: dict[str, Any]) -> None:
        import psycopg

        historical_sql.confirm_run(
            run, lambda: psycopg.connect(self.database_url, autocommit=False), postgres=True
        )

    def save_ai_run(self, run: dict[str, Any]) -> dict[str, Any]:
        with self._historical_connection() as connection:
            with historical_sql.transaction(connection, postgres=True, write=True) as cursor:
                saved = historical_sql.RunSQL(cursor, True).save(run)
            if historical_runs.OWNER_KEY in saved:
                self._confirm_historical_run(saved)
            return deepcopy(saved)

    def admit_historical_ai_run(
        self,
        request: historical_dto.HistoricalAdmissionRequest,
        builder: historical_runs.Builder,
        *,
        admission: BaselineAdmission | None = None,
    ) -> tuple[dict[str, Any], bool]:
        request = historical_dto.checked_request(request)
        with BaselineLease(admission) as lease, self._historical_connection() as connection:
            with historical_sql.transaction(connection, postgres=True, write=True) as cursor:
                run, created = historical_sql.RunSQL(cursor, True).admit(request, builder, lease)
            self._confirm_historical_run(run)
            return run, created

    def get_ai_run_by_request(self, job_id: str, idempotency_key: str) -> dict[str, Any] | None:
        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=True) as cursor,
        ):
            return historical_sql.RunSQL(cursor, True).get(
                "analysis_job_id=? AND idempotency_key=?", (job_id, idempotency_key)
            )

    def get_ai_run(self, run_id: str) -> dict[str, Any] | None:
        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=True) as cursor,
        ):
            return historical_sql.RunSQL(cursor, True).get("run_id=?", (run_id,), compact=True)

    def list_ai_runs(self, job_id: str) -> list[dict[str, Any]]:
        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=True) as cursor,
        ):
            cursor.execute(
                "SELECT ctid::text FROM ai_analysis_runs "
                "WHERE analysis_job_id=%s ORDER BY created_at DESC",
                (job_id,),
            )
            ids = cursor.fetchall()
            store = historical_sql.RunSQL(cursor, True)
            return [
                cast(dict[str, Any], store.get("ctid=?::tid", (row[0],), compact=True))
                for row in ids
            ]

    def save_ai_assessment(self, assessment: dict[str, Any]) -> dict[str, Any]:
        import psycopg

        from .historical_ai_descendants import SQLAccess, confirm_descendant

        with self._historical_connection() as connection:
            with historical_sql.transaction(connection, postgres=True, write=True) as cursor:
                saved = SQLAccess(cursor, True).save("A", assessment)
            if saved.get("baseline_mode") == "historical":
                confirm_descendant(
                    "A",
                    saved,
                    lambda: psycopg.connect(self.database_url, autocommit=False),
                    postgres=True,
                )
            return saved

    def get_ai_assessment(self, assessment_id: str) -> dict[str, Any] | None:
        from .historical_ai_descendants import SQLAccess

        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=True) as cursor,
        ):
            return SQLAccess(cursor, True).get("A", assessment_id)

    def list_ai_assessments(self, run_id: str) -> list[dict[str, Any]]:
        from .historical_ai_descendants import SQLAccess

        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=True) as cursor,
        ):
            return SQLAccess(cursor, True).list("A", run_id)

    def save_ai_artifact(self, artifact: dict[str, Any]) -> dict[str, Any]:
        import psycopg

        from .historical_ai_descendants import SQLAccess, confirm_descendant

        with self._historical_connection() as connection:
            with historical_sql.transaction(connection, postgres=True, write=True) as cursor:
                saved = SQLAccess(cursor, True).save("T", artifact)
            if saved.get("baseline_mode") == "historical":
                confirm_descendant(
                    "T",
                    saved,
                    lambda: psycopg.connect(self.database_url, autocommit=False),
                    postgres=True,
                )
            return saved

    def get_ai_artifact(self, artifact_id: str) -> dict[str, Any] | None:
        from .historical_ai_descendants import SQLAccess

        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=True) as cursor,
        ):
            return SQLAccess(cursor, True).get("T", artifact_id)

    def list_ai_artifacts(self, assessment_id: str) -> list[dict[str, Any]]:
        from .historical_ai_descendants import SQLAccess

        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=True) as cursor,
        ):
            return SQLAccess(cursor, True).list("T", assessment_id)

    def save_ai_feedback(self, feedback: dict[str, Any]) -> dict[str, Any]:
        import psycopg

        from .historical_ai_descendants import SQLAccess, confirm_descendant

        with self._historical_connection() as connection:
            with historical_sql.transaction(connection, postgres=True, write=True) as cursor:
                saved = SQLAccess(cursor, True).save("F", feedback)
            if saved.get("baseline_mode") == "historical":
                confirm_descendant(
                    "F",
                    saved,
                    lambda: psycopg.connect(self.database_url, autocommit=False),
                    postgres=True,
                )
            return saved

    def list_ai_feedback(self, assessment_id: str) -> list[dict[str, Any]]:
        from .historical_ai_descendants import SQLAccess

        with (
            self._historical_connection() as connection,
            historical_sql.transaction(connection, postgres=True) as cursor,
        ):
            return SQLAccess(cursor, True).list("F", assessment_id)

    def append_audit_event(self, kind: str, object_id: str, data: dict[str, Any]) -> None:
        self._audit(kind, object_id, data)

    def query_dashboard(self, generated_at: datetime) -> dict[str, Any]:
        with self._shared_cursor() as cursor:
            return dashboard_storage.postgres_dashboard(self, cursor, generated_at)

    def list_candidate_sets(self) -> dict[str, list[dict[str, Any]]]:
        with self._shared_cursor() as cursor:
            return candidate_result_storage.postgres_list_candidate_sets(self, cursor=cursor)

    def get_integration_settings(self) -> dict[str, Any] | None:
        return self._get("integration_settings", "global")

    def save_integration_settings(
        self, settings: dict[str, Any], expected_version: int
    ) -> tuple[dict[str, Any] | None, str]:
        connection = self.connection
        with self._lock:
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT data FROM controller_objects "
                        "WHERE kind='integration_settings' AND id='global' FOR UPDATE"
                    )
                    row = cursor.fetchone()
                    value = row[0] if row else None
                    current = (
                        value if isinstance(value, dict) else json.loads(value) if value else None
                    )
                    if int((current or {}).get("version", 0)) != expected_version:
                        connection.commit()
                        return current, "CONFLICT"
                    cursor.execute(
                        "INSERT INTO controller_objects(kind,id,data) "
                        "VALUES('integration_settings','global',%s::jsonb) "
                        "ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
                        (self._json(settings),),
                    )
                connection.commit()
                return deepcopy(settings), "OK"
            except Exception:
                connection.rollback()
                raise

    def save_candidate_decision(self, decision: dict[str, Any]) -> dict[str, Any]:
        return self._put("candidate-decision", decision["id"], decision)

    def list_candidate_decisions(self, candidate_id: str | None = None) -> list[dict[str, Any]]:
        return candidate_workflow_storage.postgres_list_candidate_decisions(self, candidate_id)

    def save_candidate_action(self, action: dict[str, Any]) -> dict[str, Any]:
        return self._put("candidate-action", action["id"], action)

    def list_candidate_actions(self, candidate_id: str | None = None) -> list[dict[str, Any]]:
        return candidate_workflow_storage.postgres_list_candidate_actions(self, candidate_id)

    def save_candidate_ti_lookup(self, lookup: dict[str, Any]) -> dict[str, Any]:
        return self._put("candidate-ti-lookup", lookup["id"], lookup)

    def list_candidate_ti_lookups(self, candidate_id: str | None = None) -> list[dict[str, Any]]:
        return candidate_workflow_storage.postgres_list_candidate_ti_lookups(self, candidate_id)

    def save_candidate_misp_action(self, action: dict[str, Any]) -> dict[str, Any]:
        return self._put("candidate-misp-action", action["id"], action)

    def claim_candidate_misp_action(self, action: dict[str, Any]) -> bool:
        connection = self.connection
        with self._lock:
            return candidate_workflow_storage.postgres_claim_candidate_misp_action(
                self, connection, action
            )

    def list_candidate_misp_actions(self, candidate_id: str | None = None) -> list[dict[str, Any]]:
        return candidate_workflow_storage.postgres_list_candidate_misp_actions(self, candidate_id)

    def list_candidate_workflow_records(
        self, candidate_ids: list[str]
    ) -> dict[str, list[dict[str, Any]]]:
        return candidate_workflow_storage.postgres_list_candidate_workflow_records(
            self, candidate_ids
        )

    @staticmethod
    def _lock_candidate_parent_first(cursor: Any, candidate_id: str) -> tuple[str, Any] | None:
        # Discovery is deliberately unlocked. Never acquire a job after a candidate lock.
        return candidate_workflow_storage.postgres_lock_candidate_parent_first(cursor, candidate_id)

    def update_candidate(self, candidate_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
        "Update a candidate by ID across all jobs."
        connection = self.connection
        with self._lock:
            return candidate_workflow_storage.postgres_update_candidate(
                self, connection, candidate_id, updates
            )

    def delete_candidate(self, candidate_id: str) -> bool:
        "Delete a candidate by ID across all jobs."
        connection = self.connection
        with self._lock:
            return candidate_workflow_storage.postgres_delete_candidate(
                self, connection, candidate_id
            )

    def save_flow_label(self, label: dict[str, Any]) -> dict[str, Any]:
        return self._put("flow_label", label["id"], label)

    def list_flow_labels(self, job_id: str | None = None) -> list[dict[str, Any]]:
        if job_id is None:
            return sorted(self._list("flow_label"), key=lambda item: str(item["created_at"]))
        with self._shared_cursor() as cursor:
            cursor.execute(
                "SELECT data FROM controller_objects "
                "WHERE kind='flow_label' AND data->>'job_id'=%s ORDER BY id",
                (job_id,),
            )
            rows = cursor.fetchall()
            labels = [row[0] if isinstance(row[0], dict) else json.loads(row[0]) for row in rows]
            return sorted(labels, key=lambda item: str(item["created_at"]))

    def save_payload_signature(self, signature: dict[str, Any]) -> dict[str, Any]:
        return self._put("payload_signature", signature["id"], signature)

    def get_payload_signature(self, signature_id: str) -> dict[str, Any] | None:
        return self._get("payload_signature", signature_id)

    def list_payload_signatures(self) -> list[dict[str, Any]]:
        return sorted(
            self._list("payload_signature"),
            key=lambda item: str(item["created_at"]),
        )

    def delete_payload_signature(self, signature_id: str) -> bool:
        with self._shared_cursor() as cursor:
            cursor.execute(
                "DELETE FROM controller_objects WHERE kind='payload_signature' AND id=%s",
                (signature_id,),
            )
            deleted = bool(cursor.rowcount > 0)
            if deleted:
                self._audit("payload_signature-delete", signature_id, {"id": signature_id})
            return deleted

    def save_allowlist(self, entry: dict[str, Any]) -> dict[str, Any]:
        return self._put("allowlist", entry["id"], entry)

    def list_allowlist(self) -> list[dict[str, Any]]:
        return self._list("allowlist")

    def delete_allowlist(self, entry_id: str) -> bool:
        with self._shared_cursor() as cursor:
            cursor.execute(
                "DELETE FROM controller_objects WHERE kind='allowlist' AND id=%s", (entry_id,)
            )
            deleted = cursor.rowcount > 0
            if deleted:
                self._audit("allowlist-delete", entry_id, {"id": entry_id})
            return bool(deleted)
