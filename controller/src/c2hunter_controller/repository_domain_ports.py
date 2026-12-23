"""Storage ports with domain-specific values and runtime-resolvable annotations."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Protocol

from c2hunter_analysis.pcap_index import StructuralInterfaceEntry, StructuralPacketEntry
from c2hunter_analysis.pcap_postings import (
    PCAP_FILTER_CONTRACT_VERSION,
    PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION,
    PCAP_POSTING_INDEX_SCHEMA_VERSION,
    PostingChunk,
    PostingQueryLimits,
)

from . import historical_ai as historical_dto
from . import historical_ai_storage as historical_runs
from . import historical_generation as baseline_values
from . import historical_read as historical_reader
from .ai_investigation_contract import SourceSnapshot
from .ai_job_investigation_schema import JobPreparation
from .baseline_admission import BaselineAdmission
from .capture_source import CaptureSource
from .historical_baseline import QualityReview, ScopeConfig
from .pcap_indexed_export import CaptureByteRange
from .pcap_offset_index import (
    CaptureSourceVersion,
    SourceIndexBinding,
    StructuralIndexIdentityLookup,
    StructuralIndexLookup,
    StructuralIndexParentIdentity,
    StructuralIndexSnapshot,
)
from .pcap_offset_index_queue import IndexAdmission
from .pcap_posting_index import (
    PostingIndexIdentityLookup,
    PostingIndexLookup,
    PostingIndexSnapshot,
)
from .pcap_posting_index_queue import (
    PostingIndexAdmission,
    PostingIndexIntent,
    PostingIndexTask,
    PostingSourceKind,
)
from .repository_ports import AIRunReader


class BaselineStore(Protocol):
    def control_baseline_scope(
        self, scope_id: str, request: baseline_values.ControlRequest, actor: str, now: datetime
    ) -> baseline_values.ControlResult: ...
    def page_baseline_control_events(
        self, scope_id: str, offset: int = 0, limit: int = 20
    ) -> baseline_values.ControlPage: ...
    def create_baseline_scope(
        self, config: ScopeConfig, actor: str, now: datetime
    ) -> tuple[baseline_values.ScopeView, bool]: ...
    def get_baseline_scope(self, scope_id: str) -> baseline_values.ScopeView | None: ...
    def page_baseline_scopes(
        self, offset: int = 0, limit: int = 20
    ) -> baseline_values.ScopePage: ...
    def preview_baseline_source(
        self, scope_id: str, job_id: str, expected_revision: int, purpose: historical_reader.Purpose
    ) -> baseline_values.SourcePreview: ...
    def publish_baseline_source(
        self,
        scope_id: str,
        request: baseline_values.ApprovalRequest,
        actor: str,
        now: datetime,
        *,
        admission: BaselineAdmission | None = None,
    ) -> baseline_values.PublicationResult: ...
    def page_baseline_sources(
        self, scope_id: str, generation_id: str, offset: int = 0, limit: int = 20
    ) -> baseline_values.SourcePage: ...


class HistoricalSourceReader(Protocol):
    def read_historical_source(
        self,
        job_id: str,
        *,
        purpose: historical_reader.Purpose,
        scope: ScopeConfig,
        quality_review: QualityReview | None,
    ) -> historical_reader.HistoricalReadSnapshot: ...
    def read_investigation_source(
        self,
        job_id: str,
        *,
        expected_source_sha256: str | None = None,
    ) -> SourceSnapshot: ...
    def read_job_investigation_source(
        self,
        job_id: str,
        *,
        expected_source_sha256: str | None = None,
    ) -> JobPreparation: ...
    def read_ddos_reference(self, job_id: str, dataset_id: str) -> dict[str, Any]: ...


class StoredCaptureReader(Protocol):
    def get_job_capture(self, job_id: str) -> bytes | None: ...


class SegmentReader(Protocol):
    def get_sensor_pcap(self, segment_id: str) -> tuple[dict[str, Any], bytes] | None: ...


class SensorCaptures(SegmentReader, Protocol):
    def admit_live_segment_index(
        self, source_id: str, *, capacity: int, max_attempts: int
    ) -> IndexAdmission: ...
    def save_sensor_pcap_limited(
        self,
        segment: dict[str, Any],
        content: bytes,
        max_total_bytes: int | None,
        *,
        require_open_job: bool = False,
    ) -> tuple[dict[str, Any] | None, str]: ...
    def list_sensor_pcaps(self) -> list[dict[str, Any]]: ...


class CaptureStream(Protocol):
    def open_job_capture(self, job_id: str) -> CaptureSource | None: ...


class CapturePreparation(CaptureStream, Protocol):
    def claim_pcap_preparation(
        self, *, now: datetime, lease_seconds: int, max_attempts: int
    ) -> dict[str, Any] | None: ...
    def renew_pcap_preparation(
        self, job_id: str, *, attempt: int, lease_token: str, lease_seconds: int
    ) -> bool: ...
    def publish_pcap_preparation(
        self,
        job: dict[str, Any],
        *,
        attempt: int,
        lease_token: str,
    ) -> bool: ...
    def complete_pcap_preparation(
        self, job: dict[str, Any], *, attempt: int, lease_token: str
    ) -> bool: ...
    def fail_pcap_preparation(
        self, job: dict[str, Any], *, attempt: int, lease_token: str
    ) -> bool: ...


class SegmentStreams(Protocol):
    def open_sensor_pcap(self, segment_id: str) -> tuple[dict[str, Any], CaptureSource] | None: ...
    def list_sensor_pcaps_for_job(self, job_id: str) -> list[dict[str, Any]]: ...


class CaptureStore(
    SegmentStreams, CapturePreparation, StoredCaptureReader, SensorCaptures, Protocol
):
    def save_job_capture(self, job_id: str, content: bytes) -> None: ...
    def publish_job_capture(self, job: dict[str, Any], content: bytes) -> dict[str, Any] | None: ...
    def get_capture_source_version(self, source_id: str, /) -> CaptureSourceVersion | None: ...
    def get_live_capture_source_version(self, source_id: str, /) -> CaptureSourceVersion | None: ...
    def get_live_segment_index_metadata(self, source_id: str, /) -> dict[str, Any] | None: ...
    def read_capture_range(
        self, source: CaptureSourceVersion, byte_range: CaptureByteRange
    ) -> bytes: ...
    def save_sensor_pcap(self, segment: dict[str, Any], content: bytes) -> dict[str, Any]: ...


class StructuralIndexStore(Protocol):
    def begin_structural_index(
        self, build_id: str, binding: SourceIndexBinding, created_at: datetime
    ) -> None: ...
    def stage_structural_index_packets(
        self, build_id: str, packets: tuple[StructuralPacketEntry, ...]
    ) -> None: ...
    def publish_structural_index(
        self,
        build_id: str,
        binding: SourceIndexBinding,
        interfaces: tuple[StructuralInterfaceEntry, ...],
        packet_count: int,
        *,
        request_postings: bool = False,
        posting_schema_version: int = PCAP_POSTING_INDEX_SCHEMA_VERSION,
        posting_parser_contract_version: int = PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION,
        filter_contract_version: int = PCAP_FILTER_CONTRACT_VERSION,
    ) -> bool: ...
    def abort_structural_index(self, build_id: str) -> None: ...
    def get_structural_index(self, binding: SourceIndexBinding) -> StructuralIndexLookup: ...
    def get_structural_index_identity(
        self, source: CaptureSourceVersion
    ) -> StructuralIndexIdentityLookup: ...
    def delete_structural_indexes_for_source(
        self, source_id: str, *, source_kind: str = "PCAP_UPLOAD"
    ) -> None: ...
    def cleanup_stale_structural_indexes(self, *, before: datetime, limit: int) -> int: ...


class PostingIndexStore(Protocol):
    def request_posting_index(
        self, source_version: CaptureSourceVersion, parent: StructuralIndexSnapshot
    ) -> PostingIndexIntent | None: ...
    def request_posting_index_backfill(self, *, limit: int) -> int: ...
    def admit_posting_index(
        self,
        source_kind: PostingSourceKind,
        source_id: str,
        *,
        capacity: int,
        max_attempts: int,
    ) -> PostingIndexAdmission: ...
    def claim_posting_index(self, *, lease_seconds: int) -> PostingIndexTask | None: ...
    def heartbeat_posting_index(
        self,
        source_kind: PostingSourceKind,
        source_id: str,
        *,
        attempt: int,
        lease_token: str,
        lease_seconds: int,
    ) -> bool: ...
    def fail_posting_index(
        self,
        source_kind: PostingSourceKind,
        source_id: str,
        *,
        attempt: int,
        lease_token: str,
        transient: bool,
        error_code: str,
        retry_base_seconds: int,
    ) -> bool: ...
    def recover_posting_indexes(self) -> int: ...
    def reconcile_posting_indexes(
        self,
        *,
        capacity: int,
        max_attempts: int,
        limit: int,
    ) -> int: ...
    def get_posting_index_queue_depth(self) -> dict[str, int]: ...
    def cleanup_terminal_posting_indexes(self, *, max_age_seconds: int, limit: int) -> int: ...
    def cleanup_stale_posting_indexes(self, *, max_age_seconds: int, limit: int) -> int: ...
    def begin_posting_index(
        self,
        snapshot: PostingIndexSnapshot,
        *,
        attempt: int,
        lease_token: str,
    ) -> None:
        raise NotImplementedError("posting indexes are unavailable")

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
        raise NotImplementedError("posting indexes are unavailable")

    def publish_posting_index(
        self,
        build_id: str,
        *,
        source_version: CaptureSourceVersion,
        parent: StructuralIndexSnapshot,
        attempt: int,
        lease_token: str,
    ) -> bool:
        raise NotImplementedError("posting indexes are unavailable")

    def get_posting_index(
        self,
        source_version: CaptureSourceVersion,
        parent: StructuralIndexSnapshot,
        limits: PostingQueryLimits | None = None,
    ) -> PostingIndexLookup:
        raise NotImplementedError("posting indexes are unavailable")

    def get_posting_index_identity(
        self,
        source_version: CaptureSourceVersion,
        parent: StructuralIndexParentIdentity,
    ) -> PostingIndexIdentityLookup:
        raise NotImplementedError("posting indexes are unavailable")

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
        raise NotImplementedError("posting indexes are unavailable")


class AIStore(AIRunReader, Protocol):
    def create_ai_run(self, run: dict[str, Any]) -> tuple[dict[str, Any], bool]: ...
    def admit_historical_ai_run(
        self,
        request: historical_dto.HistoricalAdmissionRequest,
        builder: historical_runs.Builder,
        *,
        admission: BaselineAdmission | None = None,
    ) -> tuple[dict[str, Any], bool]: ...
    def get_ai_run_by_request(self, job_id: str, idempotency_key: str) -> dict[str, Any] | None: ...
    def save_ai_run(self, run: dict[str, Any]) -> dict[str, Any]: ...
    def list_ai_runs(self, job_id: str) -> list[dict[str, Any]]: ...
    def save_ai_assessment(self, assessment: dict[str, Any]) -> dict[str, Any]: ...
    def get_ai_assessment(self, assessment_id: str) -> dict[str, Any] | None: ...
    def list_ai_assessments(self, run_id: str) -> list[dict[str, Any]]: ...
    def save_ai_artifact(self, artifact: dict[str, Any]) -> dict[str, Any]: ...
    def get_ai_artifact(self, artifact_id: str) -> dict[str, Any] | None: ...
    def list_ai_artifacts(self, assessment_id: str) -> list[dict[str, Any]]: ...
    def save_ai_feedback(self, feedback: dict[str, Any]) -> dict[str, Any]: ...
    def list_ai_feedback(self, assessment_id: str) -> list[dict[str, Any]]: ...
