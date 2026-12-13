"""Fixed wire and lifecycle witnesses from 0855558, using real capture/index producers."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any, Literal

import pytest
from c2hunter_analysis.pcap import parse_pcap
from test_pcap_indexed_executor import _setup_live_repository
from test_pcap_posting_selection import _capture, _job, _udp_packet

from c2hunter_controller.api_errors import ApiError
from c2hunter_controller.capture_sink import CaptureArtifact, CaptureStorageError
from c2hunter_controller.config import Settings
from c2hunter_controller.pcap import build_capture_to_sink
from c2hunter_controller.pcap_export_queue import PcapExportQueue
from c2hunter_controller.pcap_export_service import (
    PcapExportDependencies,
    PcapExportExecutor,
    build_async_job,
)
from c2hunter_controller.pcap_export_worker import (
    ExportCancelled,
    ExportTimedOut,
    create_pcap_export_worker,
)
from c2hunter_controller.pcap_indexed_export import (
    IndexedMatchFactory,
    create_indexed_match_factory_from_settings,
)
from c2hunter_controller.pcap_offset_index import (
    build_live_segment_index,
    build_offline_upload_index,
)
from c2hunter_controller.pcap_posting_index_worker import create_posting_operation_builder
from c2hunter_controller.repositories import ArtifactStorageError, MemoryRepository
from c2hunter_controller.schemas import PcapExportCreate

_PACKET = _udp_packet("10.0.0.1", "203.0.113.8", 50_000, 443)
_CLASSIC = bytes.fromhex(
    "d4c3b2a1020004000000000000000000360000000100000000f153657b0000003600000036000000"
    "02000000000202000000000108004500002800010000401100000a000001cb007108c35001bb0014"
    "000073616d652d7061796c6f6164"
)
_MULTI = bytes.fromhex(
    "0a0d0d0a1c0000004d3c2b1a01000000ffffffffffffffff1c000000010000001400000001000000"
    "3600000014000000060000005800000000000000240a06007b401e18360000003600000002000000"
    "000202000000000108004500002800010000401100000a000001cb007108c35001bb001400007361"
    "6d652d7061796c6f6164000058000000010000001400000001000000360000001400000006000000"
    "5800000001000000240a06007b401e18360000003600000002000000000202000000000108004500"
    "002800010000401100000a000002cb007109c35101bb0014000073616d652d7061796c6f61640000"
    "58000000"
)
_START = [
    {"phase": "SNAPSHOT_VALIDATION", "percent": 1},
    {"phase": "SOURCE_FETCH", "percent": 5},
    {"phase": "SOURCE_SCAN", "percent": 10},
]
_SCAN_STAGES = ["source_read", "hash", "frame", "decode", "filter"]


def _source(
    kind: str, capture: bytes = _capture(_PACKET)
) -> tuple[MemoryRepository, dict[str, Any]]:
    if kind == "segments":
        repo, snapshot, _ = _setup_live_repository()
        return repo, snapshot
    repo = MemoryRepository()
    job = _job()
    if kind == "inline":
        job["flow_records"] = parse_pcap(
            capture, sensor_id="uploaded", internal_networks=job["internal_networks"]
        ).records
    else:
        job["source"] = {
            "packet_bytes_retained": kind != "retained",
            "size_bytes": len(capture),
            "sha256": hashlib.sha256(capture).hexdigest(),
            "capture_format": "PCAP",
        }
    repo.save_job(job)
    if kind != "inline":
        repo.save_job_capture("upload", capture)
    admitted = repo.snapshot_pcap_export_source("upload", {"job_id": "upload", "port": 443}, {})
    assert admitted is not None
    return repo, admitted


def _publish_indexes(repo: MemoryRepository, snapshot: dict[str, Any], settings: Settings) -> None:
    options: dict[str, Any] = {
        "max_packets": 100,
        "max_interfaces": 4,
        "batch_size": 4,
        "request_postings": True,
        "posting_queue_capacity": 4,
        "posting_max_attempts": 3,
    }
    for source in snapshot["source_manifest"]:
        key = source["id"]
        if snapshot["source_kind"] == "segment_manifest":
            assert repo.admit_live_segment_index(key, capacity=4, max_attempts=3).value == "QUEUED"
            claim = repo.claim_live_segment_index(now=datetime.now(UTC), lease_seconds=30)
            assert claim is not None and claim.lease_token
            assert build_live_segment_index(
                repo, key, attempt=claim.attempt, lease_token=claim.lease_token, **options
            )
        else:
            assert build_offline_upload_index(repo, key, **options)
        task = repo.claim_posting_index(lease_seconds=30)
        assert task is not None and task.lease_token
        operation = create_posting_operation_builder(settings, monotonic=time.monotonic)(
            repo,
            task=task,
            attempt=task.attempt,
            lease_token=task.lease_token,
            deadline=time.monotonic() + 30,
            should_cancel=lambda: False,
        )
        outcome = operation()
        assert not isinstance(outcome, bool) and outcome.published


def _factory(
    repo: MemoryRepository, snapshot: dict[str, Any], settings: Settings
) -> IndexedMatchFactory | None:
    if not settings.pcap_posting_index_enabled:
        return None
    _publish_indexes(repo, snapshot, settings)
    return create_indexed_match_factory_from_settings(repo, settings)


def _settings(path: str = "sequential", **overrides: Any) -> Settings:
    mode: Literal["off", "active", "shadow"] = "off"
    if path in {"indexed", "fallback"}:
        mode = "active"
    elif path == "shadow":
        mode = "shadow"
    options: dict[str, Any] = {
        "pcap_export_max_bytes": 4096,
        "pcap_export_scan_max_bytes": 4096,
        "pcap_export_scan_max_packets": 100,
        "pcap_export_spool_max_memory_bytes": 32,
        "pcap_export_pipeline": "legacy" if path == "legacy" else "streaming",
        "pcap_posting_index_enabled": mode != "off",
        "pcap_indexed_export_mode": mode,
        "pcap_indexed_export_canary_basis_points": 10_000 if mode == "shadow" else 0,
        "pcap_indexed_export_max_source_fraction_numerator": 9,
        "pcap_indexed_export_max_source_fraction_denominator": 10,
    }
    return Settings(environment="test", **{**options, **overrides})


def _expected(kind: str) -> dict[str, Any]:
    live = kind == "segments"
    job_id = "atomic-live" if live else "upload"
    count = 2 if live else 1
    manifest = [
        {
            "id": "segment-0" if live else job_id,
            "sha256": "2b5eef69529d9585dbeb97834d0540169f3d3c2537873b29c635fc4987b72a73",
        }
    ]
    if live:
        manifest.append(
            {
                "id": "segment-1",
                "sha256": "62fe647e943ba79fc776264e78fb839e630ef68497ce78987c28850a7fa3dcf8",
            }
        )
    elif kind == "inline":
        manifest = []
    size = 54 if kind == "inline" else 94 * count
    fmt = "PCAPNG" if live else "PCAP"
    return {
        "id": "export",
        "job_id": job_id,
        "source_job_id": job_id,
        "candidate_id": None,
        "status": "COMPLETED",
        "matched_packet_count": count,
        "exported_packet_count": count,
        "omitted_packet_count": 0,
        "truncated": False,
        "truncation_reasons": [],
        "size_bytes": 244 if live else 94,
        "sha256": (
            "8207d38dce68fcee53d4eca1d9c2e9fb8e535c4fc359d1853b2aef4942f915cb"
            if live
            else "50f958c271367134263b5a17c33a72373b83964070baa06247cb15120d88c88b"
        ),
        "capture_format": fmt,
        "filename": f"c2hunter-{job_id}-filtered-export.{fmt.lower()}",
        "filter": {
            "job_id": job_id,
            "port": 443,
            "include_filters": [],
            "exclude_filters": [],
            "candidate_ip": None,
        },
        "source_capture_count": len(manifest),
        "scanned_source_capture_count": len(manifest),
        "omitted_source_capture_count": 0,
        "source_total_bytes": size,
        "scanned_source_bytes": size,
        "scanned_packet_count": count,
        "output_byte_limit": 4096,
        "source_scan_byte_limit": 4096,
        "source_scan_packet_limit": 100,
        "source_manifest": manifest,
        "created_at": "2026-01-01T00:00:00+00:00",
        "error_code": None,
        "error": None,
        "principal_scope": None,
    }


def _expected_events(kind: str, path: str, expected: dict[str, Any]) -> list[Any]:
    events: list[Any] = list(_START)
    count = expected["scanned_packet_count"]
    if path in {"indexed", "shadow", "fallback"}:
        events.extend(["guard"] * (12 if count == 2 else 9))
        for order in range(count):
            events.append(
                {
                    "phase": "SOURCE_FETCH",
                    "scanned_packet_count": order,
                    "requested_range_bytes": 54,
                }
            )
            if path != "fallback" or order != count - 1:
                events.extend(["guard"] * (5 if count == 2 and order == 1 else 4))
    if kind == "inline":
        events.append({"phase": "SOURCE_SCAN", "scanned_packet_count": 0})
    elif path not in {"indexed", "legacy"}:
        events.extend([{"phase": "SOURCE_FETCH"}] * count)
    ranges = count if path in {"indexed", "shadow"} else 0
    return [
        *events,
        {
            "phase": "FILTER",
            "percent": 70,
            "scanned_source_bytes": expected["source_total_bytes"],
            "scanned_packet_count": count,
            "matched_packet_count": 0 if path == "legacy" else count,
        },
        {"phase": "SERIALIZE", "percent": 80},
        {"phase": "PUBLISH", "percent": 95, "exported_packet_count": count},
        {
            "path": "sequential" if path == "legacy" else path,
            "fallback_reason": "range_short" if path == "fallback" else "none",
            "shadow_parity": "match" if path == "shadow" else "not_applicable",
            "requested_range_count": ranges,
            "coalesced_range_count": ranges,
            "selected_payload_bytes": 54 * ranges,
            "fetched_bytes": 54 * ranges,
            "source_total_bytes": expected["source_total_bytes"],
        },
    ]


@pytest.mark.parametrize("io", ["legacy", "streaming"])
@pytest.mark.parametrize(
    ("kind", "path"),
    [
        (kind, path)
        for kind in ("canonical", "segments")
        for path in ("sequential", "legacy", "indexed", "shadow", "fallback")
    ]
    + [("inline", "sequential"), ("retained", "legacy")],
)
def test_complete_wire_and_execution_transcript(
    monkeypatch: pytest.MonkeyPatch, kind: str, path: str, io: str
) -> None:
    repo, snapshot = _source(kind)
    expected = _expected(kind)
    settings = _settings(path, pcap_artifact_io=io)
    events: list[Any] = []
    stages: dict[str, float] = {}
    factory = _factory(repo, snapshot, settings)
    if path == "fallback":
        read = repo.read_capture_range

        def short_last(source: Any, byte_range: Any) -> bytes:
            content = read(source, byte_range)
            if source.source_id == snapshot["source_manifest"][-1]["id"]:
                return content[:-1]
            return content

        monkeypatch.setattr(repo, "read_capture_range", short_last)

    def guard() -> None:
        events.append("guard")

    deps = PcapExportDependencies(
        clock=lambda: datetime(2026, 1, 1, tzinfo=UTC),
        indexed_match_factory=factory,
        rollout_observer=lambda **values: events.append(values),
    )
    payload = PcapExportCreate(job_id=expected["job_id"], port=443, idempotency_key="not-public")
    result = PcapExportExecutor(repo, settings, deps).execute(
        payload,
        stages,
        export_id="export",
        source_snapshot=None if kind == "retained" else snapshot,
        checkpoint=lambda **values: events.append(values),
        check_cancelled=guard,
        check_deadline=guard,
    )
    assert result == expected == repo.get_export_metadata("export")
    assert repo.export_content == {"export": _MULTI if kind == "segments" else _CLASSIC}
    assert events == _expected_events(kind, path, expected)
    scan = [] if path == "indexed" else ["filter"] if kind == "inline" else _SCAN_STAGES
    assert list(stages) == [*scan, "write", "save"]
    assert all(seconds >= 0 for seconds in stages.values())


@pytest.mark.parametrize("path", ["sequential", "legacy", "indexed", "shadow"])
@pytest.mark.parametrize("limit", [93, 94, 95, 187, 188, 189])
def test_segment_budget_is_request_wide(path: str, limit: int) -> None:
    repo, snapshot = _source("segments")
    settings = _settings(path, pcap_export_scan_max_bytes=limit)
    factory = _factory(repo, snapshot, settings)
    executor = PcapExportExecutor(
        repo, settings, PcapExportDependencies(indexed_match_factory=factory)
    )
    payload = PcapExportCreate(job_id="atomic-live")
    if limit == 95 and path in {"sequential", "shadow"}:
        # One byte left: streaming attempts a second decoder without an admitted
        # header. The legacy prefix and sparse planner instead admit zero bytes.
        with pytest.raises(ApiError) as error:
            executor.execute(payload, {}, source_snapshot=snapshot, export_id="e")
        assert (error.value.status, error.value.code, error.value.message) == (
            422,
            "INVALID_PCAP",
            "file is not a classic PCAP or PCAPNG capture",
        )
        assert not repo.exports
        return
    result = executor.execute(payload, {}, source_snapshot=snapshot, export_id="e")
    _assert_segment_prefix(repo, result, limit)


def _assert_segment_prefix(repo: MemoryRepository, result: dict[str, Any], limit: int) -> None:
    count = limit // 94
    assert result["scanned_source_bytes"] == count * 94 + (24 if limit % 94 >= 24 else 0)
    assert result["exported_packet_count"] == result["scanned_packet_count"] == count
    assert result["omitted_source_capture_count"] == 2 - count
    assert result["truncation_reasons"] == (["SOURCE_BYTE_LIMIT"] if count < 2 else [])
    assert result["error_code"] == (None if count else "PCAP_SOURCE_SCAN_LIMIT_TOO_SMALL")
    assert result["sha256"] == hashlib.sha256(repo.export_content["e"]).hexdigest()
    if count:
        assert repo.export_content["e"] == (_CLASSIC if count == 1 else _MULTI)


@pytest.mark.parametrize("path", ["sequential", "legacy", "indexed", "shadow"])
@pytest.mark.parametrize("limit", [1, 2, 3])
def test_empty_match_distinguishes_incomplete_prefix(path: str, limit: int) -> None:
    repo, snapshot = _source("segments")
    settings = _settings(path, pcap_export_scan_max_packets=limit)
    events: list[dict[str, Any]] = []
    factory = _factory(repo, snapshot, settings)
    deps = PcapExportDependencies(
        indexed_match_factory=factory, rollout_observer=lambda **values: events.append(values)
    )
    result = PcapExportExecutor(repo, settings, deps).execute(
        PcapExportCreate(job_id="atomic-live", port=444),
        {},
        source_snapshot=snapshot,
        export_id="e",
    )
    assert result["status"] == "FAILED"
    assert result["error_code"] == (
        "PCAP_SOURCE_SCAN_INCOMPLETE" if limit == 1 else "PCAP_NO_MATCH"
    )
    assert result["truncation_reasons"] == (["SOURCE_PACKET_LIMIT"] if limit == 1 else [])
    assert result["scanned_packet_count"] == min(limit, 2)
    assert repo.export_content == {
        "e": bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
    }
    # Posting admission can't allocate one packet across a two-source manifest.
    assert len(events) == 1
    if path == "indexed":
        assert events[0]["path"] == ("fallback" if limit == 1 else "indexed")
    if path == "shadow":
        assert events[0]["shadow_parity"] == ("error" if limit == 1 else "match")


@pytest.mark.parametrize("kind", ["canonical", "inline"])
@pytest.mark.parametrize("limit", [93, 94, 95])
def test_output_boundary(kind: str, limit: int) -> None:
    repo, snapshot = _source(kind)
    result = PcapExportExecutor(repo, _settings(pcap_export_max_bytes=limit)).execute(
        PcapExportCreate(job_id="upload"), {}, export_id="e", source_snapshot=snapshot
    )
    assert result["matched_packet_count"] == 1
    assert result["exported_packet_count"] == int(limit >= 94)
    assert result["error_code"] == ("PCAP_OUTPUT_LIMIT_TOO_SMALL" if limit < 94 else None)
    assert len(repo.export_content["e"]) <= limit


@pytest.mark.parametrize("path", ["legacy", "sequential"])
@pytest.mark.parametrize("bad_digest", [True, False])
def test_integrity_precedes_truncated_frame(path: str, bad_digest: bool) -> None:
    repo, snapshot = _source("canonical", _capture(_PACKET)[:-1])
    if bad_digest:
        snapshot["source_manifest"][0]["sha256"] = "a" * 64
    events: list[dict[str, Any]] = []
    stages: dict[str, float] = {}
    with pytest.raises(ApiError) as error:
        PcapExportExecutor(repo, _settings(path)).execute(
            PcapExportCreate(job_id="upload"),
            stages,
            source_snapshot=snapshot,
            checkpoint=lambda **values: events.append(values),
        )
    assert (error.value.status, error.value.code, error.value.message) == (
        (409, "PCAP_SOURCE_INTEGRITY_ERROR", "retained PCAP digest mismatch")
        if bad_digest
        else (422, "INVALID_PCAP", "classic PCAP packet data is truncated or oversized")
    )
    assert events == _START + ([{"phase": "SOURCE_FETCH"}] if path == "sequential" else [])
    assert list(stages) == _SCAN_STAGES[: 4 if path == "sequential" else 2 if bad_digest else 3]
    assert not repo.exports


@pytest.mark.parametrize("kind", ["canonical", "inline"])
@pytest.mark.parametrize("stop", [ExportCancelled, ExportTimedOut])
def test_mid_scan_abort_prevents_serialization(kind: str, stop: type[RuntimeError]) -> None:
    repo, snapshot = _source(kind, _capture(*([_PACKET] * 257)))
    events: list[dict[str, Any]] = []
    stages: dict[str, float] = {}

    def checkpoint(**values: Any) -> None:
        events.append(values)
        if values.get("scanned_packet_count") == 256:
            raise stop("halt")

    with pytest.raises(stop, match="halt"):
        PcapExportExecutor(
            repo, _settings(pcap_export_scan_max_bytes=30000, pcap_export_scan_max_packets=300)
        ).execute(
            PcapExportCreate(job_id="upload"),
            stages,
            source_snapshot=snapshot,
            checkpoint=checkpoint,
        )
    first: dict[str, Any] = (
        {"phase": "SOURCE_FETCH"}
        if kind == "canonical"
        else {"phase": "SOURCE_SCAN", "scanned_packet_count": 0}
    )
    assert events == [
        *_START,
        first,
        {"phase": "SOURCE_SCAN", "scanned_packet_count": 256},
    ]
    assert "write" not in stages and not repo.exports


def test_storage_failure_closes_rolled_artifact_without_retry_or_observation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, snapshot = _source("canonical")
    events: list[Any] = []
    artifacts: list[CaptureArtifact] = []
    stages: dict[str, float] = {}

    def writer(records: Any, **options: Any) -> CaptureArtifact:
        artifact = build_capture_to_sink(records, **options)
        assert artifact.rolled
        artifacts.append(artifact)
        return artifact

    def fail(metadata: dict[str, Any], chunks: Iterator[bytes], *, size_hint: int) -> None:
        assert metadata["sha256"] == "" and size_hint == 94
        events.append(next(chunks))
        raise ArtifactStorageError("offline")

    monkeypatch.setattr(repo, "save_export_stream", fail)
    deps = PcapExportDependencies(
        capture_writer=writer, rollout_observer=lambda **v: events.append(v)
    )
    with pytest.raises(ApiError) as error:
        PcapExportExecutor(repo, _settings(), deps).execute(
            PcapExportCreate(job_id="upload"),
            stages,
            source_snapshot=snapshot,
            checkpoint=lambda **v: events.append(v["phase"]),
        )
    assert (error.value.status, error.value.code, error.value.message) == (
        503,
        "PCAP_EXPORT_STORAGE_ERROR",
        "PCAP export persistence is temporarily unavailable",
    )
    assert events == [
        "SNAPSHOT_VALIDATION",
        "SOURCE_FETCH",
        "SOURCE_SCAN",
        "SOURCE_FETCH",
        "FILTER",
        "SERIALIZE",
        "PUBLISH",
        _CLASSIC,
    ]
    assert list(stages) == [*_SCAN_STAGES, "write", "save"]
    assert not repo.exports and len(artifacts) == 1
    with pytest.raises(ValueError, match="closed"):
        artifacts[0].read_bytes()


@pytest.mark.parametrize("io", ["legacy", "streaming"])
@pytest.mark.parametrize("path", ["sequential", "indexed", "shadow"])
def test_metadata_failure_closes_all_serialized_spools(path: str, io: str) -> None:
    repo, snapshot = _source("canonical")
    settings = _settings(path, pcap_artifact_io=io)
    artifacts: list[CaptureArtifact] = []
    rolled: list[bool] = []
    stages: dict[str, float] = {}
    phases: list[str] = []
    fault = RuntimeError("metadata clock unavailable")

    def writer(records: Any, **options: Any) -> CaptureArtifact:
        artifact = build_capture_to_sink(records, **options)
        artifacts.append(artifact)
        rolled.append(artifact.rolled)
        return artifact

    def clock() -> datetime:
        raise fault

    deps = PcapExportDependencies(
        clock=clock, capture_writer=writer, indexed_match_factory=_factory(repo, snapshot, settings)
    )
    try:
        with pytest.raises(RuntimeError) as error:
            PcapExportExecutor(repo, settings, deps).execute(
                PcapExportCreate(job_id="upload", port=443),
                stages,
                export_id="export",
                source_snapshot=snapshot,
                checkpoint=lambda **values: phases.append(values["phase"]),
            )
        assert error.value is fault
        assert phases[-1] == "SERIALIZE" and "PUBLISH" not in phases
        assert not repo.exports and "save" not in stages
        assert ("filter" in stages) == (path != "indexed")
        assert len(artifacts) == (2 if path == "shadow" else 1)
        assert rolled == [True] * len(artifacts)
        for artifact in artifacts:
            with pytest.raises(ValueError, match="closed"):
                artifact.read_bytes()
    finally:
        for artifact in artifacts:
            artifact.close()


@pytest.mark.parametrize("stop", [ExportCancelled, ExportTimedOut])
@pytest.mark.parametrize("cleanup_error", [False, True])
def test_publish_abort_closes_owned_spool_and_keeps_primary(
    stop: type[RuntimeError], cleanup_error: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, snapshot = _source("canonical")
    artifacts: list[CaptureArtifact] = []
    closed: list[CaptureArtifact] = []
    checkpoints: list[int] = []
    stages: dict[str, float] = {}
    aborted = stop("interrupted at publication")
    close = CaptureArtifact.close

    def writer(records: Any, **options: Any) -> CaptureArtifact:
        artifact = build_capture_to_sink(records, **options)
        assert artifact.rolled
        artifacts.append(artifact)
        return artifact

    def checked_close(artifact: CaptureArtifact) -> None:
        closed.append(artifact)
        close(artifact)
        if cleanup_error:
            raise CaptureStorageError("secondary cleanup error")

    def checkpoint(**values: Any) -> None:
        if values["phase"] == "PUBLISH":
            checkpoints.append(values["percent"])
            raise aborted

    monkeypatch.setattr(CaptureArtifact, "close", checked_close)
    deps = PcapExportDependencies(capture_writer=writer)
    try:
        with pytest.raises(stop) as error:
            PcapExportExecutor(repo, _settings(), deps).execute(
                PcapExportCreate(job_id="upload"),
                stages,
                source_snapshot=snapshot,
                checkpoint=checkpoint,
            )
        assert error.value is aborted
        assert checkpoints == [95] and not repo.exports and "save" not in stages
        assert len(artifacts) == 1 and closed == artifacts
        with pytest.raises(ValueError, match="closed"):
            artifacts[0].read_bytes()
    finally:
        for artifact in artifacts:
            if artifact not in closed:
                close(artifact)


@pytest.fixture
def faulty_spool(monkeypatch: pytest.MonkeyPatch):
    closed: list[bool] = []
    secondary = RuntimeError("spool close failed after release")

    def writer(records: Any, **options: Any) -> CaptureArtifact:
        artifact = build_capture_to_sink(records, **options)
        assert artifact.rolled
        spool = artifact._spool
        close = spool.close

        def fail_after_close() -> None:
            close()
            closed.append(spool.closed)
            raise secondary

        monkeypatch.setattr(spool, "close", fail_after_close)
        return artifact

    return writer, closed, secondary


@pytest.mark.parametrize("phase", ["cancel", "deadline", "metadata", "save", "close-only"])
def test_rolled_spool_close_error_precedence(phase, faulty_spool, monkeypatch):
    writer, closed, secondary = faulty_spool
    repo, snapshot = _source("canonical")
    primary = {
        "cancel": ExportCancelled(),
        "deadline": ExportTimedOut(),
        "metadata": ValueError("metadata unavailable"),
        "save": ArtifactStorageError("offline"),
        "close-only": secondary,
    }[phase]

    def clock():
        if phase == "metadata":
            raise primary
        return datetime.now(UTC)

    def checkpoint(**progress):
        if progress["phase"] == "PUBLISH" and phase in {"cancel", "deadline"}:
            raise primary

    def fail_save(metadata, chunks, *, size_hint):
        assert next(chunks) == _CLASSIC
        raise primary

    if phase == "save":
        monkeypatch.setattr(repo, "save_export_stream", fail_save)
    deps = PcapExportDependencies(capture_writer=writer, clock=clock)
    stages = {}
    with pytest.raises(ApiError if phase == "save" else type(primary)) as error:
        PcapExportExecutor(repo, _settings(), deps).execute(
            PcapExportCreate(job_id="upload"),
            stages,
            source_snapshot=snapshot,
            checkpoint=checkpoint,
        )
    assert closed == [True]
    assert ("save" in stages) == (phase in {"save", "close-only"})
    assert bool(repo.exports) == (phase == "close-only")
    if phase == "save":
        assert (error.value.status, error.value.code) == (503, "PCAP_EXPORT_STORAGE_ERROR")
        assert error.value.__cause__ is primary
    else:
        assert error.value is primary


def test_worker_retries_publish_deadline_despite_spool_close_failure(faulty_spool, monkeypatch):
    write, closed, _ = faulty_spool
    repo, snapshot = _source("segments")
    settings = _settings(pcap_export_job_timeout_seconds=121)
    job = build_async_job(
        settings=settings,
        principal_scope="local",
        requested_job_id="atomic-live",
        snapshot={
            **snapshot,
            "canonical_request": {"job_id": "atomic-live", "port": 443},
            "effective_limits": {},
            "policy_version": "pcap-export-v8",
        },
        candidate_id=None,
        idempotency_key="deadline-close",
    )
    PcapExportQueue(repo).enqueue(job, capacity=2, per_principal_limit=2)
    now = 0.0
    retries = []
    retry = repo.retry_pcap_export_job

    def writer(records, **options):
        nonlocal now
        artifact = write(records, **options)
        now = 121.0
        return artifact

    def observe(*args, **kwargs):
        retries.append((kwargs["error_code"], kwargs["transient"]))
        return retry(*args, **kwargs)

    monkeypatch.setattr(repo, "retry_pcap_export_job", observe)
    worker = create_pcap_export_worker(
        repo, settings, dependencies=PcapExportDependencies(capture_writer=writer)
    )
    worker.monotonic_clock = lambda: now
    assert worker.run_once()
    assert closed == [True] and not repo.exports
    assert retries == [("PCAP_EXPORT_TIMEOUT", True)]
    stored = repo.get_pcap_export_job(job["id"])
    assert stored is not None and stored["status"] == "QUEUED"
    assert stored["attempt"] == 1 and stored["lease_token"] is None
    assert stored["next_attempt_at"] > stored["updated_at"]
