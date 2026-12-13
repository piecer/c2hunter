"""Source descriptors and request-wide accounting for a single PCAP export."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, cast

from .api_errors import ApiError
from .config import Settings
from .pcap_indexed_export import IndexedMatchBatch
from .pcap_stream import MatchedPacketRecord, SourceScanResult

Descriptor = tuple[dict[str, Any], bytes | None]


def _is_sha256_hex_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdefABCDEF" for character in value)
    )


@dataclass(frozen=True)
class ExportSource:
    job: dict[str, Any]
    job_id: str
    canonical: dict[str, Any] | None = None
    retained: bytes | None = None
    segments: list[dict[str, Any]] = field(default_factory=list)

    def descriptors(self, sensor_ids: list[str]) -> list[Descriptor]:
        if self.canonical is not None:
            return [
                (
                    {
                        "id": self.job_id,
                        "sensor_id": str(sensor_ids[0]),
                        "size_bytes": self.canonical.get("size_bytes"),
                        "sha256": self.canonical.get("sha256"),
                        "_canonical": True,
                    },
                    None,
                )
            ]
        if self.retained is not None:
            expected_digest = (self.job.get("source") or {}).get("sha256")
            return [
                (
                    {
                        "id": self.job_id,
                        "sensor_id": str(sensor_ids[0]),
                        "size_bytes": len(self.retained),
                        "sha256": str(expected_digest or ""),
                    },
                    self.retained,
                )
            ]
        return [(segment, None) for segment in self.segments]


def _declared_sizes(source_descriptors: list[Descriptor]) -> list[int]:
    try:
        declared_source_sizes = []
        for descriptor, _content in source_descriptors:
            size_value = descriptor.get("size_bytes")
            if isinstance(size_value, bool) or not isinstance(size_value, int | str):
                raise ValueError
            declared_source_sizes.append(int(size_value))
    except (TypeError, ValueError) as exc:
        raise ApiError(
            409,
            "PCAP_SOURCE_INTEGRITY_ERROR",
            "retained PCAP size metadata is invalid",
        ) from exc
    if any(size < 0 for size in declared_source_sizes):
        raise ApiError(
            409,
            "PCAP_SOURCE_INTEGRITY_ERROR",
            "retained PCAP size metadata is invalid",
        )
    for descriptor, _content in source_descriptors:
        if not _is_sha256_hex_digest(descriptor.get("sha256")):
            raise ApiError(
                409,
                "PCAP_SOURCE_INTEGRITY_ERROR",
                "retained PCAP digest metadata is invalid",
            )
    return declared_source_sizes


@dataclass
class ExportScan:
    """Only verified scans (or a complete indexed batch) debit the request budget."""

    source: ExportSource
    sensor_ids: list[str]
    descriptors: list[Descriptor]
    streaming: bool
    declared_sizes: list[int]
    source_total_bytes: int
    scan_max_bytes: int
    scan_max_packets: int
    remaining_packets: int
    scanned_source_bytes: int = 0
    scanned_source_capture_count: int = 0
    source_truncation_reasons: list[str] = field(default_factory=list)
    source_records: list[dict[str, Any]] = field(default_factory=list)
    matched_records: list[MatchedPacketRecord] = field(default_factory=list)
    source_manifest: list[dict[str, str]] = field(default_factory=list)

    @classmethod
    def start(cls, source: ExportSource, settings: Settings) -> ExportScan:
        sensor_ids = source.job.get("sensor_ids") or ["uploaded"]
        descriptors = source.descriptors(sensor_ids)
        streaming = settings.pcap_export_pipeline == "streaming" and all(
            content is None for _descriptor, content in descriptors
        )
        sizes = _declared_sizes(descriptors)
        total = sum(sizes)
        max_bytes = cast(int, settings.pcap_export_scan_max_bytes)
        max_packets = cast(int, settings.pcap_export_scan_max_packets)
        return cls(
            source=source,
            sensor_ids=sensor_ids,
            descriptors=descriptors,
            streaming=streaming,
            declared_sizes=sizes,
            source_total_bytes=total,
            scan_max_bytes=max_bytes,
            scan_max_packets=max_packets,
            remaining_packets=max_packets,
        )

    def next_byte_budget(self) -> int | None:
        if self.remaining_packets < 1:
            self.source_truncation_reasons.append("SOURCE_PACKET_LIMIT")
            return None
        remaining = self.scan_max_bytes - self.scanned_source_bytes
        if remaining < 1:
            self.source_truncation_reasons.append("SOURCE_BYTE_LIMIT")
            return None
        return remaining

    def accept_indexed(self, batch: IndexedMatchBatch) -> None:
        self.matched_records.extend(batch.records)
        self.source_manifest.extend(
            {"id": source_id, "sha256": digest} for source_id, digest in batch.source_manifest
        )
        self.scanned_source_bytes = batch.scanned_source_bytes
        self.scanned_source_capture_count = batch.scanned_source_capture_count
        self.remaining_packets = self.scan_max_packets - batch.scanned_packet_count
        self.source_truncation_reasons.extend(batch.truncation_reasons)

    @property
    def scanned_packet_count(self) -> int:
        if self.descriptors:
            return self.scan_max_packets - self.remaining_packets
        return len(self.source_records)

    def accept_verified(
        self,
        source_id: str,
        result: SourceScanResult,
        provisional_packets: int,
        provisional: list[MatchedPacketRecord],
    ) -> bool:
        self.source_manifest.append({"id": source_id, "sha256": result.actual_sha256})
        self.scanned_source_bytes += result.admitted_bytes
        self.remaining_packets -= result.admitted_packets
        if provisional_packets:
            self.scanned_source_capture_count += 1
        self.matched_records.extend(provisional)
        if result.byte_limited:
            self.source_truncation_reasons.append("SOURCE_BYTE_LIMIT")
        if result.packet_limited:
            self.source_truncation_reasons.append("SOURCE_PACKET_LIMIT")
        return result.byte_limited or result.packet_limited
