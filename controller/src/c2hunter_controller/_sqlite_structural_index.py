"""SQLite structural index publication and lookup on the job storage connection."""

from __future__ import annotations

import json
from dataclasses import asdict, replace
from datetime import datetime

from c2hunter_analysis.pcap_index import (
    StructuralInterfaceEntry,
    StructuralPacketEntry,
)
from c2hunter_analysis.pcap_postings import (
    PCAP_FILTER_CONTRACT_VERSION,
    PCAP_POSTING_INDEX_PARSER_CONTRACT_VERSION,
    PCAP_POSTING_INDEX_SCHEMA_VERSION,
)

from ._capture_policy import (
    _job_matches_structural_binding,
)
from .pcap_offset_index import (
    CaptureSourceVersion,
    IndexAvailability,
    SourceIndexBinding,
    StructuralIndexIdentityLookup,
    StructuralIndexLookup,
    StructuralIndexSnapshot,
    structural_index_digest,
    structural_index_identity,
    structural_index_identity_availability,
    validate_structural_index,
)
from .pcap_offset_index_queue import (
    eligible_live_segment,
)
from .pcap_posting_index_queue import (
    PostingIndexIntent,
    PostingIndexIntentStatus,
    PostingIndexTaskSpec,
)
from .pcap_posting_index_queue import _put_intent as put_posting_intent
from .sqlite_repository import SQLiteJobStorage


class SQLiteStructuralStorage(SQLiteJobStorage):
    def begin_structural_index(
        self, build_id: str, binding: SourceIndexBinding, created_at: datetime
    ) -> None:
        with self._lock, self.connection:
            self.connection.execute(
                "INSERT INTO pcap_offset_index_generations("
                "build_id,source_kind,source_id,state,binding,created_at) "
                "VALUES(?,?,?,'STAGING',?,?)",
                (
                    build_id,
                    binding.source_kind,
                    binding.source_id,
                    self._serialize(asdict(binding)),
                    created_at.isoformat(),
                ),
            )

    def stage_structural_index_packets(
        self, build_id: str, packets: tuple[StructuralPacketEntry, ...]
    ) -> None:
        if not packets:
            return
        with self._lock, self.connection:
            row = self.connection.execute(
                "SELECT COALESCE(MAX(packet_index)+1,0) FROM pcap_offset_index_packets "
                "WHERE build_id=?",
                (build_id,),
            ).fetchone()
            if row is None or int(row[0]) != packets[0].packet_index:
                raise ValueError("structural packet rows are not contiguous")
            self.connection.executemany(
                "INSERT INTO pcap_offset_index_packets(build_id,packet_index,data) VALUES(?,?,?)",
                [
                    (build_id, packet.packet_index, self._serialize(asdict(packet)))
                    for packet in packets
                ],
            )

    def _load_structural_snapshot(self, build_id: str) -> StructuralIndexSnapshot | None:
        row = self.connection.execute(
            "SELECT binding,created_at,index_sha256,packet_count,interface_count "
            "FROM pcap_offset_index_generations "
            "WHERE build_id=? AND state='READY'",
            (build_id,),
        ).fetchone()
        if row is None or row[2] is None:
            return None
        binding = SourceIndexBinding(**json.loads(row[0]))
        interfaces = tuple(
            StructuralInterfaceEntry(**json.loads(item[0]))
            for item in self.connection.execute(
                "SELECT data FROM pcap_offset_index_interfaces WHERE build_id=? "
                "ORDER BY interface_ordinal",
                (build_id,),
            ).fetchall()
        )
        packets = tuple(
            StructuralPacketEntry(**json.loads(item[0]))
            for item in self.connection.execute(
                "SELECT data FROM pcap_offset_index_packets WHERE build_id=? ORDER BY packet_index",
                (build_id,),
            ).fetchall()
        )
        if row[3] is None or row[4] is None:
            raise ValueError("ready structural index counts are missing")
        if int(row[3]) != len(packets) or int(row[4]) != len(interfaces):
            raise ValueError("ready structural index counts do not match child rows")
        return StructuralIndexSnapshot(
            build_id,
            binding,
            datetime.fromisoformat(str(row[1])),
            str(row[2]),
            interfaces,
            packets,
        )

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
    ) -> bool:
        with self._lock:
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                generation = self.connection.execute(
                    "SELECT binding FROM pcap_offset_index_generations "
                    "WHERE build_id=? AND state='STAGING'",
                    (build_id,),
                ).fetchone()
                job = self.get_job_summary(binding.source_id)
                source_version = self.connection.execute(
                    "SELECT source_kind,source_id,object_key,source_version_id,source_size_bytes,"
                    "source_sha256 FROM pcap_capture_source_versions "
                    "WHERE source_kind='PCAP_UPLOAD' AND source_id=?",
                    (binding.source_id,),
                ).fetchone()
                stored_count = int(
                    self.connection.execute(
                        "SELECT COUNT(*) FROM pcap_offset_index_packets WHERE build_id=?",
                        (build_id,),
                    ).fetchone()[0]
                )
                if (
                    generation is None
                    or SourceIndexBinding(**json.loads(generation[0])) != binding
                    or stored_count != packet_count
                    or not _job_matches_structural_binding(job, binding)
                    or source_version is None
                    or tuple(source_version)
                    != (
                        binding.source_kind,
                        binding.source_id,
                        f"captures/{binding.source_id}.pcap",
                        binding.source_version_id,
                        binding.source_size_bytes,
                        binding.source_sha256,
                    )
                ):
                    self.connection.rollback()
                    return False
                packets = tuple(
                    StructuralPacketEntry(**json.loads(item[0]))
                    for item in self.connection.execute(
                        "SELECT data FROM pcap_offset_index_packets WHERE build_id=? "
                        "ORDER BY packet_index",
                        (build_id,),
                    ).fetchall()
                )
                snapshot = StructuralIndexSnapshot(
                    build_id,
                    binding,
                    datetime.now().astimezone(),
                    structural_index_digest(binding, interfaces, packets),
                    interfaces,
                    packets,
                )
                if not validate_structural_index(snapshot):
                    self.connection.rollback()
                    return False
                previous = self.connection.execute(
                    "SELECT build_id FROM pcap_offset_index_owners "
                    "WHERE source_kind=? AND source_id=?",
                    (binding.source_kind, binding.source_id),
                ).fetchone()
                if previous is not None and str(previous[0]) != build_id:
                    active = self.connection.execute(
                        "SELECT 1 FROM pcap_posting_index_jobs WHERE source_kind=? "
                        "AND source_id=? AND parent_structural_build_id=? "
                        "AND status IN ('QUEUED','RUNNING') LIMIT 1",
                        (binding.source_kind, binding.source_id, str(previous[0])),
                    ).fetchone()
                    if active is not None:
                        self.connection.rollback()
                        return False
                self.connection.executemany(
                    "INSERT INTO pcap_offset_index_interfaces(build_id,interface_ordinal,data) "
                    "VALUES(?,?,?)",
                    [
                        (build_id, interface.interface_ordinal, self._serialize(asdict(interface)))
                        for interface in interfaces
                    ],
                )
                self.connection.execute(
                    "UPDATE pcap_offset_index_generations SET state='READY',packet_count=?,"
                    "interface_count=?,index_sha256=? WHERE build_id=?",
                    (packet_count, len(interfaces), snapshot.index_sha256, build_id),
                )
                self.connection.execute(
                    "INSERT INTO pcap_offset_index_owners(source_kind,source_id,build_id) "
                    "VALUES(?,?,?) ON CONFLICT(source_kind,source_id) "
                    "DO UPDATE SET build_id=excluded.build_id",
                    (binding.source_kind, binding.source_id, build_id),
                )
                if previous is not None and str(previous[0]) != build_id:
                    # A terminal task still references the old intent parent. Remove
                    # it before repointing the marker; active tasks were rejected above.
                    self.connection.execute(
                        "DELETE FROM pcap_posting_index_jobs WHERE source_kind=? "
                        "AND source_id=? AND parent_structural_build_id=?",
                        (binding.source_kind, binding.source_id, str(previous[0])),
                    )
                if request_postings:
                    source = CaptureSourceVersion(*source_version)
                    spec = replace(
                        PostingIndexTaskSpec.from_binding(source, snapshot),
                        posting_schema_version=posting_schema_version,
                        posting_parser_contract_version=posting_parser_contract_version,
                        filter_contract_version=filter_contract_version,
                    )
                    current = self.get_posting_index_intent(spec.source_kind, spec.source_id)
                    if current is None or current.spec.identity != spec.identity:
                        requested_at = self._posting_now()
                        put_posting_intent(
                            self,
                            PostingIndexIntent(
                                spec,
                                PostingIndexIntentStatus.PENDING,
                                requested_at,
                                requested_at,
                            ),
                        )
                if previous is not None and str(previous[0]) != build_id:
                    self.connection.execute(
                        "DELETE FROM pcap_offset_index_generations WHERE build_id=?",
                        (str(previous[0]),),
                    )
                self.connection.commit()
                return True
            except Exception:
                self.connection.rollback()
                raise

    def abort_structural_index(self, build_id: str) -> None:
        with self._lock, self.connection:
            self.connection.execute(
                "DELETE FROM pcap_offset_index_generations WHERE build_id=? AND state='STAGING'",
                (build_id,),
            )

    def get_structural_index(self, binding: SourceIndexBinding) -> StructuralIndexLookup:
        with self._lock:
            row = self.connection.execute(
                "SELECT build_id FROM pcap_offset_index_owners WHERE source_kind=? AND source_id=?",
                (binding.source_kind, binding.source_id),
            ).fetchone()
            if row is None:
                return StructuralIndexLookup(IndexAvailability.MISSING)
            try:
                snapshot = self._load_structural_snapshot(str(row[0]))
            except (TypeError, ValueError, KeyError, json.JSONDecodeError):
                return StructuralIndexLookup(IndexAvailability.CORRUPT)
            if snapshot is None:
                return StructuralIndexLookup(IndexAvailability.CORRUPT)
            if (
                snapshot.binding.schema_version != binding.schema_version
                or snapshot.binding.parser_contract_version != binding.parser_contract_version
            ):
                return StructuralIndexLookup(IndexAvailability.UNSUPPORTED_SCHEMA)
            if snapshot.binding != binding:
                return StructuralIndexLookup(IndexAvailability.STALE)
            if binding.source_kind == "LIVE_SEGMENT":
                segment = self._get("sensor_pcap", binding.source_id)
                job = (
                    self.get_job_summary(str(segment.get("analysis_job_id")))
                    if segment is not None
                    else None
                )
                object_key = (
                    str(segment.get("object_key"))
                    if segment and segment.get("object_key")
                    else f"sensor-pcaps/{segment.get('sensor_id')}/{binding.source_id}.pcap"
                    if segment
                    else ""
                )
                canonical_matches = bool(
                    segment
                    and eligible_live_segment(job, segment)
                    and segment.get("index_requested_at")
                    and int(segment.get("size_bytes", -1)) == binding.source_size_bytes
                    and segment.get("sha256") == binding.source_sha256
                )
            else:
                job = self.get_job_summary(binding.source_id)
                object_key = f"captures/{binding.source_id}.pcap"
                canonical_matches = _job_matches_structural_binding(job, binding)
            source_version = self.connection.execute(
                "SELECT source_kind,source_id,object_key,source_version_id,source_size_bytes,"
                "source_sha256 FROM pcap_capture_source_versions "
                "WHERE source_kind=? AND source_id=?",
                (binding.source_kind, binding.source_id),
            ).fetchone()
            if (
                not canonical_matches
                or source_version is None
                or tuple(source_version)
                != (
                    binding.source_kind,
                    binding.source_id,
                    object_key,
                    binding.source_version_id,
                    binding.source_size_bytes,
                    binding.source_sha256,
                )
            ):
                return StructuralIndexLookup(IndexAvailability.STALE)
            if not validate_structural_index(snapshot):
                return StructuralIndexLookup(IndexAvailability.CORRUPT)
            return StructuralIndexLookup(IndexAvailability.READY, snapshot)

    def get_structural_index_identity(
        self, source: CaptureSourceVersion
    ) -> StructuralIndexIdentityLookup:
        with self._lock:
            row = self.connection.execute(
                "SELECT owner.build_id,generation.binding,generation.created_at,"
                "generation.index_sha256,generation.state,generation.packet_count,"
                "generation.interface_count FROM pcap_offset_index_owners AS owner "
                "LEFT JOIN pcap_offset_index_generations AS generation "
                "ON generation.build_id=owner.build_id WHERE owner.source_kind=? "
                "AND owner.source_id=? LIMIT 1",
                (source.source_kind, source.source_id),
            ).fetchone()
            if row is None:
                return StructuralIndexIdentityLookup(IndexAvailability.MISSING)
            if (
                row[1] is None
                or row[4] != "READY"
                or type(row[5]) is not int
                or type(row[6]) is not int
                or row[5] < 0
                or row[6] < 0
            ):
                return StructuralIndexIdentityLookup(IndexAvailability.CORRUPT)
            try:
                snapshot_binding = SourceIndexBinding(**json.loads(row[1]))
                identity = structural_index_identity(
                    StructuralIndexSnapshot(
                        str(row[0]),
                        snapshot_binding,
                        datetime.fromisoformat(str(row[2])),
                        str(row[3]),
                        (),
                        (),
                    )
                )
            except (TypeError, ValueError, KeyError, json.JSONDecodeError):
                return StructuralIndexIdentityLookup(IndexAvailability.CORRUPT)
            availability = structural_index_identity_availability(identity, source)
            if availability is IndexAvailability.READY:
                binding = identity.binding
                if binding.source_kind == "LIVE_SEGMENT":
                    segment = self._get("sensor_pcap", binding.source_id)
                    job = (
                        self.get_job_summary(str(segment.get("analysis_job_id")))
                        if segment is not None
                        else None
                    )
                    object_key = (
                        str(segment.get("object_key"))
                        if segment and segment.get("object_key")
                        else f"sensor-pcaps/{segment.get('sensor_id')}/{binding.source_id}.pcap"
                        if segment
                        else ""
                    )
                    canonical_matches = bool(
                        segment
                        and eligible_live_segment(job, segment)
                        and segment.get("index_requested_at")
                        and int(segment.get("size_bytes", -1)) == binding.source_size_bytes
                        and segment.get("sha256") == binding.source_sha256
                    )
                else:
                    object_key = f"captures/{binding.source_id}.pcap"
                    canonical_matches = _job_matches_structural_binding(
                        self.get_job_summary(binding.source_id), binding
                    )
                source_version = self.connection.execute(
                    "SELECT source_kind,source_id,object_key,source_version_id,"
                    "source_size_bytes,source_sha256 FROM pcap_capture_source_versions "
                    "WHERE source_kind=? AND source_id=?",
                    (binding.source_kind, binding.source_id),
                ).fetchone()
                if (
                    not canonical_matches
                    or source_version is None
                    or tuple(source_version)
                    != (
                        binding.source_kind,
                        binding.source_id,
                        object_key,
                        binding.source_version_id,
                        binding.source_size_bytes,
                        binding.source_sha256,
                    )
                ):
                    availability = IndexAvailability.STALE
            return StructuralIndexIdentityLookup(
                availability,
                identity if availability is IndexAvailability.READY else None,
            )

    def delete_structural_indexes_for_source(
        self, source_id: str, *, source_kind: str = "PCAP_UPLOAD"
    ) -> None:
        with self._lock, self.connection:
            self.connection.execute(
                "DELETE FROM pcap_offset_index_generations WHERE source_kind=? AND source_id=?",
                (source_kind, source_id),
            )

    def cleanup_stale_structural_indexes(self, *, before: datetime, limit: int) -> int:
        with self._lock, self.connection:
            rows = self.connection.execute(
                "SELECT build_id FROM pcap_offset_index_generations "
                "WHERE state='STAGING' AND created_at<=? ORDER BY created_at,build_id LIMIT ?",
                (before.isoformat(), limit),
            ).fetchall()
            self.connection.executemany(
                "DELETE FROM pcap_offset_index_generations WHERE build_id=?",
                rows,
            )
            return len(rows)
