from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from ._detector_common import _EvidenceSources


_sources: ContextVar[_EvidenceSources | None] = ContextVar("evidence_sources", default=None)


def _bound_sources(context: AnalysisContext) -> _EvidenceSources | None:
    sources = _sources.get()
    return sources if sources is not None and sources.owns(context) else None


def service_address(value: str) -> str:
    """Use one spelling per unscoped IPv6 address only in service working keys."""
    if len(value) > 45 or ":" not in value or "%" in value:
        return value
    try:
        canonical = str(ip_address(value))
    except ValueError:
        # Comparison is not admission; do not turn old non-addresses into trusted IPs.
        return value
    return value if canonical == value else canonical


class ServiceAddressPool:
    """Own changed spellings and a bounded validation memo for one dataset."""

    # Two new keys per fully supported row. Never evict: already built Flows
    # would still retain an evicted string when its next alias arrived.
    _LIMIT = 16_384
    _VALIDATED_LIMIT = 512

    def __init__(self) -> None:
        self._changed: dict[str, str] = {}
        self._validated: set[str] = set()

    def admit(self, value: object) -> str:
        # Stored captures bypass the request model. Unlike comparison against
        # historical policy entries, never fall back to a literal on bad input.
        if not isinstance(value, str) or len(value) > 45 or "%" in value:
            raise ValueError("service-v1 requires unscoped IP endpoints")
        if type(value) is str and value in self._validated:
            return value
        return self._parse(value)

    def _parse(self, value: str) -> str:
        try:
            canonical = str(ip_address(value))
        except ValueError:
            raise ValueError("service-v1 requires unscoped IP endpoints") from None
        if canonical == value:
            # Preserve each caller's actual string object. Do not spend alias
            # capacity or retain further literals after the fast path fills.
            if type(value) is str and len(self._validated) < self._VALIDATED_LIMIT:
                self._validated.add(value)
            return value
        prior = self._changed.get(canonical)
        if prior is not None:
            return prior
        if len(self._changed) >= self._LIMIT:
            raise ValueError("service-v1 supports at most 16384 distinct changed IP addresses")
        self._changed[canonical] = canonical
        return canonical


@dataclass(frozen=True)
class Flow:
    sensor_id: str
    timestamp: datetime
    source_ip: str
    destination_ip: str
    source_port: int | None
    destination_port: int | None
    protocol: str
    direction: str
    packet_count: int = 1
    total_bytes: int = 0
    payload_hash: str | None = None
    payload_prefix_hash: str | None = None
    payload_length: int | None = None
    payload_entropy: float | None = None
    payload_printable_ratio: float | None = None
    payload_simhash: str | None = None
    payload_feature_version: str | None = None
    tls_fingerprint: str | None = None
    certificate_fingerprint: str | None = None
    domain: str | None = None
    packet_sizes: tuple[int, ...] = ()
    average_packet_size: float | None = None
    hop_limit_min: int | None = None
    hop_limit_max: int | None = None
    hop_limit_mode: int | None = None
    hop_limit_distinct_count: int = 0
    ip_id_observed_count: int = 0
    ip_id_zero_count: int = 0
    ip_id_distinct_count: int = 0
    ip_id_values_truncated: bool = False
    ip_id_monotonic_transitions: int = 0
    ip_id_transition_count: int = 0
    attack_target_ip: str | None = None
    duration_seconds: float = 0.0
    last_payload_hash: str | None = None
    tcp_flags: Mapping[str, int | float] | None = None
    tcp_flags_observed: bool = False
    tcp_syn_count: int = 0
    tcp_ack_count: int = 0
    tcp_rst_count: int = 0
    tcp_syn_only_count: int = 0
    tcp_syn_ack_count: int = 0
    tcp_ack_only_count: int = 0
    tcp_syn_only_observations: tuple[tuple[int, int], ...] | None = None
    tcp_syn_only_observations_truncated: bool = False
    bidirectional: bool = False


def normalize_tcp_syn_observations(value: object) -> tuple[tuple[int, int], ...] | None:
    if value is None:
        return None
    if not isinstance(value, list | tuple):
        raise ValueError("TCP SYN observations must be an array")
    normalized: list[tuple[int, int]] = []
    for item in value:
        if isinstance(item, Mapping):
            offset, sequence = item.get("offset_us"), item.get("sequence")
        elif isinstance(item, list | tuple) and len(item) == 2:
            offset, sequence = item
        else:
            raise ValueError("invalid TCP SYN observation")
        if isinstance(offset, bool) or not isinstance(offset, int):
            raise ValueError("invalid TCP SYN observation offset")
        if isinstance(sequence, bool) or not isinstance(sequence, int):
            raise ValueError("invalid TCP SYN sequence")
        normalized.append((offset, sequence))
    return tuple(normalized)


@dataclass(frozen=True)
class PacketObservation:
    sensor_id: str
    timestamp: datetime
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    ip_id: int
    tcp_sequence: int
    payload_length: int
    payload_hash: str
    direction: str = "UNKNOWN"


@dataclass(frozen=True)
class LogicalPacket:
    fingerprint: str
    observations: tuple[PacketObservation, ...]
    logical_count: int = 1


@dataclass(frozen=True)
class SensorOperationalState:
    sensor_id: str
    status: str
    clock_offset_ms: float = 0.0
    observed_packets: int | None = None
    loss_reason: str | None = None


@dataclass(frozen=True)
class OperationalMetadata:
    """Sidecar facts for capture properties that are not representable in a PCAP."""

    completed_sensors: tuple[str, ...]
    failed_sensors: tuple[str, ...]
    sensors: Mapping[str, SensorOperationalState]

    @classmethod
    def from_mapping(cls, value: Mapping[str, object]) -> OperationalMetadata:
        completed = cls._string_tuple(value.get("completed_sensors", ()))
        failed = cls._string_tuple(value.get("failed_sensors", ()))
        raw_sensors = value.get("sensors", {})
        if not isinstance(raw_sensors, Mapping):
            raise ValueError("operations.sensors must be a mapping")
        sensors: dict[str, SensorOperationalState] = {}
        for raw_sensor_id, raw_details in raw_sensors.items():
            if not isinstance(raw_sensor_id, str) or not isinstance(raw_details, Mapping):
                raise ValueError("each sensor operation must be a named mapping")
            status = raw_details.get("status")
            if not isinstance(status, str):
                raise ValueError(f"operations sensor {raw_sensor_id} requires status")
            raw_offset = raw_details.get("clock_offset_ms", 0)
            if not isinstance(raw_offset, int | float):
                raise ValueError(f"operations sensor {raw_sensor_id} has invalid clock offset")
            raw_observed = raw_details.get("observed_packets")
            if raw_observed is not None and not isinstance(raw_observed, int):
                raise ValueError(f"operations sensor {raw_sensor_id} has invalid packet count")
            raw_reason = raw_details.get("loss_reason")
            if raw_reason is not None and not isinstance(raw_reason, str):
                raise ValueError(f"operations sensor {raw_sensor_id} has invalid loss reason")
            sensors[raw_sensor_id] = SensorOperationalState(
                raw_sensor_id,
                status,
                float(raw_offset),
                raw_observed,
                raw_reason,
            )
        unknown = (set(completed) | set(failed)) - set(sensors)
        if unknown:
            raise ValueError(f"operations missing sensor details: {sorted(unknown)}")
        return cls(completed, failed, sensors)

    @staticmethod
    def _string_tuple(value: object) -> tuple[str, ...]:
        if not isinstance(value, list | tuple) or not all(isinstance(item, str) for item in value):
            raise ValueError("sensor lists must contain strings")
        return tuple(value)

    def sensor_status(self, sensor_id: str) -> str:
        return self.sensors[sensor_id].status

    @property
    def clock_offsets_ms(self) -> dict[str, float]:
        return {sensor_id: state.clock_offset_ms for sensor_id, state in self.sensors.items()}

    @property
    def completion_status(self) -> str:
        return "PARTIALLY_COMPLETED" if self.failed_sensors else "COMPLETED"

    @property
    def confidence(self) -> float:
        return 0.7 if "CLOCK_SKEW" in self.warnings else 1.0

    @property
    def warnings(self) -> tuple[str, ...]:
        return (
            ("CLOCK_SKEW",)
            if any(abs(state.clock_offset_ms) > 2000 for state in self.sensors.values())
            else ()
        )

    @property
    def loss_report(self) -> dict[str, str]:
        return {
            sensor_id: self.sensors[sensor_id].loss_reason or "sensor data unavailable"
            for sensor_id in self.failed_sensors
        }

    @property
    def loss_reported(self) -> bool:
        return bool(self.loss_report)


@dataclass(frozen=True)
class AllowlistEntry:
    type: str
    value: str
    description: str
    expires_at: datetime | None = None
    enabled: bool = True

    @staticmethod
    def _stored_value(kind: str, value: object) -> str:
        # A historical null/bool must not become a matching "None"/"True" label.
        if kind.upper() == "DOMAIN_SUFFIX" and not isinstance(value, str):
            return ""
        return str(value)

    @classmethod
    def from_mapping(cls, stored: Mapping[str, Any]) -> AllowlistEntry:
        expires_at = stored.get("expires_at")
        if isinstance(expires_at, str):
            try:
                normalized_expires_at = datetime.fromisoformat(expires_at)
            except ValueError:
                normalized_expires_at = datetime.min.replace(tzinfo=UTC)
        elif isinstance(expires_at, datetime):
            normalized_expires_at = expires_at
        elif expires_at is None:
            normalized_expires_at = None
        else:
            normalized_expires_at = datetime.min.replace(tzinfo=UTC)
        if normalized_expires_at is not None:
            if normalized_expires_at.utcoffset() is None:
                normalized_expires_at = datetime.min.replace(tzinfo=UTC)
            else:
                normalized_expires_at = normalized_expires_at.astimezone(UTC)
        kind = str(stored["type"])
        return cls(
            type=kind,
            value=cls._stored_value(kind, stored["value"]),
            description=str(stored["description"]),
            expires_at=normalized_expires_at,
            enabled=bool(stored.get("enabled", True)),
        )

    def is_active(self, now: datetime) -> bool:
        normalized_now = now.replace(tzinfo=UTC) if now.utcoffset() is None else now.astimezone(UTC)
        return self.enabled and (self.expires_at is None or self.expires_at > normalized_now)

    def matches(self, candidate_ip: str, evidence: Sequence[Evidence], now: datetime) -> bool:
        return self.matches_metrics(candidate_ip, [item.metrics for item in evidence], now)

    def matches_metrics(
        self,
        candidate_ip: str,
        metrics: Sequence[Mapping[str, Any]],
        now: datetime,
    ) -> bool:
        if not self.is_active(now):
            return False
        kind = self.type.upper()
        if kind == "IP":
            return ip_address(candidate_ip) == ip_address(self.value)
        if kind == "CIDR":
            return ip_address(candidate_ip) in ip_network(self.value, strict=False)
        if kind == "DOMAIN_SUFFIX":
            from .domain_suffix import any_domain_matches_suffix

            return any_domain_matches_suffix((m.get("domain") for m in metrics), self.value)
        key = {
            "TLS_FINGERPRINT": "tls_fingerprint",
            "CERT_FINGERPRINT": "certificate_fingerprint",
        }.get(kind)
        return key is not None and any(m.get(key) == self.value for m in metrics)


@dataclass(frozen=True)
class Evidence:
    candidate_ip: str
    type: str
    detector: str
    version: str
    raw_score: float
    contribution: float
    description: str
    hosts: tuple[str, ...] = ()
    sensors: tuple[str, ...] = ()
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    metrics: dict[str, Any] = field(default_factory=dict)
    confidence: float = 1.0
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScoreAdjustment:
    kind: str
    points: float
    explanation: str


@dataclass(frozen=True)
class Candidate:
    candidate_ip: str
    score: int
    severity: str
    evidence: tuple[Evidence, ...]
    adjustments: tuple[ScoreAdjustment, ...]
    hosts: tuple[str, ...]
    sensors: tuple[str, ...]
    first_seen: datetime | None
    last_seen: datetime | None
    candidate_kind: str = "C2"


@dataclass(frozen=True)
class AnalysisContext:
    dataset_id: str
    start: datetime
    end: datetime
    flows: Sequence[Flow]
    selected_sensors: tuple[str, ...] = ()
    internal_cidrs: tuple[str, ...] = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    clock_offsets_ms: dict[str, float] = field(default_factory=dict)
    parameters: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.end <= self.start:
            raise ValueError("end must be after start")

    def is_internal(self, value: str) -> bool:
        address = ip_address(value)
        return any(address in ip_network(cidr, strict=False) for cidr in self.internal_cidrs)

    def scoped_flows(self) -> list[Flow]:
        sensors = set(self.selected_sensors)
        return [
            flow
            for flow in self.flows
            if self.start <= flow.timestamp <= self.end
            and (not sensors or flow.sensor_id in sensors)
        ]

    def _service_addresses(self) -> ServiceAddressPool | None:
        if self.parameters.get("c2_policy_version") != "service-v1":
            return None
        sources = _bound_sources(self)
        return sources.addresses if sources is not None else ServiceAddressPool()

    def _traffic_endpoints(
        self, flow: Flow, addresses: ServiceAddressPool | None
    ) -> tuple[str, str, int | None, int | None] | None:
        source, destination = flow.source_ip, flow.destination_ip
        if addresses is not None:
            # Direct callers can supply literal Flow objects. Normalize the keys,
            # never the objects used for detector provenance.
            source = addresses.admit(source)
            destination = addresses.admit(destination)
        direction = flow.direction.upper()
        if direction in {"OUTBOUND", "INBOUND"}:
            outbound = direction == "OUTBOUND"
        else:
            outbound = self.is_internal(source)
            if outbound == self.is_internal(destination):
                return None
        if outbound:
            return destination, source, flow.source_port, flow.destination_port
        return source, destination, flow.destination_port, flow.source_port

    def candidate_traffic_profiles(self) -> dict[str, dict[str, int]]:
        """Aggregate all scoped traffic per external endpoint for score adjustments."""
        profiles: dict[str, dict[str, int]] = {}
        tcp_sessions: dict[
            str,
            dict[tuple[str, str, int | None, str, int | None], list[Flow]],
        ] = {}
        addresses = self._service_addresses()
        for flow in self.scoped_flows():
            endpoints = self._traffic_endpoints(flow, addresses)
            if endpoints is None:
                continue
            candidate_ip, internal_ip, internal_port, candidate_port = endpoints
            profile = profiles.setdefault(
                candidate_ip,
                {
                    "flow_count": 0,
                    "total_packets": 0,
                    "total_bytes": 0,
                    "tcp_session_count": 0,
                    "max_tcp_session_packets": 0,
                    "max_tcp_session_bytes": 0,
                },
            )
            profile["flow_count"] += 1
            profile["total_packets"] += max(0, int(flow.packet_count))
            profile["total_bytes"] += max(0, int(flow.total_bytes))
            if flow.protocol.upper() == "TCP":
                session_key = (
                    flow.sensor_id,
                    internal_ip,
                    internal_port,
                    candidate_ip,
                    candidate_port,
                )
                tcp_sessions.setdefault(candidate_ip, {}).setdefault(session_key, []).append(flow)
        idle_timeout_seconds = max(
            1, int(self.parameters.get("tcp_session_idle_timeout_seconds", 60))
        )
        for candidate_ip, connection_flows in tcp_sessions.items():
            profile = profiles[candidate_ip]
            session_totals: list[tuple[int, int]] = []
            for flows in connection_flows.values():
                packets = 0
                total_bytes = 0
                previous_end: datetime | None = None
                for flow in sorted(flows, key=lambda item: item.timestamp):
                    if (
                        previous_end is not None
                        and (flow.timestamp - previous_end).total_seconds() > idle_timeout_seconds
                    ):
                        session_totals.append((packets, total_bytes))
                        packets = 0
                        total_bytes = 0
                    packets += max(0, int(flow.packet_count))
                    total_bytes += max(0, int(flow.total_bytes))
                    flow_end = flow.timestamp + timedelta(seconds=max(0.0, flow.duration_seconds))
                    previous_end = max(previous_end, flow_end) if previous_end else flow_end
                if packets or total_bytes:
                    session_totals.append((packets, total_bytes))
            profile["tcp_session_count"] = len(session_totals)
            profile["max_tcp_session_packets"] = max(
                (packets for packets, _ in session_totals), default=0
            )
            profile["max_tcp_session_bytes"] = max(
                (total_bytes for _, total_bytes in session_totals), default=0
            )
        return profiles


class Detector(Protocol):
    @property
    def name(self) -> str: ...

    @property
    def version(self) -> str: ...

    def analyze(self, context: AnalysisContext) -> list[Evidence]: ...
