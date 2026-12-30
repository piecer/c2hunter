from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from ipaddress import ip_address, ip_network
from typing import Annotated, Any, Literal, NamedTuple

from c2hunter_analysis.c2_input import normalize_target_ip
from c2hunter_analysis.domain import ServiceAddressPool
from c2hunter_analysis.protocol_observations import (
    MAX_LENGTH,
    ObservationBudget,
    record_observation,
)
from c2hunter_analysis.scoring import DEFAULT_DETECTOR_WEIGHTS, MAX_DETECTOR_WEIGHT
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    TypeAdapter,
    ValidationError,
    ValidationInfo,
    WithJsonSchema,
    field_validator,
    model_serializer,
    model_validator,
)
from pydantic.json_schema import SkipJsonSchema

from .ddos_signature_schema import Reference, SignatureEvaluation, SignatureReportContext
from .network_ai import NetworkFailureDiagnostic, NetworkInterpretation
from .network_numeric_evidence import NetworkInterpretationV2, NumericEvidence


class Direction(StrEnum):
    INBOUND = "INBOUND"
    OUTBOUND = "OUTBOUND"
    BIDIRECTIONAL = "BIDIRECTIONAL"
    UNKNOWN = "UNKNOWN"


class CaptureDirection(StrEnum):
    INBOUND = "INBOUND"
    OUTBOUND = "OUTBOUND"
    BIDIRECTIONAL = "BIDIRECTIONAL"


class SensorStatus(StrEnum):
    ONLINE = "ONLINE"
    OFFLINE = "OFFLINE"
    DEGRADED = "DEGRADED"
    CAPTURING = "CAPTURING"
    ERROR = "ERROR"


class CaptureSource(BaseModel):
    model_config = ConfigDict(extra="forbid")
    interface: str = Field(min_length=1, max_length=15)
    direction: CaptureDirection
    bpf_filter: str = Field(default="", max_length=2000)
    enabled: bool = True
    store_pcap: bool = False
    validation_status: str | None = Field(default=None, pattern=r"^VALID$")

    @field_validator("interface")
    @classmethod
    def safe_linux_interface(cls, value: str) -> str:
        # Linux IFNAMSIZ is 16 including NUL. Exclude whitespace, slashes and shell metacharacters.
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", value):
            raise ValueError("interface must be a safe Linux interface name (1-15 characters)")
        return value


class SensorConfiguration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    capture_sources: list[CaptureSource] = Field(min_length=1, max_length=128)
    internal_networks: list[str] = Field(min_length=1, max_length=1024)

    @model_validator(mode="after")
    def normalize_and_validate(self) -> SensorConfiguration:
        names = [source.interface for source in self.capture_sources]
        if len(names) != len(set(names)):
            raise ValueError("capture source interfaces must be unique")
        if not any(source.enabled for source in self.capture_sources):
            raise ValueError("at least one capture source must be enabled")
        self.internal_networks = [
            str(ip_network(network, strict=False)) for network in self.internal_networks
        ]
        if len(self.internal_networks) != len(set(self.internal_networks)):
            raise ValueError("internal_networks must be unique")
        return self


class EnrollmentCreate(SensorConfiguration):
    name: str = Field(min_length=1, max_length=200)
    expires_in_seconds: int = Field(gt=0, le=604800)


class DiscoveredInterface(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=15)
    mac_address: str | None = Field(default=None, min_length=11, max_length=32)

    @field_validator("name")
    @classmethod
    def safe_name(cls, value: str) -> str:
        return CaptureSource.safe_linux_interface(value)


class EnrollmentClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hostname: str = Field(min_length=1, max_length=255)
    agent_version: str = Field(min_length=1, max_length=64)
    os_version: str = Field(min_length=1, max_length=128)
    kernel_version: str = Field(min_length=1, max_length=128)
    capabilities: list[str] = Field(default_factory=list, max_length=128)
    discovered_interfaces: list[DiscoveredInterface] = Field(min_length=1, max_length=128)

    @model_validator(mode="after")
    def unique_interfaces(self) -> EnrollmentClaim:
        names = [interface.name for interface in self.discovered_interfaces]
        if len(names) != len(set(names)):
            raise ValueError("discovered interface names must be unique")
        return self


class SensorConfigurationUpdate(SensorConfiguration):
    config_version: int = Field(ge=1)


class EnrollmentCreateResponse(BaseModel):
    enrollment_id: str
    enrollment_token: str
    install_command: str
    expires_at: datetime


class ValidatedCaptureSource(BaseModel):
    interface: str
    direction: CaptureDirection
    bpf_filter: str
    enabled: bool
    store_pcap: bool = False
    validation_status: str = Field(pattern=r"^VALID$")


class ActiveCaptureJob(BaseModel):
    job_id: str
    start_time: datetime
    end_time: datetime
    store_pcap: bool
    max_packets: int | None = Field(default=None, ge=0)
    max_bytes: int | None = Field(default=None, ge=0)
    bpf_filter: str | None = Field(default=None)


class EnrollmentClaimResponse(BaseModel):
    sensor_id: str
    agent_token: str
    config_version: int
    capture_sources: list[ValidatedCaptureSource]
    capture_jobs: list[ActiveCaptureJob] = Field(default_factory=list)
    internal_networks: list[str]
    heartbeat_interval_seconds: int
    config_poll_interval_seconds: int


class SensorConfigurationResponse(BaseModel):
    config_version: int
    capture_sources: list[ValidatedCaptureSource]
    capture_jobs: list[ActiveCaptureJob] = Field(default_factory=list)
    internal_networks: list[str]


_SENSOR_PCAP_METADATA_EXAMPLE: dict[str, Any] = {
    "id": "8f9756c2c95f35b536155ba0acdd926d3bdca13a2bd433f6b9f0d18f120366f3",
    "sensor_id": "sensor-1",
    "sensor_name": "edge sensor",
    "analysis_job_id": "live-analysis-1",
    "filename": "eth0-000001.pcap",
    "size_bytes": 24,
    "sha256": "d92c6a81b2ff9e7893465d5e141eb80a0f37e74f33446f727ec14919dd1d1d88",
    "uploaded_at": "2026-08-25T00:00:00Z",
}


class SensorPcapMetadata(BaseModel):
    model_config = ConfigDict(
        extra="forbid", json_schema_extra={"examples": [_SENSOR_PCAP_METADATA_EXAMPLE]}
    )

    id: str
    sensor_id: str
    sensor_name: str
    analysis_job_id: str | None = None
    filename: str
    size_bytes: int
    sha256: str
    uploaded_at: datetime


class SensorPcapUploadResponse(SensorPcapMetadata):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    **_SENSOR_PCAP_METADATA_EXAMPLE,
                    "segment_id": _SENSOR_PCAP_METADATA_EXAMPLE["id"],
                }
            ]
        },
    )

    segment_id: str


class SensorPcapListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[SensorPcapMetadata]
    total: int
    page: int
    page_size: int


class SensorInterface(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    mac_address: str | None = Field(default=None, min_length=11, max_length=32)
    direction: Direction


class SensorRegistration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sensor_id: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,128}$")
    name: str = Field(min_length=1, max_length=200)
    hostname: str = Field(min_length=1, max_length=255)
    agent_version: str = Field(min_length=1, max_length=64)
    os_version: str = Field(min_length=1, max_length=128)
    kernel_version: str = Field(min_length=1, max_length=128)
    interfaces: list[SensorInterface] = Field(min_length=1, max_length=128)
    capabilities: list[str]
    current_time: datetime
    available_disk_bytes: int = Field(ge=0)
    received_packets: int = Field(ge=0)
    dropped_packets: int = Field(ge=0)


class HeartbeatInterface(BaseModel):
    model_config = ConfigDict(extra="forbid")
    interface: str = Field(min_length=1, max_length=128)
    direction: Direction
    status: SensorStatus
    received_packets: int = Field(ge=0)
    dropped_packets: int = Field(ge=0)
    last_error: str | None = Field(default=None, max_length=2000)


class CaptureCompletion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    job_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,200}$")
    stop_reason: str = Field(pattern=r"^(MAX_PACKETS|MAX_BYTES)$")


class Heartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reported_at: datetime
    status: SensorStatus
    cpu_percent: float = Field(ge=0, le=100)
    memory_percent: float = Field(ge=0, le=100)
    disk_percent: float = Field(ge=0, le=100)
    active_job_ids: list[str]
    received_packets: int = Field(ge=0)
    dropped_packets: int = Field(ge=0)
    pending_bytes: int = Field(ge=0)
    pcap_dropped_packets: int = Field(default=0, ge=0)
    completed_capture_jobs: list[CaptureCompletion] = Field(default_factory=list, max_length=128)
    last_error: str | None = Field(default=None, max_length=2000)
    interfaces: list[HeartbeatInterface] = Field(default_factory=list)
    discovered_interfaces: list[DiscoveredInterface] | None = Field(
        default=None, min_length=1, max_length=128
    )

    @model_validator(mode="after")
    def unique_discovered_interfaces(self) -> Heartbeat:
        if self.discovered_interfaces is None:
            return self
        names = [interface.name for interface in self.discovered_interfaces]
        if len(names) != len(set(names)):
            raise ValueError("discovered interface names must be unique")
        return self


class SensorGroupCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=1000)
    sensor_ids: list[str] = Field(min_length=1)

    @field_validator("sensor_ids")
    @classmethod
    def unique_sensors(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("sensor_ids must be unique")
        return value


class CaptureParameters(BaseModel):
    model_config = ConfigDict(extra="forbid")
    duration_seconds: int | None = Field(default=None, gt=0, le=86400)
    max_packets: int | None = Field(default=None, gt=0)
    max_bytes: int | None = Field(default=None, gt=0)
    directions: list[Direction] = Field(default_factory=list)
    protocols: list[str] = Field(default_factory=list)
    bpf_filter: str = Field(default="", max_length=2000)
    store_pcap: bool = False


class AnalysisParameters(BaseModel):
    model_config = ConfigDict(extra="forbid")
    module: Literal["c2", "network_anomaly", "ddos_attack"] = "c2"
    c2_policy_version: Literal["legacy", "service-v1"] = "legacy"
    profile: str = Field(default="ddos_botnet", min_length=1, max_length=100)
    minimum_distinct_clients: int = Field(default=3, ge=2, le=100000)
    single_host_detection_enabled: bool = Field(default=False, strict=True)
    target_ip: str | None = Field(default=None, min_length=1, max_length=45, strict=True)
    minimum_candidate_score: int = Field(default=0, ge=0, le=100)
    max_candidates: int = Field(default=100, ge=1, le=10000, strict=True)
    command_correlation_window_seconds: int = Field(default=10, ge=1, le=30)
    periodicity_min_samples: int = Field(default=5, ge=3, le=100000)
    well_known_port_max: int = Field(default=1023, ge=0, le=65535)
    non_well_known_port_min_ratio: float = Field(default=0.75, ge=0, le=1)
    non_well_known_port_min_observations: int = Field(default=2, ge=1, le=100000)
    non_well_known_port_exclusions: list[int] = Field(default_factory=list)
    high_volume_bytes_threshold: int = Field(default=50 * 1024 * 1024, ge=0)
    high_volume_packet_threshold: int = Field(default=100000, ge=0)
    high_volume_penalty: int = Field(default=30, ge=0, le=100)
    high_volume_tcp_session_bytes_threshold: int = Field(default=50 * 1024 * 1024, ge=0)
    high_volume_tcp_session_packet_threshold: int = Field(default=100000, ge=0)
    high_volume_tcp_session_score_cap: int = Field(default=20, ge=0, le=100)
    tcp_session_gating_enabled: bool = True
    tcp_allow_legacy_without_flags: bool = True
    tcp_outbound_initiated_contribution: int = Field(default=5, ge=0, le=15)
    tcp_established_contribution: int = Field(default=10, ge=0, le=15)
    tcp_scan_suppression_enabled: bool = True
    tcp_scan_min_targets: int = Field(default=8, ge=2, le=100000)
    tcp_scan_probe_max_packets: int = Field(default=4, ge=1, le=100)
    tcp_scan_probe_ratio: float = Field(default=0.8, ge=0, le=1)
    tcp_syn_retry_detection_enabled: bool = True
    tcp_syn_retry_min_intervals: int = Field(default=3, ge=3, le=15)
    tcp_syn_retry_min_interval_ms: int = Field(default=500, ge=1, le=300_000)
    tcp_syn_retry_max_interval_ms: int = Field(default=120_000, ge=1, le=300_000)
    tcp_syn_retry_max_interval_multiple: int = Field(default=8, ge=1, le=32)
    tcp_syn_retry_absolute_tolerance_ms: int = Field(default=250, ge=0, le=10_000)
    tcp_syn_retry_tolerance_ratio: float = Field(default=0.20, ge=0, le=0.5)
    # This optional policy excludes outbound sessions for which completion was
    # not observed. Missing replies can also mean capture loss or asymmetry, so
    # the default remains fail-open.
    tcp_require_established_outbound: bool = False
    detector_weights: dict[str, float] = Field(
        default_factory=lambda: dict(DEFAULT_DETECTOR_WEIGHTS)
    )
    ml_anomaly_enabled: bool = False
    ml_anomaly_allow_standalone: bool = False
    ml_anomaly_min_population: int = Field(default=30, ge=8, le=100000)
    ml_anomaly_min_candidate_samples: int = Field(default=5, ge=3, le=100000)
    ml_anomaly_z_threshold: float = Field(default=3.5, ge=2.0, le=20.0)
    ml_anomaly_feature_z_floor: float = Field(default=1.0, ge=0.0, le=10.0)
    ml_anomaly_min_directional_features: int = Field(default=2, ge=1, le=6)
    ml_anomaly_contribution_cap: float = Field(default=5.0, ge=0.0, le=5.0)
    ddos_bucket_seconds: int = Field(default=1, ge=1, le=60, strict=True)
    ddos_min_duration_seconds: int = Field(default=3, ge=1, le=3600, strict=True)
    ddos_min_source_count: int = Field(default=20, ge=2, le=100000, strict=True)
    ddos_min_packet_count: int = Field(default=1000, ge=1, le=2**63 - 1, strict=True)
    ddos_min_packets_per_second: int = Field(default=100, ge=1, le=10_000_000, strict=True)
    ddos_min_bits_per_second: int = Field(default=1_000_000, ge=1, le=10**13, strict=True)
    ddos_baseline_min_buckets: int = Field(default=20, ge=5, le=3600, strict=True)
    ddos_baseline_ratio: float = Field(
        default=5.0, ge=1.0, le=1000.0, allow_inf_nan=False, strict=True
    )
    ddos_mad_z_threshold: float = Field(
        default=6.0, ge=2.0, le=100.0, allow_inf_nan=False, strict=True
    )
    ddos_protocol_share_threshold: float = Field(
        default=0.80, ge=0.5, le=1.0, allow_inf_nan=False, strict=True
    )
    ddos_tcp_flag_share_threshold: float = Field(
        default=0.80, ge=0.5, le=1.0, allow_inf_nan=False, strict=True
    )
    ddos_response_ratio_max: float = Field(
        default=0.20, ge=0.0, le=1.0, allow_inf_nan=False, strict=True
    )
    ddos_reflection_port_share_threshold: float = Field(
        default=0.60, ge=0.5, le=1.0, allow_inf_nan=False, strict=True
    )
    ddos_reflection_min_average_packet_bytes: int = Field(default=256, ge=1, le=65535, strict=True)
    ddos_overlap_window_seconds: int = Field(default=10, ge=1, le=300, strict=True)

    @field_validator("non_well_known_port_exclusions", mode="before")
    @classmethod
    def service_exclusions(cls, value: object, info: ValidationInfo) -> object:
        # Count raw entries before list conversion, including duplicate ports.
        if (
            info.data.get("c2_policy_version") == "service-v1"
            and isinstance(value, list | tuple)
            and len(value) > 65_536
        ):
            raise ValueError("service-v1 supports at most 65536 port exclusions")
        return value

    @field_validator(
        "non_well_known_port_exclusions",
        "high_volume_bytes_threshold",
        "high_volume_packet_threshold",
        "high_volume_tcp_session_bytes_threshold",
        "high_volume_tcp_session_packet_threshold",
    )
    @classmethod
    def service_snapshot_integers(
        cls, value: int | list[int], info: ValidationInfo
    ) -> int | list[int]:
        # These analysis fields have no upper bound in legacy. Check the actual
        # normalized integers against the trace scalar limit, not the wire spelling.
        if info.data.get("c2_policy_version") == "service-v1":
            numbers = value if isinstance(value, list) else [value]
            if any(number.bit_length() > 4096 for number in numbers):
                raise ValueError("service-v1 policy integer exceeds 4096 bits")
        return value

    @field_validator("command_correlation_window_seconds", mode="before")
    @classmethod
    def service_window(cls, value: object, info: ValidationInfo) -> object:
        if info.data.get("c2_policy_version") == "service-v1" and type(value) is not int:
            raise ValueError("service-v1 command window must be an integer")
        return value

    @field_validator("target_ip", mode="before")
    @classmethod
    def exact_target_ip(cls, value: object) -> str | None:
        return normalize_target_ip(value)

    @model_validator(mode="after")
    def c2_policy_only(self) -> AnalysisParameters:
        if self.module != "c2" and self.c2_policy_version != "legacy":
            raise ValueError("service-v1 is available only for C2")
        return self

    @model_validator(mode="after")
    def c2_target_only(self) -> AnalysisParameters:
        if self.target_ip is not None and self.module != "c2":
            raise ValueError("target_ip is available only for C2")
        return self

    @model_serializer(mode="wrap")
    def omit_legacy_defaults(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        result: dict[str, Any] = handler(self)
        if self.c2_policy_version == "legacy":
            result.pop("c2_policy_version", None)
        if self.target_ip is None:
            result.pop("target_ip", None)
        return result

    @field_validator("detector_weights", mode="before")
    @classmethod
    def normalize_detector_weights(cls, value: object) -> dict[str, float]:
        if not isinstance(value, dict):
            raise ValueError("detector_weights must be an object")
        unknown = set(value) - set(DEFAULT_DETECTOR_WEIGHTS)
        if unknown:
            raise ValueError(f"unknown detector weights: {sorted(unknown)}")
        normalized = dict(DEFAULT_DETECTOR_WEIGHTS)
        for name, raw_weight in value.items():
            if isinstance(raw_weight, bool) or not isinstance(raw_weight, int | float):
                raise ValueError(f"detector weight {name} must be numeric")
            weight = float(raw_weight)
            if not math.isfinite(weight) or not 0 <= weight <= MAX_DETECTOR_WEIGHT:
                raise ValueError(
                    f"detector weight {name} must be between 0 and {MAX_DETECTOR_WEIGHT:g}"
                )
            normalized[str(name)] = weight
        return normalized

    @model_validator(mode="after")
    def ordered_syn_retry_interval_bounds(self) -> AnalysisParameters:
        if self.tcp_syn_retry_max_interval_ms < self.tcp_syn_retry_min_interval_ms:
            raise ValueError("TCP SYN retry maximum interval must not be below minimum interval")
        return self


DDoSAttackType = Literal[
    "TCP_SYN_FLOOD",
    "TCP_ACK_FLOOD",
    "TCP_RST_FLOOD",
    "UDP_FLOOD",
    "ICMP_ECHO_FLOOD",
    "ICMP_FLOOD",
    "POSSIBLE_REFLECTION_AMPLIFICATION",
    "MULTI_VECTOR",
]
DDoSObjective = Literal[
    "CONNECTION_STATE_EXHAUSTION",
    "BANDWIDTH_EXHAUSTION",
    "PACKET_PROCESSING_EXHAUSTION",
    "REFLECTED_BANDWIDTH_EXHAUSTION",
    "MULTI_RESOURCE_EXHAUSTION",
]
_DDOS_RECOMMENDATION_CODES = frozenset(
    {
        "PRESERVE_CAPTURE_AND_LOGS",
        "VERIFY_SERVICE_IMPACT",
        "CONTACT_UPSTREAM_PROVIDER",
        "MONITOR_RECOVERY_AND_FALSE_POSITIVES",
        "ENABLE_SYN_PROXY_OR_COOKIES",
        "APPLY_EDGE_SYN_RATE_LIMIT",
        "CHECK_SYN_BACKLOG_AND_CONNTRACK",
        "ENGAGE_SCRUBBING_OR_FLOWSPEC",
        "FILTER_OR_RATE_LIMIT_UNUSED_UDP_SERVICES",
        "VALIDATE_REFLECTION_SOURCE_PORTS",
        "RATE_LIMIT_NONESSENTIAL_ICMP",
        "PRESERVE_PMTUD_AND_REQUIRED_ICMP",
        "APPLY_STATEFUL_TCP_VALIDATION",
        "RATE_LIMIT_INVALID_TCP_FLAGS",
        "CHECK_MIDDLEBOX_RESET_SOURCES",
        "ISOLATE_INTERNAL_SOURCES",
        "APPLY_EGRESS_RATE_LIMIT",
        "ENFORCE_EGRESS_ANTISPOOFING",
    }
)
_DDOS_COMMON_RECOMMENDATIONS = (
    "PRESERVE_CAPTURE_AND_LOGS",
    "VERIFY_SERVICE_IMPACT",
    "CONTACT_UPSTREAM_PROVIDER",
    "MONITOR_RECOVERY_AND_FALSE_POSITIVES",
)
_DDOS_TYPE_RECOMMENDATIONS: dict[str, tuple[str, ...]] = {
    "TCP_SYN_FLOOD": (
        "ENABLE_SYN_PROXY_OR_COOKIES",
        "APPLY_EDGE_SYN_RATE_LIMIT",
        "CHECK_SYN_BACKLOG_AND_CONNTRACK",
    ),
    "UDP_FLOOD": (
        "ENGAGE_SCRUBBING_OR_FLOWSPEC",
        "FILTER_OR_RATE_LIMIT_UNUSED_UDP_SERVICES",
    ),
    "POSSIBLE_REFLECTION_AMPLIFICATION": (
        "ENGAGE_SCRUBBING_OR_FLOWSPEC",
        "FILTER_OR_RATE_LIMIT_UNUSED_UDP_SERVICES",
        "VALIDATE_REFLECTION_SOURCE_PORTS",
    ),
    "ICMP_ECHO_FLOOD": ("RATE_LIMIT_NONESSENTIAL_ICMP", "PRESERVE_PMTUD_AND_REQUIRED_ICMP"),
    "ICMP_FLOOD": ("RATE_LIMIT_NONESSENTIAL_ICMP", "PRESERVE_PMTUD_AND_REQUIRED_ICMP"),
    "TCP_ACK_FLOOD": (
        "APPLY_STATEFUL_TCP_VALIDATION",
        "RATE_LIMIT_INVALID_TCP_FLAGS",
        "CHECK_MIDDLEBOX_RESET_SOURCES",
    ),
    "TCP_RST_FLOOD": (
        "APPLY_STATEFUL_TCP_VALIDATION",
        "RATE_LIMIT_INVALID_TCP_FLAGS",
        "CHECK_MIDDLEBOX_RESET_SOURCES",
    ),
    "MULTI_VECTOR": ("ENGAGE_SCRUBBING_OR_FLOWSPEC",),
}
_DDOS_OUTBOUND_RECOMMENDATIONS = (
    "ISOLATE_INTERNAL_SOURCES",
    "APPLY_EGRESS_RATE_LIMIT",
    "ENFORCE_EGRESS_ANTISPOOFING",
)
_DDOS_WARNING_CODES = frozenset(
    {
        "INPUT_RECORD_LIMIT_REACHED",
        "BASELINE_UNAVAILABLE",
        "SAMPLE_WINDOW_SHORT",
        "DOS_LIKE_TRAFFIC",
        "AMBIGUOUS_DIRECTION",
        "INCOMPLETE_RECORDS",
        "TARGET_LIMIT_REACHED",
        "BUCKET_LIMIT_REACHED",
        "FINDING_LIMIT_REACHED",
        "DUPLICATE_CAPTURE_NOT_EXCLUDED",
        "PARSER_SKIPPED_PACKETS",
        "SENSOR_DROPS_REPORTED",
        "SENSOR_CLOCK_SKEW",
        "SENSOR_CAPTURE_QUALITY_UNAVAILABLE",
        "PARTIAL_CAPTURE",
    }
)
_DDOS_LIMITATION_CODES = frozenset(
    {
        "NO_FINDING_DOES_NOT_PROVE_HEALTH",
        "OBSERVED_SOURCES_ARE_NOT_CONFIRMED_ATTACKERS",
        "TRAFFIC_SHAPE_DOES_NOT_PROVE_SERVICE_IMPACT",
        "APPLICATION_LAYER_FLOODS_NOT_CLASSIFIED",
    }
)
_DDOS_UNCERTAINTY_CODES = frozenset(
    {
        "BASELINE_UNAVAILABLE",
        "TCP_RESPONSE_VISIBILITY_UNKNOWN",
        "TCP_PAYLOAD_VISIBILITY_UNKNOWN",
        "SUBSTANTIAL_TCP_RESPONSES_OBSERVED",
        "ACK_TRAFFIC_MAY_BE_LEGITIMATE",
        "RESETS_MAY_BE_DEFENSIVE_RESPONSES",
        "AMPLIFICATION_RATIO_UNOBSERVED",
        "SOURCE_SPOOFING_UNCONFIRMED",
        "SOURCE_SPOOFING_NOT_CONFIRMED",
        "BOTNET_ATTRIBUTION_UNCONFIRMED",
        "ICMP_TYPE_UNAVAILABLE",
        "SHARED_TARGET_DOES_NOT_PROVE_SHARED_ACTOR",
        "BUCKET_LIMIT_REACHED",
    }
)


class DDoSTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ip: str = Field(min_length=1, max_length=45)
    port: int | None = Field(ge=0, le=65535)

    @field_validator("ip")
    @classmethod
    def valid_ip(cls, value: str) -> str:
        return str(ip_address(value))


class DDoSClassification(BaseModel):
    model_config = ConfigDict(extra="forbid")
    delivery_mechanism: Literal[
        "DIRECT_DISTRIBUTED", "REFLECTION_AMPLIFICATION", "MIXED", "UNKNOWN"
    ]
    source_population: Literal[
        "BOTNET_LIKE_COORDINATION",
        "REFLECTOR_SET",
        "DISTRIBUTED_UNATTRIBUTED",
        "MIXED",
        "UNKNOWN",
    ]
    source_authenticity: Literal[
        "SOURCE_CONSISTENT", "SPOOFING_SUSPECTED", "SPOOFING_UNCONFIRMED", "MIXED", "UNKNOWN"
    ]
    confidence: Literal["high", "medium", "low"]


class DDoSClassificationV3(DDoSClassification):
    evidence: dict[str, Any]
    axes: dict[str, Any]

    @model_validator(mode="after")
    def supported_axes(self) -> DDoSClassificationV3:
        from c2hunter_analysis.ddos_evidence import assess

        if self.model_dump() != assess(self.evidence):
            raise ValueError("DDoS axes disagree with evidence")
        return self


class DDoSCommonPattern(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^ddos-pattern-[0-9a-f]{16}$")
    type: Literal[
        "DESTINATION_CONVERGENCE",
        "REFLECTION_SERVICE_CONVERGENCE",
        "PACKET_SIZE_CLUSTER",
        "PAYLOAD_PREFIX_CLUSTER",
        "TCP_SYN_FLAG_DOMINANCE",
        "TCP_ACK_FLAG_DOMINANCE",
        "TCP_RST_FLAG_DOMINANCE",
        "HOP_LIMIT_DIVERSITY",
        "IP_ID_INCONSISTENCY",
    ]
    support_count: int = Field(ge=0, le=2**53 - 1)
    support_ratio: float = Field(ge=0, le=1, allow_inf_nan=False)
    values: list[str] = Field(max_length=16)

    @field_validator("values", mode="before")
    @classmethod
    def strict_bounded_values(cls, value: object) -> object:
        if not isinstance(value, list) or any(type(item) is not str for item in value):
            raise ValueError("DDoS common pattern values must be JSON strings")
        if any(len(item) > 128 or any(ord(char) < 32 for char in item) for item in value):
            raise ValueError("DDoS common pattern value is invalid")
        return value

    @model_validator(mode="after")
    def values_match_pattern_type(self) -> DDoSCommonPattern:
        def decimal_values(maximum: int) -> bool:
            return all(
                re.fullmatch(r"[0-9]+", value) and int(value) <= maximum for value in self.values
            )

        if self.type == "DESTINATION_CONVERGENCE":
            if len(self.values) != 2:
                raise ValueError("destination convergence requires an IP and port")
            ip_address(self.values[0])
            if self.values[1] != "None" and not (
                re.fullmatch(r"[0-9]+", self.values[1]) and int(self.values[1]) <= 65535
            ):
                raise ValueError("destination convergence port is invalid")
        elif self.type == "REFLECTION_SERVICE_CONVERGENCE":
            if not self.values or not decimal_values(65535):
                raise ValueError("reflection service values must be ports")
        elif self.type == "PACKET_SIZE_CLUSTER":
            if not self.values or not decimal_values(65535):
                raise ValueError("packet size values are invalid")
        elif self.type == "PAYLOAD_PREFIX_CLUSTER":
            if not self.values or any(
                re.fullmatch(r"[0-9a-f]{64}", value) is None for value in self.values
            ):
                raise ValueError("payload prefix values must be SHA-256 hashes")
        elif self.type.endswith("_FLAG_DOMINANCE"):
            if self.values:
                raise ValueError("TCP flag dominance values must be empty")
        elif self.type == "HOP_LIMIT_DIVERSITY":
            if len(self.values) != 2 or not decimal_values(255):
                raise ValueError("hop limit diversity values are invalid")
            if int(self.values[0]) > int(self.values[1]):
                raise ValueError("hop limit diversity range is invalid")
        elif self.type == "IP_ID_INCONSISTENCY":
            if len(self.values) != 3 or not decimal_values(2**53 - 1):
                raise ValueError("IP ID inconsistency values are invalid")
        return self


class DDoSSignatureCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^ddos-sig-[0-9a-f]{16}$")
    kind: Literal["TRAFFIC_SHAPE", "REFLECTION_PROFILE", "SPOOFING_HEURISTIC"]
    protocol: Literal["TCP", "UDP", "ICMP", "ICMPV6", "MULTIPLE"]
    source_ports: list[int] = Field(max_length=16)
    destination_ports: list[int] = Field(max_length=16)
    packet_size_range: tuple[int, int] | None = None
    payload_prefix_hashes: list[str] = Field(max_length=8)
    tcp_flag_profile: DDoSAttackType | None = None
    confidence: Literal["high", "medium", "low"]
    false_positive_codes: list[
        Literal[
            "SOURCE_ADDRESSES_MAY_BE_SPOOFED",
            "DISTRIBUTED_TRAFFIC_MAY_HAVE_LEGITIMATE_CAUSES",
            "MULTIPATH_OR_NAT_MAY_CHANGE_NETWORK_IDENTITY_FEATURES",
        ]
    ] = Field(min_length=1, max_length=4)
    requires_human_approval: Literal[True]

    @field_validator("source_ports", "destination_ports", mode="before")
    @classmethod
    def strict_ports(cls, value: object) -> object:
        if not isinstance(value, list) or any(
            type(item) is not int or not 0 <= item <= 65535 for item in value
        ):
            raise ValueError("DDoS signature ports must be JSON integers in range")
        if len(value) != len(set(value)):
            raise ValueError("DDoS signature ports must be unique")
        return value

    @field_validator("packet_size_range", mode="before")
    @classmethod
    def strict_packet_size_range(cls, value: object) -> object:
        if value is None:
            return value
        if not isinstance(value, list | tuple) or len(value) != 2:
            raise ValueError("DDoS packet size range must contain two integers")
        if any(type(item) is not int or not 0 <= item <= 65535 for item in value):
            raise ValueError("DDoS packet size range is invalid")
        if value[0] > value[1]:
            raise ValueError("DDoS packet size range is not ordered")
        return value

    @field_validator("payload_prefix_hashes", mode="before")
    @classmethod
    def strict_payload_prefix_hashes(cls, value: object) -> object:
        if not isinstance(value, list) or any(
            type(item) is not str or re.fullmatch(r"[0-9a-f]{64}", item) is None for item in value
        ):
            raise ValueError("DDoS payload prefix hashes must be SHA-256 values")
        if len(value) != len(set(value)):
            raise ValueError("DDoS payload prefix hashes must be unique")
        return value


class DDoSSignatureCandidateV4(DDoSSignatureCandidate):
    evaluation: SignatureEvaluation

    @field_validator("requires_human_approval", mode="before")
    @classmethod
    def approval_boolean(cls, value: object) -> object:
        if value is not True:
            raise ValueError("human approval must be the JSON boolean true")
        return value

    @model_validator(mode="after")
    def evaluated(self) -> DDoSSignatureCandidateV4:
        from c2hunter_analysis.ddos_signatures import FLAG_CONDITIONS, digest

        predicate = self.evaluation.predicate
        if (
            self.confidence != "low"
            or self.packet_size_range is not None
            or self.payload_prefix_hashes
            or self.protocol != predicate.protocol
            or predicate.tcp_flags != FLAG_CONDITIONS.get(self.tcp_flag_profile or "")
            or self.source_ports != (predicate.source_ports or [])
            or self.destination_ports != (predicate.destination_ports or [])
            or self.id != "ddos-sig-" + digest(predicate.model_dump())[:16]
        ):
            raise ValueError("evaluated signature projection disagrees")
        return self


class DDoSMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    packet_count: int | None = Field(default=None, ge=0, le=2**63 - 1)
    byte_count: int | None = Field(default=None, ge=0, le=2**63 - 1)
    record_count: int | None = Field(default=None, ge=0, le=2_000_000)
    duration_seconds: float | None = Field(
        default=None, ge=0, le=315_537_897_600, allow_inf_nan=False
    )
    average_packets_per_second: float | None = Field(
        default=None, ge=0, le=2**53 - 1, allow_inf_nan=False
    )
    average_bits_per_second: float | None = Field(
        default=None, ge=0, le=10**18, allow_inf_nan=False
    )
    peak_packets_per_second: float | None = Field(
        default=None, ge=0, le=2**53 - 1, allow_inf_nan=False
    )
    peak_bits_per_second: float | None = Field(default=None, ge=0, le=10**18, allow_inf_nan=False)
    peak_is_lower_bound: bool | None = None
    measurement_precision: Literal["PACKET", "AGGREGATED_FLOW", "MIXED"] | None = None
    baseline_packets_per_second: float | None = Field(
        default=None, ge=0, le=2**53 - 1, allow_inf_nan=False
    )
    baseline_ratio: float | None = Field(default=None, ge=0, le=10**18, allow_inf_nan=False)
    robust_z_score: float | None = Field(default=None, ge=0, le=10**18, allow_inf_nan=False)
    distinct_sources: int | None = Field(default=None, ge=0, le=2_000_000)
    distinct_sensors: int | None = Field(default=None, ge=0, le=2_000_000)
    direction_source: Literal["OBSERVED", "INTERNAL_CIDR"] | None = None
    syn_only_ratio: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    ack_only_ratio: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    rst_ratio: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    fin_ratio: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    payload_packet_ratio: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    response_ratio: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    dominant_reflection_source_port: int | None = Field(default=None, ge=0, le=65535)
    reflection_source_port_ratio: float | None = Field(
        default=None, ge=0, le=1, allow_inf_nan=False
    )
    average_packet_bytes: float | None = Field(
        default=None, ge=0, le=2**53 - 1, allow_inf_nan=False
    )
    amplification_ratio: None = None
    icmp_type_observed_packets: int | None = Field(default=None, ge=0, le=2**63 - 1)
    icmp_echo_request_ratio: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    component_types: list[DDoSAttackType] | None = Field(default=None, max_length=8)
    component_finding_count: int | None = Field(default=None, ge=2, le=4096)
    hop_limit_min: int | None = Field(default=None, ge=0, le=255)
    hop_limit_max: int | None = Field(default=None, ge=0, le=255)
    network_identity_observed_records: int | None = Field(default=None, ge=0, le=2_000_000)
    network_identity_anomaly_records: int | None = Field(default=None, ge=0, le=2_000_000)
    ip_id_observed_count: int | None = Field(default=None, ge=0, le=2**63 - 1)
    ip_id_distinct_count: int | None = Field(default=None, ge=0, le=2**53 - 1)
    ip_id_monotonic_ratio: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    network_identity_values_truncated: bool | None = None


_DDOS_IDENTITY_METRICS = frozenset(
    {
        "hop_limit_min",
        "hop_limit_max",
        "network_identity_observed_records",
        "network_identity_anomaly_records",
        "ip_id_observed_count",
        "ip_id_distinct_count",
        "ip_id_monotonic_ratio",
        "network_identity_values_truncated",
    }
)


class _DDoSLegacyClassificationRules(NamedTuple):
    delivery: str
    population: str
    authenticity: set[str]
    confidences: set[str]


class DDoSFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^ddos-[0-9a-f]{16}$")
    attack_type: DDoSAttackType
    attack_role: Literal["VICTIM_SIDE_INBOUND", "PARTICIPANT_SIDE_OUTBOUND"]
    target: DDoSTarget
    protocol: Literal["TCP", "UDP", "ICMP", "ICMPV6", "MULTIPLE"]
    objective: DDoSObjective
    likelihood: Literal["LIKELY", "POSSIBLE"]
    severity: Literal["MEDIUM", "HIGH", "CRITICAL"]
    confidence: Literal["high", "medium", "low"]
    first_seen: datetime
    last_seen: datetime
    metrics: DDoSMetrics
    evidence_codes: list[str] = Field(max_length=8)
    uncertainty_codes: list[str] = Field(max_length=8)
    recommendation_codes: list[str] = Field(max_length=8)
    classification: DDoSClassificationV3 | DDoSClassification | None = None
    common_patterns: list[DDoSCommonPattern] = Field(default_factory=list, max_length=8)
    signature_candidates: list[DDoSSignatureCandidateV4 | DDoSSignatureCandidate] = Field(
        default_factory=list, max_length=4
    )

    @model_validator(mode="after")
    def ordered_time(self) -> DDoSFinding:
        if self.last_seen < self.first_seen:
            raise ValueError("DDoS finding last_seen must not precede first_seen")
        self._check_known_codes()
        self._check_metric_shape()
        uncertainty = set(self.uncertainty_codes)
        self._check_family_uncertainty(uncertainty)
        if self.attack_type != "MULTI_VECTOR":
            self._check_measured_values(uncertainty)
        self._check_protocol_metrics()
        self._check_identity()
        self._check_severity_and_sources()
        self._check_objective_and_recommendations()
        if isinstance(self.classification, DDoSClassificationV3):
            self._check_axis_evidence(self.classification, uncertainty)
        if self.classification is not None and not isinstance(
            self.classification, DDoSClassificationV3
        ):
            self._check_legacy_classification(self.classification, uncertainty)
        for codes in (self.evidence_codes, self.uncertainty_codes, self.recommendation_codes):
            if len(codes) != len(set(codes)):
                raise ValueError("DDoS finding code arrays must not contain duplicates")
        return self

    def _check_known_codes(self) -> None:
        if not set(self.recommendation_codes) <= _DDOS_RECOMMENDATION_CODES:
            raise ValueError("DDoS finding contains an unknown recommendation code")
        if not set(self.uncertainty_codes) <= _DDOS_UNCERTAINTY_CODES:
            raise ValueError("DDoS finding contains an unknown uncertainty code")
        allowed_evidence = {
            "VOLUME_GATE_MET",
            "DISTRIBUTED_SOURCE_GATE_MET",
            "OVERLAPPING_ATTACK_VECTORS",
            f"{self.attack_type}_SHAPE",
        }
        if not set(self.evidence_codes) <= allowed_evidence:
            raise ValueError("DDoS finding contains an unknown evidence code")

    def _check_metric_shape(self) -> None:
        if self.attack_type == "MULTI_VECTOR":
            required_metrics = {"component_types", "component_finding_count"}
            required_evidence = {"OVERLAPPING_ATTACK_VECTORS"}
            expected_protocols = {"MULTIPLE"}
            component_types = self.metrics.component_types or []
            if (
                len(component_types) < 2
                or len(component_types) != len(set(component_types))
                or "MULTI_VECTOR" in component_types
                or (self.metrics.component_finding_count or 0) < len(component_types)
            ):
                raise ValueError("DDoS multi-vector components are inconsistent")
        else:
            required_metrics = {
                "packet_count",
                "byte_count",
                "record_count",
                "duration_seconds",
                "average_packets_per_second",
                "average_bits_per_second",
                "peak_packets_per_second",
                "peak_bits_per_second",
                "peak_is_lower_bound",
                "measurement_precision",
                "baseline_packets_per_second",
                "baseline_ratio",
                "robust_z_score",
                "distinct_sources",
                "distinct_sensors",
                "direction_source",
            }
            required_evidence = {
                "VOLUME_GATE_MET",
                "DISTRIBUTED_SOURCE_GATE_MET",
                f"{self.attack_type}_SHAPE",
            }
            if self.attack_type.startswith("TCP_"):
                required_metrics |= {
                    "syn_only_ratio",
                    "ack_only_ratio",
                    "rst_ratio",
                    "fin_ratio",
                    "payload_packet_ratio",
                    "response_ratio",
                }
                expected_protocols = {"TCP"}
            elif self.attack_type in {"UDP_FLOOD", "POSSIBLE_REFLECTION_AMPLIFICATION"}:
                required_metrics |= {
                    "dominant_reflection_source_port",
                    "reflection_source_port_ratio",
                    "average_packet_bytes",
                    "amplification_ratio",
                }
                expected_protocols = {"UDP"}
            else:
                required_metrics |= {"icmp_type_observed_packets", "icmp_echo_request_ratio"}
                expected_protocols = {"ICMP", "ICMPV6"}
        measured_metrics = self.metrics.model_fields_set
        if (
            not required_metrics <= measured_metrics
            or measured_metrics - required_metrics - _DDOS_IDENTITY_METRICS
        ):
            raise ValueError("DDoS finding measured facts do not match its attack type")
        if set(self.evidence_codes) != required_evidence:
            raise ValueError("DDoS finding evidence gates are inconsistent")
        if self.protocol not in expected_protocols:
            raise ValueError("DDoS finding protocol is inconsistent with attack type")

    def _check_family_uncertainty(self, uncertainty: set[str]) -> None:
        required_uncertainty = {
            "TCP_ACK_FLOOD": {"ACK_TRAFFIC_MAY_BE_LEGITIMATE"},
            "TCP_RST_FLOOD": {"RESETS_MAY_BE_DEFENSIVE_RESPONSES"},
            "POSSIBLE_REFLECTION_AMPLIFICATION": {
                "AMPLIFICATION_RATIO_UNOBSERVED",
                "SOURCE_SPOOFING_UNCONFIRMED",
            },
            "MULTI_VECTOR": {"SHARED_TARGET_DOES_NOT_PROVE_SHARED_ACTOR"},
        }.get(self.attack_type, set())
        if not required_uncertainty <= uncertainty:
            raise ValueError("DDoS finding is missing mandatory family uncertainty")
        if self.attack_type == "MULTI_VECTOR":
            allowed_multi_uncertainty = required_uncertainty | {
                "BOTNET_ATTRIBUTION_UNCONFIRMED",
                "SOURCE_SPOOFING_NOT_CONFIRMED",
            }
            if not uncertainty <= allowed_multi_uncertainty:
                raise ValueError("DDoS multi-vector uncertainty is inconsistent")

    def _check_measured_values(self, uncertainty: set[str]) -> None:
        required_values = (
            self.metrics.packet_count,
            self.metrics.byte_count,
            self.metrics.record_count,
            self.metrics.duration_seconds,
            self.metrics.average_packets_per_second,
            self.metrics.average_bits_per_second,
            self.metrics.peak_is_lower_bound,
            self.metrics.measurement_precision,
            self.metrics.distinct_sources,
            self.metrics.distinct_sensors,
            self.metrics.direction_source,
        )
        if any(value is None for value in required_values):
            raise ValueError("DDoS finding is missing required measured facts")
        baseline_unavailable = (
            self.metrics.baseline_ratio is None and self.metrics.robust_z_score is None
        )
        if ("BASELINE_UNAVAILABLE" in uncertainty) != baseline_unavailable:
            raise ValueError("DDoS baseline uncertainty is inconsistent")
        if self.likelihood == "LIKELY" and (
            baseline_unavailable
            or {
                "TCP_RESPONSE_VISIBILITY_UNKNOWN",
                "TCP_PAYLOAD_VISIBILITY_UNKNOWN",
                "SUBSTANTIAL_TCP_RESPONSES_OBSERVED",
            }
            & uncertainty
        ):
            raise ValueError("likely DDoS finding has limiting uncertainty")

    def _check_protocol_metrics(self) -> None:
        if self.attack_type.startswith("TCP_") and any(
            value is None
            for value in (
                self.metrics.syn_only_ratio,
                self.metrics.ack_only_ratio,
                self.metrics.rst_ratio,
                self.metrics.fin_ratio,
                self.metrics.payload_packet_ratio,
            )
        ):
            raise ValueError("DDoS TCP finding is missing required ratios")
        if self.attack_type == "TCP_SYN_FLOOD" and (
            (self.metrics.response_ratio is None)
            != ("TCP_RESPONSE_VISIBILITY_UNKNOWN" in self.uncertainty_codes)
        ):
            raise ValueError("DDoS TCP response uncertainty is inconsistent")
        if self.attack_type in {"UDP_FLOOD", "POSSIBLE_REFLECTION_AMPLIFICATION"} and any(
            value is None
            for value in (
                self.metrics.reflection_source_port_ratio,
                self.metrics.average_packet_bytes,
            )
        ):
            raise ValueError("DDoS UDP finding is missing required metrics")
        if self.attack_type in {"ICMP_ECHO_FLOOD", "ICMP_FLOOD"}:
            if (
                self.metrics.icmp_type_observed_packets is None
                or self.metrics.icmp_echo_request_ratio is None
            ):
                raise ValueError("DDoS ICMP finding is missing required metrics")
            partial_types = self.metrics.icmp_type_observed_packets < (
                self.metrics.packet_count or 0
            )
            if ("ICMP_TYPE_UNAVAILABLE" in self.uncertainty_codes) != partial_types:
                raise ValueError("DDoS ICMP type uncertainty is inconsistent")

    def _check_identity(self) -> None:
        identity = (
            f"{self.attack_role}|{self.target.ip}|MULTI_VECTOR|"
            + "|".join(sorted(self.metrics.component_types or []))
            if self.attack_type == "MULTI_VECTOR"
            else (
                f"{self.attack_role}|{self.target.ip}|{self.target.port}|"
                f"{self.protocol}|{self.attack_type}"
            )
        )
        expected_id = "ddos-" + hashlib.sha256(identity.encode()).hexdigest()[:16]
        if self.id != expected_id:
            raise ValueError("DDoS finding ID is inconsistent")

    def _check_severity_and_sources(self) -> None:
        if self.attack_type == "POSSIBLE_REFLECTION_AMPLIFICATION" and (
            self.attack_role != "VICTIM_SIDE_INBOUND" or self.likelihood != "POSSIBLE"
        ):
            raise ValueError("DDoS reflection semantics are inconsistent")
        expected_severity = (
            "CRITICAL"
            if self.attack_type == "MULTI_VECTOR" and self.likelihood == "LIKELY"
            else "HIGH"
            if self.attack_type == "MULTI_VECTOR" or self.likelihood == "LIKELY"
            else "MEDIUM"
        )
        if self.severity != expected_severity:
            raise ValueError("DDoS finding severity is inconsistent")
        if (
            self.attack_type == "MULTI_VECTOR"
            and self.likelihood == "POSSIBLE"
            and (self.confidence == "high")
        ):
            raise ValueError("DDoS multi-vector confidence is inconsistent")
        if "DISTRIBUTED_SOURCE_GATE_MET" in self.evidence_codes and (
            self.metrics.distinct_sources is None or self.metrics.distinct_sources < 1
        ):
            raise ValueError("DDoS distributed-source evidence is inconsistent")

    def _check_objective_and_recommendations(self) -> None:
        if self.attack_type == "TCP_SYN_FLOOD":
            expected_objective = "CONNECTION_STATE_EXHAUSTION"
        elif self.attack_type in {"TCP_ACK_FLOOD", "TCP_RST_FLOOD"}:
            expected_objective = "PACKET_PROCESSING_EXHAUSTION"
        elif self.attack_type == "POSSIBLE_REFLECTION_AMPLIFICATION":
            expected_objective = "REFLECTED_BANDWIDTH_EXHAUSTION"
        elif self.attack_type == "MULTI_VECTOR":
            expected_objective = "MULTI_RESOURCE_EXHAUSTION"
        else:
            average_bytes = (self.metrics.byte_count or 0) / max(1, self.metrics.packet_count or 0)
            expected_objective = (
                "PACKET_PROCESSING_EXHAUSTION" if average_bytes < 128 else "BANDWIDTH_EXHAUSTION"
            )
        if self.objective != expected_objective:
            raise ValueError("DDoS finding objective is inconsistent")
        expected_recommendations = list(_DDOS_TYPE_RECOMMENDATIONS[self.attack_type])
        if self.attack_role == "PARTICIPANT_SIDE_OUTBOUND":
            expected_recommendations.extend(_DDOS_OUTBOUND_RECOMMENDATIONS)
        expected_recommendations.extend(_DDOS_COMMON_RECOMMENDATIONS)
        if self.recommendation_codes != list(dict.fromkeys(expected_recommendations))[:8]:
            raise ValueError("DDoS finding recommendations are inconsistent")

    def _check_axis_evidence(
        self, classification: DDoSClassificationV3, uncertainty: set[str]
    ) -> None:
        evidence = classification.evidence
        if self.attack_type != "MULTI_VECTOR":
            if (
                evidence["observed_sources"] != self.metrics.distinct_sources
                or evidence["sample_count"]
                + evidence["omitted_samples"]
                + evidence["unobserved_packets"]
                != self.metrics.packet_count
                or evidence["invalid_source_records"] > (self.metrics.record_count or 0)
                or evidence["identity_variation_records"]
                != self.metrics.network_identity_anomaly_records
                or evidence["component_count"] != 0
            ):
                raise ValueError("DDoS axis evidence disagrees with finding metrics")
        elif evidence["component_count"] != self.metrics.component_finding_count:
            raise ValueError("DDoS component evidence disagrees")
        if (
            self.attack_type == "POSSIBLE_REFLECTION_AMPLIFICATION"
            and evidence["response_samples"] <= evidence["matched_response_samples"]
        ):
            raise ValueError("DDoS reflection requires unmatched response samples")
        if ("BOTNET_ATTRIBUTION_UNCONFIRMED" in uncertainty) != (
            classification.source_population == "BOTNET_LIKE_COORDINATION"
        ) or ("SOURCE_SPOOFING_NOT_CONFIRMED" in uncertainty) != (
            classification.source_authenticity == "SPOOFING_SUSPECTED"
        ):
            raise ValueError("DDoS v3 mandatory uncertainty missing")

    def _check_legacy_classification(
        self, classification: DDoSClassification, uncertainty: set[str]
    ) -> None:
        if self.attack_type == "MULTI_VECTOR":
            rules = self._legacy_multi_vector_rules(classification, uncertainty)
        else:
            rules = self._legacy_single_vector_rules()
        if (
            classification.delivery_mechanism != rules.delivery
            or classification.source_population != rules.population
            or classification.source_authenticity not in rules.authenticity
            or classification.confidence not in rules.confidences
        ):
            raise ValueError("DDoS finding classification is inconsistent")
        if ("BOTNET_ATTRIBUTION_UNCONFIRMED" in uncertainty) != (
            rules.population == "BOTNET_LIKE_COORDINATION"
        ):
            raise ValueError("DDoS finding classification uncertainty is inconsistent")
        if ("SOURCE_SPOOFING_NOT_CONFIRMED" in uncertainty) != (
            classification.source_authenticity in {"SPOOFING_SUSPECTED", "MIXED"}
        ):
            raise ValueError("DDoS finding classification uncertainty is inconsistent")

    def _legacy_multi_vector_rules(
        self, classification: DDoSClassification, uncertainty: set[str]
    ) -> _DDoSLegacyClassificationRules:
        classification_component_types = set(self.metrics.component_types or [])
        includes_reflection = "POSSIBLE_REFLECTION_AMPLIFICATION" in classification_component_types
        expected_delivery = "MIXED" if includes_reflection else "DIRECT_DISTRIBUTED"
        expected_population = (
            "BOTNET_LIKE_COORDINATION"
            if self.attack_role == "PARTICIPANT_SIDE_OUTBOUND"
            else "MIXED"
            if includes_reflection
            else "DISTRIBUTED_UNATTRIBUTED"
        )
        spoofing_limited = "SOURCE_SPOOFING_NOT_CONFIRMED" in uncertainty
        allowed_authenticity = (
            {"SPOOFING_SUSPECTED", "MIXED"}
            if spoofing_limited
            else {"SOURCE_CONSISTENT"}
            if self.attack_role == "PARTICIPANT_SIDE_OUTBOUND"
            else {"SPOOFING_UNCONFIRMED"}
        )
        allowed_confidences = (
            {"low", "medium"}
            if self.attack_role == "VICTIM_SIDE_INBOUND"
            and classification.source_authenticity == "MIXED"
            else {
                "medium"
                if self.attack_role == "PARTICIPANT_SIDE_OUTBOUND"
                or classification.source_authenticity == "SPOOFING_SUSPECTED"
                else "low"
            }
        )
        return _DDoSLegacyClassificationRules(
            expected_delivery,
            expected_population,
            allowed_authenticity,
            allowed_confidences,
        )

    def _legacy_single_vector_rules(self) -> _DDoSLegacyClassificationRules:
        observed = self.metrics.network_identity_observed_records or 0
        anomalies = self.metrics.network_identity_anomaly_records or 0
        spoofing_suspected = observed > 0 and anomalies / observed >= 0.20
        expected_delivery = (
            "REFLECTION_AMPLIFICATION"
            if self.attack_type == "POSSIBLE_REFLECTION_AMPLIFICATION"
            else "DIRECT_DISTRIBUTED"
        )
        expected_population = (
            "REFLECTOR_SET"
            if self.attack_type == "POSSIBLE_REFLECTION_AMPLIFICATION"
            else "BOTNET_LIKE_COORDINATION"
            if self.attack_role == "PARTICIPANT_SIDE_OUTBOUND"
            else "DISTRIBUTED_UNATTRIBUTED"
        )
        allowed_authenticity = {
            "SPOOFING_SUSPECTED"
            if spoofing_suspected
            else "SOURCE_CONSISTENT"
            if self.attack_role == "PARTICIPANT_SIDE_OUTBOUND"
            else "SPOOFING_UNCONFIRMED"
        }
        expected_classification_confidence = (
            "medium"
            if spoofing_suspected
            or self.attack_role == "PARTICIPANT_SIDE_OUTBOUND"
            or self.attack_type == "POSSIBLE_REFLECTION_AMPLIFICATION"
            else "low"
        )
        allowed_confidences = {expected_classification_confidence}
        return _DDoSLegacyClassificationRules(
            expected_delivery,
            expected_population,
            allowed_authenticity,
            allowed_confidences,
        )


class DDoSRecommendation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(min_length=1, max_length=100)
    priority: int = Field(ge=1, le=100)
    scope: Literal["UPSTREAM", "LOCAL"]
    rationale_code: str = Field(min_length=1, max_length=128)
    caveat_code: str = Field(min_length=1, max_length=128)
    requires_human_approval: Literal[True]

    @model_validator(mode="after")
    def known_code(self) -> DDoSRecommendation:
        if self.code not in _DDOS_RECOMMENDATION_CODES:
            raise ValueError("unknown DDoS recommendation code")
        if self.rationale_code != f"{self.code}_RATIONALE":
            raise ValueError("DDoS recommendation rationale does not match its code")
        if self.caveat_code != f"{self.code}_CAVEAT":
            raise ValueError("DDoS recommendation caveat does not match its code")
        expected_scope = (
            "UPSTREAM"
            if self.code in {"CONTACT_UPSTREAM_PROVIDER", "ENGAGE_SCRUBBING_OR_FLOWSPEC"}
            else "LOCAL"
        )
        if self.scope != expected_scope:
            raise ValueError("DDoS recommendation scope does not match its code")
        return self


class DDoSSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scanned_records: int = Field(ge=0, le=2_000_001)
    evaluated_records: int = Field(ge=0, le=2_000_000)
    skipped_records: int = Field(ge=0, le=2_000_000)
    incomplete_records: int = Field(ge=0, le=2_000_000)
    target_count: int = Field(ge=0, le=4096)
    finding_count: int = Field(ge=0, le=6144)
    displayed_finding_count: int = Field(ge=0, le=100)
    packet_count: int = Field(ge=0, le=2**53 - 1)
    byte_count: int = Field(ge=0, le=2**53 - 1)
    first_seen: datetime | None
    last_seen: datetime | None
    coverage_complete: bool
    counts_are_lower_bounds: bool
    truncated: bool
    primary_attack_type: DDoSAttackType | None
    primary_objective: DDoSObjective | None


class DDoSAttackReport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal[
        "ddos-attack-report-v1",
        "ddos-attack-report-v2",
        "ddos-attack-report-v3",
        "ddos-attack-report-v4",
    ]
    catalog_version: Literal[
        "ddos-taxonomy-v1", "ddos-taxonomy-v2", "ddos-taxonomy-v3", "ddos-taxonomy-v4"
    ]
    verdict: Literal[
        "attack_likely", "suspicious_traffic", "no_clear_attack", "insufficient_evidence"
    ]
    confidence: Literal["high", "medium", "low", "unknown"]
    primary_finding_id: str | None
    normal_reference: Reference | None = None
    summary: DDoSSummary
    findings: list[DDoSFinding] = Field(max_length=100)
    recommendations: list[DDoSRecommendation] = Field(max_length=100)
    warnings: list[str] = Field(max_length=16)
    limitations: list[str] = Field(max_length=8)
    omitted_finding_count: int = Field(ge=0, le=6144)

    @model_validator(mode="before")
    @classmethod
    def strict_wire_scalars(cls, value: object) -> object:
        if not isinstance(value, dict):
            return value
        summary = value.get("summary")
        integer_summary = {
            "scanned_records",
            "evaluated_records",
            "skipped_records",
            "incomplete_records",
            "target_count",
            "finding_count",
            "displayed_finding_count",
            "packet_count",
            "byte_count",
        }
        if isinstance(summary, dict):
            if any(type(summary.get(name)) is not int for name in integer_summary):
                raise ValueError("DDoS summary counters must be JSON integers")
            if any(
                type(summary.get(name)) is not bool
                for name in {"coverage_complete", "counts_are_lower_bounds", "truncated"}
            ):
                raise ValueError("DDoS summary flags must be JSON booleans")
        if type(value.get("omitted_finding_count")) is not int:
            raise ValueError("DDoS omitted finding count must be a JSON integer")
        integer_metrics = {
            "packet_count",
            "byte_count",
            "record_count",
            "distinct_sources",
            "distinct_sensors",
            "dominant_reflection_source_port",
            "icmp_type_observed_packets",
            "component_finding_count",
            "hop_limit_min",
            "hop_limit_max",
            "network_identity_observed_records",
            "network_identity_anomaly_records",
            "ip_id_observed_count",
            "ip_id_distinct_count",
        }
        numeric_metrics = integer_metrics | {
            "duration_seconds",
            "average_packets_per_second",
            "average_bits_per_second",
            "peak_packets_per_second",
            "peak_bits_per_second",
            "baseline_packets_per_second",
            "baseline_ratio",
            "robust_z_score",
            "syn_only_ratio",
            "ack_only_ratio",
            "rst_ratio",
            "fin_ratio",
            "payload_packet_ratio",
            "response_ratio",
            "reflection_source_port_ratio",
            "average_packet_bytes",
            "amplification_ratio",
            "icmp_echo_request_ratio",
            "ip_id_monotonic_ratio",
        }
        findings = value.get("findings")
        if isinstance(findings, list):
            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                target = finding.get("target")
                if isinstance(target, dict) and target.get("port") is not None:
                    if type(target.get("port")) is not int:
                        raise ValueError("DDoS target port must be a JSON integer")
                metrics = finding.get("metrics")
                if isinstance(metrics, dict):
                    if any(
                        name in metrics
                        and metrics[name] is not None
                        and type(metrics[name]) is not int
                        for name in integer_metrics
                    ):
                        raise ValueError("DDoS count metrics must be JSON integers")
                    if any(
                        name in metrics
                        and metrics[name] is not None
                        and type(metrics[name]) not in {int, float}
                        for name in numeric_metrics
                    ):
                        raise ValueError("DDoS numeric metrics must be JSON numbers")
        recommendations = value.get("recommendations")
        if isinstance(recommendations, list) and any(
            isinstance(item, dict) and type(item.get("priority")) is not int
            for item in recommendations
        ):
            raise ValueError("DDoS recommendation priorities must be JSON integers")
        return value

    @model_validator(mode="after")
    def internally_consistent(self) -> DDoSAttackReport:
        expected_catalog = self.version.replace("attack-report", "taxonomy")
        if self.catalog_version != expected_catalog:
            raise ValueError("DDoS report and taxonomy versions are inconsistent")
        if (self.version == "ddos-attack-report-v4") != (
            "normal_reference" in self.model_fields_set
        ):
            raise ValueError("DDoS report reference version mismatch")
        self._check_finding_versions()
        self._check_summary_counts()
        self._check_coverage()
        self._check_primary_finding()
        self._check_summary_totals()
        self._check_time_bounds()
        has_likely = any(item.likelihood == "LIKELY" for item in self.findings)
        evidence_limited = not self.summary.coverage_complete
        self._check_verdict(has_likely, evidence_limited)
        self._check_finding_confidences(evidence_limited)
        self._check_report_confidence()
        self._check_recommendations()
        self._check_warnings_and_limitations()
        self._finite(self.model_dump(mode="python"))
        return self

    def _check_finding_versions(self) -> None:
        # All v4 signatures share one sample identity, across findings in wire order.
        phase_fields = {"classification", "common_patterns", "signature_candidates"}
        signature_context = (
            SignatureReportContext(
                self.summary.evaluated_records, self.summary.packet_count, self.normal_reference
            )
            if self.version == "ddos-attack-report-v4"
            else None
        )
        for finding in self.findings:
            if (
                isinstance(finding.classification, DDoSClassificationV3)
                and not self.summary.coverage_complete
                and not finding.classification.evidence["coverage_limited"]
            ):
                raise ValueError("DDoS axis coverage disagrees with report")
            present = phase_fields & finding.model_fields_set
            if (self.version in {"ddos-attack-report-v3", "ddos-attack-report-v4"}) != isinstance(
                finding.classification, DDoSClassificationV3
            ):
                raise ValueError("DDoS classification version mismatch")
            self._check_signatures(finding, signature_context)
            if self.version in {
                "ddos-attack-report-v2",
                "ddos-attack-report-v3",
                "ddos-attack-report-v4",
            }:
                if present != phase_fields or finding.classification is None:
                    raise ValueError("DDoS v2 finding is missing classification or patterns")
                if not finding.common_patterns or not finding.signature_candidates:
                    raise ValueError("DDoS v2 finding requires patterns and signature candidates")
                if (
                    finding.attack_type != "MULTI_VECTOR"
                    and not _DDOS_IDENTITY_METRICS <= finding.metrics.model_fields_set
                ):
                    raise ValueError("DDoS v2 finding is missing Phase 2 identity metrics")
            elif present:
                raise ValueError("DDoS v1 finding contains v2 classification fields")

    def _check_signatures(
        self, finding: DDoSFinding, signature_context: SignatureReportContext | None
    ) -> None:
        for signature in finding.signature_candidates:
            if (self.version == "ddos-attack-report-v4") != isinstance(
                signature, DDoSSignatureCandidateV4
            ):
                raise ValueError("DDoS signature version mismatch")
            if isinstance(signature, DDoSSignatureCandidateV4):
                if signature_context is None:
                    raise ValueError("DDoS signature context missing")
                signature_context.accept(
                    signature.evaluation,
                    target_ip=finding.target.ip,
                    target_port=finding.target.port,
                    role=finding.attack_role,
                    attack_type=finding.attack_type,
                    protocol=finding.protocol,
                )

    def _check_summary_counts(self) -> None:
        if (
            self.summary.evaluated_records + self.summary.skipped_records
            > self.summary.scanned_records
        ):
            raise ValueError("DDoS scanned record count is inconsistent")
        if self.summary.finding_count != len(self.findings) + self.omitted_finding_count:
            raise ValueError("DDoS finding counters are inconsistent")
        if self.summary.displayed_finding_count != len(self.findings):
            raise ValueError("DDoS displayed finding count is inconsistent")

    def _check_coverage(self) -> None:
        lower_bound_codes = {
            "INPUT_RECORD_LIMIT_REACHED",
            "TARGET_LIMIT_REACHED",
            "BUCKET_LIMIT_REACHED",
            "FINDING_LIMIT_REACHED",
            "PARSER_SKIPPED_PACKETS",
            "SENSOR_DROPS_REPORTED",
            "PARTIAL_CAPTURE",
        }
        coverage_codes = lower_bound_codes | {
            "SENSOR_CLOCK_SKEW",
            "SENSOR_CAPTURE_QUALITY_UNAVAILABLE",
            "DUPLICATE_CAPTURE_NOT_EXCLUDED",
        }
        expected_lower_bound = bool(lower_bound_codes & set(self.warnings)) or (
            self.summary.skipped_records > 0 or self.summary.incomplete_records > 0
        )
        if self.summary.counts_are_lower_bounds != expected_lower_bound:
            raise ValueError("DDoS lower-bound coverage flag is inconsistent")
        expected_coverage = (
            self.summary.evaluated_records > 0
            and self.summary.skipped_records == 0
            and self.summary.incomplete_records == 0
            and not coverage_codes & set(self.warnings)
        )
        if self.summary.coverage_complete != expected_coverage:
            raise ValueError("DDoS complete coverage flag is inconsistent")
        if self.summary.truncated != (
            self.omitted_finding_count > 0 or self.summary.counts_are_lower_bounds
        ):
            raise ValueError("DDoS truncation flag is inconsistent")

    def _check_primary_finding(self) -> None:
        ids = {item.id for item in self.findings}
        if len(ids) != len(self.findings):
            raise ValueError("DDoS finding IDs must be unique")
        if self.primary_finding_id is not None and self.primary_finding_id not in ids:
            raise ValueError("DDoS primary finding is not retained")
        if bool(self.findings) != bool(self.primary_finding_id):
            raise ValueError("DDoS primary finding presence is inconsistent")
        primary = next((item for item in self.findings if item.id == self.primary_finding_id), None)
        if (primary.attack_type if primary else None) != self.summary.primary_attack_type or (
            primary.objective if primary else None
        ) != self.summary.primary_objective:
            raise ValueError("DDoS primary summary is inconsistent")

    def _check_summary_totals(self) -> None:
        base_findings = [item for item in self.findings if item.attack_type != "MULTI_VECTOR"]
        base_targets = {
            (item.attack_role, item.target.ip, item.target.port, item.protocol)
            for item in base_findings
        }
        if len(base_targets) > self.summary.target_count:
            raise ValueError("DDoS finding targets exceed the report summary")
        if (
            sum(item.metrics.packet_count or 0 for item in base_findings)
            > self.summary.packet_count
        ):
            raise ValueError("DDoS finding packet totals exceed the report summary")
        if sum(item.metrics.byte_count or 0 for item in base_findings) > self.summary.byte_count:
            raise ValueError("DDoS finding byte totals exceed the report summary")

    def _check_time_bounds(self) -> None:
        if self.findings and (
            self.summary.first_seen is None
            or self.summary.last_seen is None
            or any(
                item.first_seen < self.summary.first_seen or item.last_seen > self.summary.last_seen
                for item in self.findings
            )
        ):
            raise ValueError("DDoS finding times exceed the report summary")

    def _check_verdict(self, has_likely: bool, evidence_limited: bool) -> None:
        if has_likely and evidence_limited:
            raise ValueError("likely DDoS findings require complete sufficient evidence")
        if self.findings:
            expected_verdict = "attack_likely" if has_likely else "suspicious_traffic"
        elif (
            self.summary.coverage_complete
            and "SAMPLE_WINDOW_SHORT" not in self.warnings
            and "DOS_LIKE_TRAFFIC" not in self.warnings
        ):
            expected_verdict = "no_clear_attack"
        else:
            expected_verdict = "insufficient_evidence"
        if self.verdict != expected_verdict:
            raise ValueError("DDoS report verdict is inconsistent")

    def _check_finding_confidences(self, evidence_limited: bool) -> None:
        for finding in self.findings:
            sample_limited = finding.attack_type != "MULTI_VECTOR" and (
                (finding.metrics.record_count or 0) < 100
                or (finding.metrics.duration_seconds or 0) < 10
            )
            if finding.likelihood == "LIKELY" and sample_limited:
                raise ValueError("likely DDoS finding has insufficient target-local evidence")
            if evidence_limited or sample_limited:
                expected = "low"
            elif finding.likelihood == "LIKELY":
                expected = "high"
            elif finding.attack_type == "MULTI_VECTOR":
                expected = finding.confidence
            else:
                expected = "medium"
            if finding.confidence != expected or (
                finding.attack_type == "MULTI_VECTOR" and expected not in {"low", "medium", "high"}
            ):
                raise ValueError("DDoS finding confidence is inconsistent")

    def _check_report_confidence(self) -> None:
        expected_confidence = {
            "attack_likely": "high",
            "no_clear_attack": "low",
            "insufficient_evidence": "unknown",
        }.get(self.verdict)
        if self.verdict == "suspicious_traffic":
            expected_confidence = (
                "low"
                if not self.summary.coverage_complete
                or all(finding.confidence == "low" for finding in self.findings)
                else "medium"
            )
        if self.confidence != expected_confidence:
            raise ValueError("DDoS report confidence is inconsistent")

    def _check_recommendations(self) -> None:
        expected_codes = {
            code for finding in self.findings for code in finding.recommendation_codes
        }
        actual_codes = [item.code for item in self.recommendations]
        if expected_codes != set(actual_codes) or len(actual_codes) != len(set(actual_codes)):
            raise ValueError("DDoS recommendation relationships are inconsistent")
        if [item.priority for item in self.recommendations] != list(
            range(1, len(self.recommendations) + 1)
        ):
            raise ValueError("DDoS recommendation priorities must be contiguous")

    def _check_warnings_and_limitations(self) -> None:
        if not set(self.warnings) <= _DDOS_WARNING_CODES:
            raise ValueError("DDoS report contains an unknown warning code")
        if len(self.warnings) != len(set(self.warnings)):
            raise ValueError("DDoS report warnings must not contain duplicates")
        if set(self.limitations) != _DDOS_LIMITATION_CODES or len(self.limitations) != len(
            _DDOS_LIMITATION_CODES
        ):
            raise ValueError("DDoS report must preserve all mandatory limitations")

    @classmethod
    def _finite(cls, value: object) -> None:
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("DDoS report contains a non-finite number")
        if isinstance(value, dict):
            for child in value.values():
                cls._finite(child)
        elif isinstance(value, list | tuple):
            for child in value:
                cls._finite(child)


class TCPSYNOnlyObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    offset_us: int = Field(ge=0, le=31_536_000_000_000)
    sequence: int = Field(ge=0, le=2**32 - 1)


class ICMPQuotedFlow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_ip: str = Field(min_length=1, max_length=45)
    destination_ip: str = Field(min_length=1, max_length=45)
    source_port: int = Field(ge=0, le=65535, strict=True)
    destination_port: int = Field(ge=0, le=65535, strict=True)
    protocol: Literal["TCP", "UDP"]


_FLOW_TIMESTAMP = TypeAdapter(datetime)


class FlowRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    c2_observation: (
        Annotated[str, Field(strict=True, max_length=MAX_LENGTH)] | SkipJsonSchema[None]
    ) = None

    @model_validator(mode="before")
    @classmethod
    def check_observation(cls, value: Any) -> Any:
        if isinstance(value, Mapping) and "c2_observation" in value:
            record_observation(value)
        return value

    # Both raw observation checks (row and job preflight) materialize Python
    # inputs. Restore only the wire forms that strict JSON accepts but strict
    # Python rejects, leaving element validation to the declared field types.
    @field_validator("timestamp", mode="before")
    @classmethod
    def json_timestamp(cls, value: object, info: ValidationInfo) -> object:
        if info.mode == "json" and isinstance(value, str):
            try:
                return _FLOW_TIMESTAMP.validate_strings(value, strict=True)
            except ValidationError:
                # Let the caller's strictness decide on lax forms such as a date alone.
                return value
        return value

    @field_validator("packet_sizes", mode="before")
    @classmethod
    def json_packet_sizes(cls, value: object, info: ValidationInfo) -> object:
        return tuple(value) if info.mode == "json" and isinstance(value, list) else value

    @model_serializer(mode="wrap")
    def omit_unobserved(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        # Old custody commitments include defaulted fields. Never add a synthetic null.
        result: dict[str, Any] = handler(self)
        if self.c2_observation is None:
            result.pop("c2_observation", None)
        return result

    ddos_packet_evidence: dict[str, Any] | None = None
    sensor_id: str
    timestamp: datetime
    source_ip: str
    destination_ip: str
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str
    direction: Direction
    packet_count: int = Field(default=1, ge=1)
    total_bytes: int = Field(default=0, ge=0)
    duration_seconds: float = Field(default=0, ge=0, le=31_536_000, allow_inf_nan=False)
    tcp_flags: dict[str, int | float] | None = Field(default=None)

    @field_validator("tcp_flags", mode="before")
    @classmethod
    def validate_tcp_flags(cls, value: object) -> dict[str, int | float] | None:
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ValueError("tcp_flags must be an object or null")
        normalized: dict[str, int | float] = {}
        for key, val in value.items():
            name = str(key).strip().lower()
            if not name or len(name) > 64:
                raise ValueError("TCP flag name must contain 1 to 64 characters")
            if name in normalized:
                raise ValueError(f"duplicate TCP flag: {name}")
            if not isinstance(val, int | float) or isinstance(val, bool):
                raise ValueError(f"tcp_flags[{key}] must be numeric")
            count: int | float = val
            if isinstance(val, float):
                if not math.isfinite(val):
                    raise ValueError(f"tcp_flags[{key}] must be finite")
                if val < 0:
                    raise ValueError(f"tcp_flags[{key}] must be non-negative")
                if val > 2**64 - 1:
                    raise ValueError(f"tcp_flags[{key}] exceeds uint64")
                if name not in {"rst_ratio", "syn_ack_ratio"}:
                    if not val.is_integer():
                        raise ValueError(f"tcp_flags[{key}] must be an integer count")
                    count = int(val)

            if count < 0:
                raise ValueError(f"tcp_flags[{key}] must be non-negative")
            if count > 2**64 - 1:
                raise ValueError(f"tcp_flags[{key}] exceeds uint64")
            normalized[name] = count
        return normalized

    payload_hash: str | None = None
    last_payload_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    payload_prefix_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    payload_sample_hex: str | None = Field(
        default=None, max_length=512, pattern=r"^(?:[0-9a-fA-F]{2})+$"
    )
    payload_length: int | None = Field(default=None, ge=0)
    payload_entropy: float | None = Field(default=None, ge=0, le=8)
    payload_printable_ratio: float | None = Field(default=None, ge=0, le=1)
    payload_simhash: str | None = Field(default=None, pattern=r"^[0-9a-f]{16}$")
    payload_feature_version: str | None = Field(default=None, pattern=r"^[0-9]{1,8}$")
    tls_fingerprint: str | None = None
    certificate_fingerprint: str | None = None
    domain: str | None = None
    packet_sizes: tuple[int, ...] = Field(default=(), max_length=32)
    average_packet_size: float | None = Field(default=None, ge=0, le=65535, allow_inf_nan=False)
    hop_limit_min: int | None = Field(default=None, ge=0, le=255, strict=True)
    hop_limit_max: int | None = Field(default=None, ge=0, le=255, strict=True)
    hop_limit_mode: int | None = Field(default=None, ge=0, le=255, strict=True)
    hop_limit_distinct_count: int = Field(default=0, ge=0, le=256, strict=True)
    ip_id_observed_count: int = Field(default=0, ge=0, le=2**64 - 1, strict=True)
    ip_id_zero_count: int = Field(default=0, ge=0, le=2**64 - 1, strict=True)
    ip_id_distinct_count: int = Field(default=0, ge=0, le=64, strict=True)
    ip_id_values_truncated: bool = False
    ip_id_monotonic_transitions: int = Field(default=0, ge=0, le=2**64 - 1, strict=True)
    ip_id_transition_count: int = Field(default=0, ge=0, le=2**64 - 1, strict=True)
    tcp_flags_observed: bool = False
    tcp_syn_count: int = Field(default=0, ge=0)
    tcp_ack_count: int = Field(default=0, ge=0)
    tcp_rst_count: int = Field(default=0, ge=0)
    tcp_syn_only_count: int = Field(default=0, ge=0)
    tcp_syn_ack_count: int = Field(default=0, ge=0)
    tcp_ack_only_count: int = Field(default=0, ge=0)
    tcp_syn_only_observations: list[TCPSYNOnlyObservation] | None = Field(
        default=None, max_length=16
    )
    tcp_syn_only_observations_truncated: bool = False
    bidirectional: bool = False
    tcp_sequence: int | None = Field(default=None, ge=0, le=2**32 - 1)
    tcp_acknowledgment: int | None = Field(default=None, ge=0, le=2**32 - 1)
    tcp_window: int | None = Field(default=None, ge=0, le=65535)
    transport_payload_length: int | None = Field(default=None, ge=0)
    transport_payload_packet_count: int | None = Field(default=None, ge=0, strict=True)
    ip_ttl: int | None = Field(default=None, ge=0, le=255)
    capture_interface_id: int | None = Field(default=None, ge=0)
    packet_evidence_complete: bool = False
    icmp_type: int | None = Field(default=None, ge=0, le=255, strict=True)
    icmp_code: int | None = Field(default=None, ge=0, le=255, strict=True)
    icmp_error: bool = Field(default=False, strict=True)
    icmp_quoted_flow: ICMPQuotedFlow | None = None

    raw_packet_hex: str | None = Field(default=None, pattern=r"^(?:[0-9a-fA-F]{2})+$")

    @model_validator(mode="after")
    def valid_tcp_flag_metadata(self) -> FlowRecord:
        from c2hunter_analysis.ddos_packets import packet_interval_us, validate_packet_evidence

        validate_packet_evidence(
            self.ddos_packet_evidence,
            self.packet_count,
            *packet_interval_us(self.timestamp, self.duration_seconds),
            self.protocol.upper(),
            self.source_port,
            self.destination_port,
        )
        counters = (
            self.tcp_syn_count,
            self.tcp_ack_count,
            self.tcp_rst_count,
            self.tcp_syn_only_count,
            self.tcp_syn_ack_count,
            self.tcp_ack_only_count,
        )
        if not self.tcp_flags_observed and any(counters):
            raise ValueError("TCP flag counters require tcp_flags_observed")
        if self.tcp_flags_observed and self.protocol.upper() != "TCP":
            raise ValueError("tcp_flags_observed is valid only for TCP records")
        if any(counter > self.packet_count for counter in counters):
            raise ValueError("TCP flag counter exceeds packet_count")
        if (
            self.transport_payload_packet_count is not None
            and self.transport_payload_packet_count > self.packet_count
        ):
            raise ValueError("transport payload packet count exceeds packet_count")
        if self.tcp_syn_only_count + self.tcp_syn_ack_count > self.tcp_syn_count:
            raise ValueError("TCP SYN combination counters exceed tcp_syn_count")
        if self.tcp_syn_ack_count + self.tcp_ack_only_count > self.tcp_ack_count:
            raise ValueError("TCP ACK combination counters exceed tcp_ack_count")
        if (
            self.tcp_syn_only_count
            + self.tcp_syn_ack_count
            + self.tcp_ack_only_count
            + self.tcp_rst_count
            > self.packet_count
        ):
            raise ValueError("mutually exclusive TCP shape counters exceed packet_count")
        if self.tcp_syn_only_observations is not None:
            if not self.tcp_flags_observed or self.protocol.upper() != "TCP":
                raise ValueError("TCP SYN observations require observed TCP metadata")
            offsets = [observation.offset_us for observation in self.tcp_syn_only_observations]
            if offsets != sorted(set(offsets)):
                raise ValueError("TCP SYN observation offsets must be unique and increasing")
            if offsets and offsets[-1] > round(self.duration_seconds * 1_000_000):
                raise ValueError("TCP SYN observation offset exceeds flow duration")
            if (
                not self.tcp_syn_only_observations_truncated
                and len(self.tcp_syn_only_observations) != self.tcp_syn_only_count
            ):
                raise ValueError("complete TCP SYN observations must match SYN-only count")
        elif self.tcp_syn_only_observations_truncated:
            raise ValueError("truncated TCP SYN observations require an observation array")
        hop_limits = (self.hop_limit_min, self.hop_limit_max, self.hop_limit_mode)
        if any(value is not None for value in hop_limits):
            if any(value is None for value in hop_limits) or self.hop_limit_distinct_count < 1:
                raise ValueError("hop limit statistics must be complete")
            minimum, maximum, mode = self.hop_limit_min, self.hop_limit_max, self.hop_limit_mode
            if minimum is None or maximum is None or mode is None:
                raise ValueError("hop limit statistics must be complete")
            if not minimum <= mode <= maximum:
                raise ValueError("hop limit mode must be within the observed range")
        elif self.hop_limit_distinct_count:
            raise ValueError("hop limit distinct count requires observed statistics")
        if self.hop_limit_distinct_count > self.packet_count:
            raise ValueError("hop limit distinct count exceeds packet count")
        if self.ip_id_observed_count > self.packet_count:
            raise ValueError("IP ID observed count exceeds packet count")
        if self.ip_id_zero_count > self.ip_id_observed_count:
            raise ValueError("IP ID zero count exceeds observed count")
        if self.ip_id_distinct_count > self.ip_id_observed_count:
            raise ValueError("IP ID distinct count exceeds observed count")
        if self.ip_id_monotonic_transitions > self.ip_id_transition_count:
            raise ValueError("IP ID monotonic transitions exceed transition count")
        if self.ip_id_transition_count > max(0, self.ip_id_observed_count - 1):
            raise ValueError("IP ID transitions exceed observed count")
        return self


class FlowBatchCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    batch_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,200}$")
    records: list[FlowRecord] = Field(min_length=1, max_length=100000)

    @model_validator(mode="after")
    def sensor_ids_match(self) -> FlowBatchCreate:
        if len({record.sensor_id for record in self.records}) != 1:
            raise ValueError("all records in a batch must belong to one sensor")
        return self


class DDoSNormalReference(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    job_id: str = Field(min_length=1, max_length=200)
    dataset_id: str = Field(min_length=1, max_length=200)


def validate_service_endpoints(records: object) -> None:
    """Admit both roles without changing the literals used for custody and replay."""
    if not isinstance(records, list | tuple):
        raise ValueError("service-v1 requires flow records")
    addresses = ServiceAddressPool()
    for row in records:
        fields = vars(row) if isinstance(row, FlowRecord) else row
        if not isinstance(fields, Mapping):
            raise ValueError("service-v1 requires flow records")
        addresses.admit(fields.get("source_ip"))
        addresses.admit(fields.get("destination_ip"))


class AnalysisJobCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)
    idempotency_key: str = Field(min_length=1, max_length=200)
    sensor_ids: list[str] = Field(min_length=1)
    sensor_group_id: str | None = None
    mode: str = Field(pattern=r"^(LIVE|HISTORICAL|REANALYSIS|PCAP_UPLOAD)$")
    start_time: datetime
    end_time: datetime
    capture: CaptureParameters
    analysis: AnalysisParameters
    internal_networks: list[str] = Field(min_length=1, max_length=256)
    flow_records: list[FlowRecord] = Field(default_factory=list)
    ddos_normal_reference: DDoSNormalReference | None = None

    @field_validator("flow_records", mode="before")
    @classmethod
    def preflight_observations(cls, records: Any) -> Any:
        # PCAP and reanalysis also enter this model. Check the dataset before
        # Pydantic materializes per-row models or accumulates per-row errors.
        if isinstance(records, list | tuple):
            budget = ObservationBudget()
            for row in records:
                if isinstance(row, FlowRecord):
                    if row.c2_observation is not None:
                        budget.admit(vars(row))
                elif isinstance(row, Mapping) and "c2_observation" in row:
                    budget.admit(row)
        return records

    @field_validator("internal_networks")
    @classmethod
    def bounded_internal_networks(cls, values: list[str]) -> list[str]:
        if any(len(value) > 64 for value in values):
            raise ValueError("internal network is too long")
        normalized = [str(ip_network(value, strict=False)) for value in values]
        if len(normalized) != len(set(normalized)):
            raise ValueError("internal networks must be unique")
        return normalized

    @field_validator("flow_records", mode="before")
    @classmethod
    def preflight_endpoints(cls, records: Any, info: ValidationInfo) -> Any:
        # Reject before hydrating a whole array or coercing stored bytes to text.
        analysis = info.data.get("analysis")
        if (
            isinstance(analysis, AnalysisParameters)
            and analysis.c2_policy_version == "service-v1"
            and isinstance(records, list | tuple)
        ):
            validate_service_endpoints(records)
        return records

    @model_validator(mode="after")
    def service_flow_endpoints(self) -> AnalysisJobCreate:
        # Reused models and one-shot iterables need the same final check.
        if self.analysis.c2_policy_version == "service-v1":
            validate_service_endpoints(self.flow_records)
        return self

    @model_validator(mode="after")
    def valid_range(self) -> AnalysisJobCreate:
        if (
            "ddos_normal_reference" in self.model_fields_set
            and self.analysis.module != "ddos_attack"
        ):
            raise ValueError("normal references are DDoS-only")
        if self.end_time <= self.start_time:
            raise ValueError("end_time must be after start_time")
        if len(self.sensor_ids) != len(set(self.sensor_ids)):
            raise ValueError("sensor_ids must be unique")
        return self


class PcapAnalysisJobCreate(BaseModel):
    """Metadata accepted before an offline capture is transferred."""

    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)
    filename: str = Field(min_length=1, max_length=255)
    description: str = Field(default="", max_length=5000)
    idempotency_key: str = Field(min_length=1, max_length=200)
    analysis_module: Literal["c2", "network_anomaly", "ddos_attack"] = "c2"
    internal_networks: list[str] = Field(min_length=1, max_length=256)
    analysis: AnalysisParameters = Field(default_factory=AnalysisParameters)
    ddos_normal_reference: DDoSNormalReference | None = None

    @field_validator("name", "filename")
    @classmethod
    def nonblank_text(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("value must not be blank")
        return normalized

    @field_validator("filename")
    @classmethod
    def safe_filename(cls, value: str) -> str:
        normalized = value.replace("\\", "/").rsplit("/", 1)[-1]
        if normalized != value or not normalized:
            raise ValueError("filename must be a basename")
        return normalized

    @field_validator("internal_networks")
    @classmethod
    def normalized_internal_networks(cls, values: list[str]) -> list[str]:
        if any(len(value) > 64 for value in values):
            raise ValueError("internal network is too long")
        normalized = [str(ip_network(value, strict=False)) for value in values]
        if len(normalized) != len(set(normalized)):
            raise ValueError("internal networks must be unique")
        return normalized

    @model_validator(mode="after")
    def matching_analysis_module(self) -> PcapAnalysisJobCreate:
        if (
            "ddos_normal_reference" in self.model_fields_set
            and self.analysis_module != "ddos_attack"
        ):
            raise ValueError("normal references are DDoS-only")
        if self.analysis.module != self.analysis_module:
            raise ValueError("analysis module does not match analysis parameters")
        return self


class AnalysisJobUpdate(BaseModel):
    """Mutable analyst metadata; captured data and detector parameters stay immutable."""

    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=5000)

    @field_validator("name")
    @classmethod
    def nonblank_name(cls, value: str | None) -> str | None:
        if value is None:
            raise ValueError("name must not be null")
        normalized = value.strip()
        if not normalized:
            raise ValueError("name must not be blank")
        return normalized

    @model_validator(mode="after")
    def contains_change(self) -> AnalysisJobUpdate:
        if not self.model_fields_set:
            raise ValueError("at least one mutable field is required")
        return self


class DevLoginRequest(BaseModel):
    """Input for the opt-in development-only token helper."""

    model_config = ConfigDict(extra="forbid")
    username: str = Field(pattern=r"^[A-Za-z0-9_.@-]{1,128}$")


class CancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(default="operator requested", min_length=1, max_length=1000)


def reanalysis_token_within_limit(value: str, maximum: int) -> bool:
    """Match the Web consumer's UTF-16 token bounds, including normalized expansion."""
    return (
        0 < len(value.encode("utf-16-le", errors="surrogatepass")) <= maximum * 2
        and value.strip() == value
    )


class ReanalysisFlowFilter(BaseModel):
    """Strict, bounded admission for the existing flow-review group semantics."""

    model_config = ConfigDict(extra="forbid")
    candidate_ip: str | None = Field(default=None, min_length=1, max_length=128, strict=True)
    protocol: str | None = Field(default=None, min_length=1, max_length=32, strict=True)
    port: int | None = Field(default=None, ge=0, le=65535, strict=True)
    source_port: int | None = Field(default=None, ge=0, le=65535, strict=True)
    destination_port: int | None = Field(default=None, ge=0, le=65535, strict=True)
    direction: Direction | None = None
    has_payload: bool | None = Field(default=None, strict=True)

    @model_validator(mode="after")
    def normalize_and_require_condition(self) -> ReanalysisFlowFilter:
        if self.candidate_ip is not None:
            self.candidate_ip = str(ip_network(self.candidate_ip, strict=False))
            if not reanalysis_token_within_limit(self.candidate_ip, 128):
                raise ValueError("normalized endpoint must fit 128 UTF-16 units")
        if self.protocol is not None:
            self.protocol = self.protocol.strip().upper() or None
            if self.protocol is not None and not reanalysis_token_within_limit(self.protocol, 32):
                raise ValueError("normalized protocol must fit 32 UTF-16 units")
        if not self.model_dump(exclude_none=True):
            raise ValueError("flow filter must contain an active condition")
        return self


class ReanalysisTrafficSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    include_filters: list[ReanalysisFlowFilter] = Field(default_factory=list, max_length=20)
    exclude_filters: list[ReanalysisFlowFilter] = Field(default_factory=list, max_length=20)

    @model_validator(mode="before")
    @classmethod
    def bound_raw_groups(cls, value: Any) -> Any:
        # Check BOTH raw lists before hydrating even the first group.
        if isinstance(value, dict):
            for name in ("include_filters", "exclude_filters"):
                if name in value and (not isinstance(value[name], list) or len(value[name]) > 20):
                    raise ValueError("traffic selection requires lists of at most 20 groups")
        return value


class ReanalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    refresh_live_delivery: bool = Field(default=False, strict=True)
    c2_policy_version: Literal["legacy", "service-v1"] | SkipJsonSchema[None] = Field(
        default_factory=lambda: None
    )
    command_correlation_window_seconds: (
        Annotated[int, Field(strict=True, ge=1, le=30)] | SkipJsonSchema[None]
    ) = Field(default_factory=lambda: None)

    @field_validator("c2_policy_version", "command_correlation_window_seconds")
    @classmethod
    def nonnull_policy_override(cls, value: str | int | None) -> str | int:
        if value is None:
            raise ValueError("omit policy overrides to inherit")
        return value

    # Omission inherits; explicit null clears the selected endpoint scope.
    target_ip: str | None = Field(default=None, min_length=1, max_length=45, strict=True)

    @field_validator("target_ip", mode="before")
    @classmethod
    def exact_target_ip(cls, value: object) -> str | None:
        return normalize_target_ip(value)

    # Optional, but not nullable. The unvalidated internal default denotes inheritance.
    traffic_selection: ReanalysisTrafficSelection | SkipJsonSchema[None] = Field(
        default_factory=lambda: None
    )
    ddos_normal_reference: DDoSNormalReference | None = None
    idempotency_key: str = Field(min_length=1, max_length=200)
    minimum_candidate_score: int | None = Field(default=None, ge=0, le=100)
    max_candidates: int | None = Field(default=None, ge=1, le=10000, strict=True)
    minimum_distinct_clients: int | None = Field(default=None, ge=2)
    # None is the internal omission sentinel, not an admitted JSON value/default.
    single_host_detection_enabled: Annotated[bool | None, WithJsonSchema({"type": "boolean"})] = (
        Field(default_factory=lambda: None, strict=True)
    )
    detector_weights: dict[str, float] | None = None
    ddos_min_source_count: int | None = Field(default=None, ge=2, le=100000, strict=True)
    ddos_min_packet_count: int | None = Field(default=None, ge=1, le=2**63 - 1, strict=True)
    ddos_min_packets_per_second: int | None = Field(default=None, ge=1, le=10_000_000, strict=True)
    ddos_min_bits_per_second: int | None = Field(default=None, ge=1, le=10**13, strict=True)
    ddos_bucket_seconds: int | None = Field(default=None, ge=1, le=60, strict=True)
    ddos_min_duration_seconds: int | None = Field(default=None, ge=1, le=3600, strict=True)
    ddos_baseline_min_buckets: int | None = Field(default=None, ge=5, le=3600, strict=True)
    ddos_baseline_ratio: float | None = Field(
        default=None, ge=1, le=1000, allow_inf_nan=False, strict=True
    )
    ddos_mad_z_threshold: float | None = Field(
        default=None, ge=2, le=100, allow_inf_nan=False, strict=True
    )
    ddos_protocol_share_threshold: float | None = Field(
        default=None, ge=0.5, le=1, allow_inf_nan=False, strict=True
    )
    ddos_tcp_flag_share_threshold: float | None = Field(
        default=None, ge=0.5, le=1, allow_inf_nan=False, strict=True
    )
    ddos_response_ratio_max: float | None = Field(
        default=None, ge=0, le=1, allow_inf_nan=False, strict=True
    )
    ddos_reflection_port_share_threshold: float | None = Field(
        default=None, ge=0.5, le=1, allow_inf_nan=False, strict=True
    )
    ddos_reflection_min_average_packet_bytes: int | None = Field(
        default=None, ge=1, le=65535, strict=True
    )
    ddos_overlap_window_seconds: int | None = Field(default=None, ge=1, le=300, strict=True)

    @field_validator("single_host_detection_enabled")
    @classmethod
    def nonnull_single_host_detection(cls, value: bool | None) -> bool:
        # The omitted default means inherit; an explicitly supplied null is not a boolean.
        if value is None:
            raise ValueError("single_host_detection_enabled must not be null")
        return value

    @field_validator("traffic_selection")
    @classmethod
    def nonnull_traffic_selection(
        cls, value: ReanalysisTrafficSelection | None
    ) -> ReanalysisTrafficSelection:
        if value is None:
            raise ValueError("traffic_selection must not be null")
        return value

    @field_validator("detector_weights", mode="before")
    @classmethod
    def validate_detector_weights(cls, value: object) -> dict[str, float] | None:
        if value is None:
            return None
        return AnalysisParameters.normalize_detector_weights(value)


class DetectorWeightPresetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    detector_weights: dict[str, float]
    set_as_default: bool = False

    @field_validator("detector_weights", mode="before")
    @classmethod
    def validate_detector_weights(cls, value: object) -> dict[str, float]:
        return AnalysisParameters.normalize_detector_weights(value)


class DetectorWeightPresetUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    detector_weights: dict[str, float] | None = None
    set_as_default: bool | None = None

    @field_validator("detector_weights", mode="before")
    @classmethod
    def validate_detector_weights(cls, value: object) -> dict[str, float] | None:
        if value is None:
            return None
        return AnalysisParameters.normalize_detector_weights(value)

    @model_validator(mode="after")
    def rejects_null_resource_fields(self) -> DetectorWeightPresetUpdate:
        resource_fields = {"name", "description", "detector_weights"}
        if not self.model_fields_set or (
            not self.model_fields_set & resource_fields and self.set_as_default is not True
        ):
            raise ValueError("at least one preset change is required")
        if any(getattr(self, field) is None for field in self.model_fields_set & resource_fields):
            raise ValueError("preset resource fields must not be null")
        return self


class FlowLabelCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    flow_id: str = Field(pattern=r"^[0-9a-f]{24}$")
    verdict: str = Field(pattern=r"^(C2|BENIGN|UNKNOWN)$")
    development_review: Literal["OFF", "LABEL", "LABEL_AND_SIGNATURE"] = "OFF"
    confidence: str = Field(pattern=r"^(CONFIRMED|HIGH|MEDIUM)$")
    note: str = Field(min_length=1, max_length=5000)
    create_signature: bool = False
    signature_name: str | None = Field(default=None, min_length=1, max_length=200)
    signature_description: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def validate_development_approval(self) -> FlowLabelCreate:
        if not self.note.strip():
            raise ValueError("include the evidence for this review")
        if self.development_review != "OFF":
            if self.confidence != "CONFIRMED" or self.verdict == "UNKNOWN":
                raise ValueError("development samples need a confirmed human decision")
            if self.create_signature:
                raise ValueError("development samples never activate a signature")
            if self.development_review == "LABEL_AND_SIGNATURE" and self.verdict != "C2":
                raise ValueError("only confirmed C2 evidence can include a signature")
        return self

    @model_validator(mode="after")
    def signature_requires_c2_verdict(self) -> FlowLabelCreate:
        if self.create_signature and self.verdict != "C2":
            raise ValueError("only a C2 label can create a payload signature")
        return self


_SignatureWeight = (
    Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)] | SkipJsonSchema[None]
)


class PayloadSignatureUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    enabled: bool | None = None
    length_tolerance_ratio: float | None = Field(default=None, ge=0, le=1)
    entropy_tolerance: float | None = Field(default=None, ge=0, le=4)
    simhash_max_distance: int | None = Field(default=None, ge=0, le=32)

    exact_match_weight: _SignatureWeight = Field(default_factory=lambda: None)
    payload_only_weight: _SignatureWeight = Field(default_factory=lambda: None)
    simhash_weight: _SignatureWeight = Field(default_factory=lambda: None)
    prefix_only_weight: _SignatureWeight = Field(default_factory=lambda: None)

    @model_validator(mode="after")
    def contains_update(self) -> PayloadSignatureUpdate:
        if not self.model_fields_set:
            raise ValueError("at least one signature field is required")
        if any(getattr(self, field) is None for field in self.model_fields_set):
            raise ValueError("signature fields must not be null")
        return self


class AllowlistCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: str = Field(
        pattern=r"^(IP|CIDR|DOMAIN_SUFFIX|TLS_FINGERPRINT|CERT_FINGERPRINT|TRUSTED_DNS|TRUSTED_NTP)$"
    )
    value: str = Field(min_length=1, max_length=500)
    description: str = Field(min_length=1, max_length=1000)
    expires_at: datetime | None = None
    enabled: bool = True

    @field_validator("expires_at", mode="before")
    @classmethod
    def expiration_is_iso_string(cls, value: object) -> object:
        if value is not None and not isinstance(value, str):
            raise ValueError("expires_at must be an ISO 8601 string")
        if isinstance(value, str) and "T" not in value.upper():
            raise ValueError("expires_at must be an ISO 8601 datetime string")
        return value

    @field_validator("value", mode="before")
    @classmethod
    def validate_domain_suffix(cls, value: object, info: ValidationInfo) -> object:
        from c2hunter_analysis.domain_suffix import valid_domain_suffix

        if info.data.get("type") == "DOMAIN_SUFFIX" and not valid_domain_suffix(value):
            raise ValueError("invalid domain suffix")
        return value

    @model_validator(mode="after")
    def normalize(self) -> AllowlistCreate:
        if self.type in {"IP", "TRUSTED_DNS", "TRUSTED_NTP"}:
            self.value = str(ip_address(self.value))
        elif self.type == "CIDR":
            self.value = str(ip_network(self.value, strict=False))
        elif self.type != "DOMAIN_SUFFIX":
            self.value = self.value.lower().strip()
        if self.expires_at is not None:
            if self.expires_at.utcoffset() is None:
                raise ValueError("expires_at must include a timezone offset or Z")
            self.expires_at = self.expires_at.astimezone(UTC)
            if self.expires_at <= datetime.now(UTC):
                raise ValueError("expires_at must be in the future")
        return self


class PcapFlowFilter(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate_ip: str | None = None
    protocol: str | None = Field(default=None, max_length=32)
    port: int | None = Field(default=None, ge=0, le=65535)
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    direction: Direction | None = None
    has_payload: bool | None = None

    @model_validator(mode="after")
    def normalize_and_require_condition(self) -> PcapFlowFilter:
        if self.candidate_ip:
            self.candidate_ip = str(ip_network(self.candidate_ip, strict=False))
        if self.protocol:
            self.protocol = self.protocol.strip().upper() or None
        if all(value is None for value in self.model_dump().values()):
            raise ValueError("flow filter must contain an active condition")
        return self


class PcapExportCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    job_id: str
    candidate_id: str | None = None
    internal_host_ip: str | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = None
    direction: Direction | None = None
    sensor_id: str | None = None
    include_filters: list[PcapFlowFilter] = Field(default_factory=list, max_length=20)
    exclude_filters: list[PcapFlowFilter] = Field(default_factory=list, max_length=20)
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=128)

    @model_validator(mode="after")
    def valid_range(self) -> PcapExportCreate:
        if self.start_time and self.end_time and self.end_time < self.start_time:
            raise ValueError("end_time must not precede start_time")
        if self.internal_host_ip:
            self.internal_host_ip = str(ip_address(self.internal_host_ip))
        return self


class PcapExportSource(BaseModel):
    id: str
    sha256: str


class PcapExportProgress(BaseModel):
    phase: Literal[
        "QUEUED",
        "SNAPSHOT_VALIDATION",
        "SOURCE_FETCH",
        "SOURCE_SCAN",
        "FILTER",
        "SERIALIZE",
        "PUBLISH",
        "TERMINAL",
    ]
    percent: int = Field(ge=0, le=100)
    scanned_source_bytes: int = Field(ge=0)
    scanned_packet_count: int = Field(ge=0)
    matched_packet_count: int = Field(ge=0)
    exported_packet_count: int = Field(ge=0)


class PcapExportJobResponse(BaseModel):
    """Truthful state-conditional lifecycle response for sync and async exports."""

    model_config = ConfigDict(
        json_schema_extra={
            "allOf": [
                {
                    "if": {"properties": {"status": {"const": "COMPLETED"}}},
                    "then": {
                        "required": [
                            "download_url",
                            "matched_packet_count",
                            "exported_packet_count",
                            "omitted_packet_count",
                            "truncated",
                            "truncation_reasons",
                            "size_bytes",
                            "sha256",
                            "capture_format",
                            "filename",
                            "filter",
                            "source_capture_count",
                            "scanned_source_capture_count",
                            "omitted_source_capture_count",
                            "source_total_bytes",
                            "scanned_source_bytes",
                            "scanned_packet_count",
                            "output_byte_limit",
                            "source_scan_byte_limit",
                            "source_scan_packet_limit",
                            "source_manifest",
                        ]
                    },
                }
            ]
        }
    )

    id: str
    job_id: str
    candidate_id: str | None
    status: Literal["QUEUED", "RUNNING", "COMPLETED", "FAILED", "CANCELLED"]
    execution_mode: Literal["SYNC", "ASYNC"]
    progress: PcapExportProgress
    cancellation_requested: bool
    attempt: int = Field(ge=0)
    max_attempts: int = Field(ge=1)
    queued_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    next_attempt_at: datetime | None = None
    status_url: str
    download_url: str | None = None
    error_code: str | None = None
    error: str | None = None
    matched_packet_count: int | None = None
    exported_packet_count: int | None = None
    omitted_packet_count: int | None = None
    truncated: bool | None = None
    truncation_reasons: list[str] | None = None
    size_bytes: int | None = None
    sha256: str | None = None
    capture_format: Literal["PCAP", "PCAPNG"] | None = None
    filename: str | None = None
    filter: dict[str, Any] | None = None
    source_capture_count: int | None = None
    scanned_source_capture_count: int | None = None
    omitted_source_capture_count: int | None = None
    source_total_bytes: int | None = None

    scanned_source_bytes: int | None = None
    scanned_packet_count: int | None = None
    output_byte_limit: int | None = None
    source_scan_byte_limit: int | None = None
    source_scan_packet_limit: int | None = None
    source_manifest: list[PcapExportSource] | None = None

    @model_validator(mode="after")
    def artifact_state_is_truthful(self) -> PcapExportJobResponse:
        terminal_fields = (
            self.download_url,
            self.matched_packet_count,
            self.exported_packet_count,
            self.omitted_packet_count,
            self.truncated,
            self.truncation_reasons,
            self.size_bytes,
            self.sha256,
            self.capture_format,
            self.filename,
            self.filter,
            self.source_capture_count,
            self.scanned_source_capture_count,
            self.omitted_source_capture_count,
            self.source_total_bytes,
            self.scanned_source_bytes,
            self.scanned_packet_count,
            self.output_byte_limit,
            self.source_scan_byte_limit,
            self.source_scan_packet_limit,
            self.source_manifest,
        )
        if self.status in {"QUEUED", "RUNNING", "CANCELLED"} and any(
            value is not None for value in terminal_fields
        ):
            raise ValueError("active or cancelled exports cannot expose artifact metadata")
        if self.status == "COMPLETED" and any(value is None for value in terminal_fields):
            raise ValueError("completed exports require every terminal field")
        return self


class PcapExportCancel(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str | None = Field(default=None, min_length=1, max_length=500)


class PcapExportResponse(BaseModel):
    id: str
    job_id: str
    source_job_id: str
    candidate_id: str | None
    status: Literal["COMPLETED", "FAILED"]
    matched_packet_count: int
    exported_packet_count: int
    omitted_packet_count: int
    truncated: bool
    truncation_reasons: list[str]
    size_bytes: int
    sha256: str
    capture_format: Literal["PCAP", "PCAPNG"]
    filename: str
    filter: dict[str, Any]
    source_capture_count: int
    scanned_source_capture_count: int
    omitted_source_capture_count: int
    source_total_bytes: int
    scanned_source_bytes: int
    scanned_packet_count: int
    output_byte_limit: int
    source_scan_byte_limit: int
    source_scan_packet_limit: int
    source_manifest: list[PcapExportSource]
    created_at: datetime
    error_code: str | None
    error: str | None


class CandidateUpdate(BaseModel):
    """후보 수정을 위한 스키마. 분석 결과의 메타데이터 수정."""

    model_config = ConfigDict(extra="forbid")
    score_adjustment: int | None = Field(default=None, ge=-100, le=100)
    exclude_reason: str | None = Field(
        default=None, min_length=1, max_length=500, description="후비 후보에서 제외된 이유"
    )

    @field_validator("score_adjustment")
    @classmethod
    def non_null_if_set(cls, v: int | None) -> int | None:
        return v


class CandidateVerdictCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: str = Field(pattern=r"^(CONFIRMED_C2|FALSE_POSITIVE|UNDER_REVIEW)$")
    confidence: str = Field(pattern=r"^(CONFIRMED|HIGH|MEDIUM|LOW)$")
    note: str = Field(min_length=1, max_length=5000)


class CandidateActionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str = Field(pattern=r"^(IN_PROGRESS|COMPLETED)$")
    note: str = Field(min_length=1, max_length=5000)


class MispExportCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=100,
        pattern=r"^[A-Za-z0-9-]+$",
    )
    comment: str = Field(default="C2Hunter confirmed C2 candidate", min_length=1, max_length=1000)


class IntegrationSettingsUpdate(BaseModel):
    """WebUI에서 관리하는 비밀이 아닌 외부 연동 운영 정책."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=0)
    virustotal_enabled: bool
    abuseipdb_enabled: bool
    misp_enabled: bool
    misp_url: str = Field(default="", max_length=2048)
    misp_verify_tls: bool = True
    threat_intel_timeout_seconds: float = Field(gt=0, le=30)
    threat_intel_request_delay_seconds: float | None = Field(default=None, ge=0, le=60)
    abuseipdb_max_age_days: int = Field(ge=1, le=365)
    abuseipdb_positive_threshold: int = Field(ge=0, le=100)
    candidate_auto_enrichment_enabled: bool
    candidate_auto_enrichment_limit: int = Field(ge=0, le=200)
    candidate_auto_enrichment_workers: int = Field(ge=1, le=16)
    candidate_auto_enrichment_queue_capacity: int = Field(ge=1, le=2000)
    management_event_id: str = Field(default="", max_length=100, pattern=r"^(?:|[A-Za-z0-9-]+)$")
    management_auto_register: bool = False
    immediate_action_event_id: str = Field(
        default="", max_length=100, pattern=r"^(?:|[A-Za-z0-9-]+)$"
    )
    immediate_action_auto_register: bool = False
    immediate_action_min_positive_providers: int = Field(default=2, ge=2, le=3)

    @model_validator(mode="after")
    def validate_misp_automation(self) -> IntegrationSettingsUpdate:
        if (
            self.management_event_id
            and self.immediate_action_event_id
            and self.management_event_id == self.immediate_action_event_id
        ):
            raise ValueError("management and immediate-action MISP events must differ")
        if self.management_auto_register and not self.management_event_id:
            raise ValueError(
                "management_event_id is required when automatic registration is enabled"
            )
        if self.immediate_action_auto_register and not self.immediate_action_event_id:
            raise ValueError(
                "immediate_action_event_id is required when automatic registration is enabled"
            )
        return self


class CandidateBulkOperationCreate(BaseModel):
    """목록에서 선택한 Candidate에 적용할 제한된 일괄 판정 명령."""

    model_config = ConfigDict(extra="forbid")

    candidate_ids: list[str] = Field(min_length=1, max_length=200)
    command: str = Field(pattern=r"^(UNDER_REVIEW|CONFIRMED_C2|FALSE_POSITIVE)$")
    confidence: str = Field(default="MEDIUM", pattern=r"^(CONFIRMED|HIGH|MEDIUM|LOW)$")
    note: str = Field(min_length=1, max_length=5000)

    @field_validator("candidate_ids")
    @classmethod
    def unique_candidate_ids(cls, value: list[str]) -> list[str]:
        if any(not candidate_id or len(candidate_id) > 200 for candidate_id in value):
            raise ValueError("candidate IDs must be between 1 and 200 characters")
        if len(set(value)) != len(value):
            raise ValueError("candidate IDs must be unique")
        return value


class CandidateResponse(BaseModel):
    """후보 단일 조회 응답 스키마."""

    id: str
    job_id: str
    candidate_ip: str
    score: int
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    adjustments: list[dict[str, Any]] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime | None = None


class CandidateListResponse(BaseModel):
    """후보 목록 조회 응답 스키마."""

    items: list[CandidateResponse] = Field(default_factory=list)
    total: int
    page: int
    page_size: int


class AISelectionSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal["behavior-selection-v1"]
    candidate_pool_count: int = Field(ge=0, le=2048)
    selected_count: int = Field(ge=0, le=5)
    omitted_count: int = Field(ge=0, le=2048)
    discovery_candidate_count: int = Field(ge=0, le=2048)
    discovery_selected_count: int = Field(ge=0, le=5)
    rule_free_selected_count: int = Field(ge=0, le=5)
    reserved_discovery_slots: int = Field(ge=0, le=2)
    warnings: list[str] = Field(max_length=30)


class AISelectionItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate_id: str = Field(max_length=200)
    external_ip: str = Field(max_length=45)
    origin: Literal["RULE", "PREFILTER", "BEHAVIOR", "RULE_AND_BEHAVIOR"]
    existing_score: float = Field(ge=0, le=100, allow_inf_nan=False)
    anomaly_score: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    selected: bool
    reason: Literal["DISCOVERY_RESERVED", "RANKED", "BUDGET_LIMIT"]


class AISelectionPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[AISelectionItem] = Field(max_length=50)
    total: int = Field(ge=0, le=2048)
    offset: int = Field(ge=0)
    limit: int = Field(ge=1, le=50)
    next_offset: int | None = Field(default=None, ge=0)


class AIAnalysisRunResponse(BaseModel):
    # Existing runs have an extensible metadata envelope. Preserve those fields;
    # only the new diagnostic is a closed, strict public contract.
    model_config = ConfigDict(extra="allow")

    id: str
    status: str
    failure_diagnostic: NetworkFailureDiagnostic | None = None
    network_interpretation: NetworkInterpretation | NetworkInterpretationV2 | None = None
    network_numeric_evidence: NumericEvidence | None = None
    discovery_mode: Literal["legacy", "shadow"] = "legacy"
    selection_summary: AISelectionSummary | None = None


class AIAnalysisRunListResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    items: list[AIAnalysisRunResponse]


class AIAnalysisRunCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(min_length=1, max_length=200)
    candidate_limit: int = Field(default=5, ge=1, le=5)
    analysis_kind: Literal["C2", "NETWORK_ANOMALY", "DDOS_ATTACK"] = "C2"
    language: Literal["ko", "en"] = "ko"
    allow_remote: bool = Field(default=False, strict=True)
    discovery_mode: Literal["legacy", "shadow"] = "legacy"
    baseline_mode: Literal["off", "historical"] = "off"
    baseline_reference: dict[str, Any] | None = None


class AIAnalysisRunCancel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=1000)


class AIArtifactReview(BaseModel):
    model_config = ConfigDict(extra="forbid")

    note: str = Field(min_length=1, max_length=2000)


class AIFeedbackCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Literal[
        "CONFIRM_C2",
        "CONFIRM_BENIGN",
        "NEED_MORE_DATA",
        "REJECT_EXPLANATION",
    ]
    corrected_confidence: float | None = Field(default=None, ge=0, le=1)
    note: str = Field(min_length=1, max_length=5000)
