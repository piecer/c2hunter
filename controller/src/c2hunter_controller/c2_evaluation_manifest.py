"""Opt-in offline corpus contract, separate from operational job admission."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, timedelta
from ipaddress import ip_address, ip_network
from typing import Annotated, Any, Literal, Self, cast

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    ValidatorFunctionWrapHandler,
    field_validator,
    model_validator,
)

from .c2_evaluation_experiment import ExperimentContract
from .schemas import AnalysisParameters, FlowRecord

Identifier = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")]
Text = Annotated[str, Field(min_length=1, max_length=1024)]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
MAX_MANIFEST_BYTES = 4 * 1024 * 1024


def canonical_digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def canonical_ip(value: str) -> str:
    if "%" in value or str(ip_address(value)) != value:
        raise ValueError("expected canonical unscoped IP")
    return value


class ClosedModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class EvaluationAllowlist(ClosedModel):
    type: Literal[
        "IP",
        "CIDR",
        "DOMAIN_SUFFIX",
        "TLS_FINGERPRINT",
        "CERT_FINGERPRINT",
        "TRUSTED_DNS",
        "TRUSTED_NTP",
    ]
    value: Annotated[str, Field(min_length=1, max_length=500)]
    description: Text
    enabled: bool = True
    expires_at: None = None  # Wall-clock dependent replay is not supported in v1.

    @model_validator(mode="after")
    def valid_value(self) -> Self:
        if self.type in {"IP", "TRUSTED_DNS", "TRUSTED_NTP"}:
            canonical_ip(self.value)
        if self.type == "CIDR":
            ip_network(self.value, strict=True)
        return self

    @model_validator(mode="after")
    def validate_domain_suffix(self) -> Self:
        from c2hunter_analysis.domain_suffix import valid_domain_suffix

        if self.type == "DOMAIN_SUFFIX" and not valid_domain_suffix(self.value):
            raise ValueError("invalid domain suffix")
        return self


class EvaluationFlowRecord(FlowRecord):
    # Match shadow admission before any production detector can convert counts.
    packet_count: Annotated[int, Field(ge=1, le=2**53)]
    total_bytes: Annotated[int, Field(ge=0, le=2**53)]
    # Event-shape statistics sum payloads across up to 8192 admitted rows.
    payload_length: Annotated[int, Field(ge=0, le=2**53)] | None = None
    packet_sizes: tuple[Annotated[int, Field(ge=0, le=65535)], ...] = Field(
        default=(), max_length=32
    )
    # Stored worker Flow can include this analysis-only field, unlike HTTP ingress.
    attack_target_ip: Annotated[str, Field(max_length=45)] | None = None

    @field_validator("protocol")
    @classmethod
    def canonical_protocol(cls, value: str) -> str:
        if not value or value != value.strip().upper():
            raise ValueError("protocol requires canonical uppercase spelling")
        return value

    @field_validator("attack_target_ip")
    @classmethod
    def target_ip(cls, value: str | None) -> str | None:
        return canonical_ip(value) if value is not None else None


class EvaluationJob(ClosedModel):
    dataset_id: Identifier
    sensor_ids: Annotated[list[Identifier], Field(min_length=1, max_length=128)]
    start_time: AwareDatetime
    end_time: AwareDatetime
    internal_networks: Annotated[list[str], Field(min_length=1, max_length=128)]
    analysis: AnalysisParameters
    flow_records: Annotated[list[EvaluationFlowRecord], Field(max_length=8192)]
    allowlist: Annotated[list[EvaluationAllowlist], Field(max_length=128)] = Field(
        default_factory=list
    )

    @field_validator("analysis", mode="wrap")
    @classmethod
    def numeric_analysis(
        cls, value: Any, handler: ValidatorFunctionWrapHandler
    ) -> AnalysisParameters:
        # The production weight validator converts integers to float. Contain
        # conversion overflow here, not after a manifest reaches any detector.
        try:
            return cast(AnalysisParameters, handler(value))
        except OverflowError as exc:
            raise ValueError("analysis numeric value exceeds supported range") from exc

    @model_validator(mode="after")
    def supported_observations(self) -> Self:
        if self.end_time <= self.start_time or len(set(self.sensor_ids)) != len(self.sensor_ids):
            raise ValueError("invalid job time or sensor scope")
        if self.analysis.module != "c2":
            raise ValueError("only C2 evaluation is supported")
        for network in self.internal_networks:
            ip_network(network, strict=True)
        for row in self.flow_records:
            validate_observation(row)
        return self

    def detector_input(self) -> dict[str, Any]:
        result = self.model_dump(mode="json", exclude_unset=True)
        result["analysis"] = self.analysis.model_dump(mode="json")
        result["allowlist"] = [entry.model_dump(mode="json") for entry in self.allowlist]
        _set_replay_clock(result)
        return result


def _set_replay_clock(job: dict[str, Any]) -> None:
    # Offline v1 excludes expiring entries and has no admission wall clock.
    if job["analysis"].get("c2_policy_version") == "service-v1":
        job["created_at"] = job["start_time"]


def validate_observation(row: FlowRecord) -> None:
    canonical_ip(row.source_ip)
    canonical_ip(row.destination_ip)
    if row.timestamp.utcoffset() is None:
        raise ValueError("observation timestamp requires timezone")
    try:
        row.timestamp + timedelta(seconds=row.duration_seconds, microseconds=1)
        row.timestamp.astimezone(UTC) + timedelta(seconds=row.duration_seconds, microseconds=1)
    except OverflowError as exc:
        raise ValueError("observation interval exceeds datetime range") from exc
    if any(value > 2**53 for value in (row.tcp_flags or {}).values()):
        raise ValueError("TCP flags exceed shadow numeric limit")
    if row.raw_packet_hex is not None or row.payload_sample_hex is not None:
        raise ValueError("raw payload is not admitted to offline evaluation manifests")
    required = {"packet_count", "total_bytes", "duration_seconds"}
    if not required <= row.model_fields_set:
        raise ValueError("measurement presence is required")


class Episode(ClosedModel):
    episode_id: Identifier
    host: str
    host_epoch: Identifier
    sensor_id: Identifier
    peer: str
    protocol: Literal["TCP", "UDP", "ICMP"]
    service_port: Annotated[int, Field(ge=0, le=65535)] | None
    domain: Annotated[str, Field(min_length=1, max_length=253)] | None
    start: AwareDatetime
    end: AwareDatetime
    label: Literal["CONFIRMED_C2", "CONFIRMED_BENIGN", "UNKNOWN"]
    control_group: (
        Literal[
            "UPDATE", "MONITORING", "CLOUD_CDN_SAAS", "DNS", "NTP", "BULK_TRANSFER", "RECONNECT"
        ]
        | None
    ) = None
    oracle: Literal["SYNTHETIC_SCENARIO", "ANALYST", "LAB_RECORD", "DATASET_LABEL", "UNREVIEWED"]
    oracle_reference: Text

    _ips = field_validator("host", "peer")(canonical_ip)

    @model_validator(mode="after")
    def valid_control(self) -> Self:
        if self.control_group is not None and self.label != "CONFIRMED_BENIGN":
            raise ValueError("control group requires a confirmed benign episode")
        return self

    @model_validator(mode="after")
    def ordered(self) -> Self:
        if self.end <= self.start:
            raise ValueError("invalid episode range")
        if (self.label == "UNKNOWN") != (self.oracle == "UNREVIEWED"):
            raise ValueError("unknown labels require unreviewed oracle")
        return self


class EvaluationCase(ClosedModel):
    case_id: Identifier
    split: Literal["DEVELOPMENT", "CALIBRATION", "VALIDATION", "FINAL_HOLDOUT"]
    campaign_id: Identifier
    source_group: Identifier
    source_sha256: Digest
    host_epochs: Annotated[dict[str, Identifier], Field(min_length=1, max_length=256)]
    job: EvaluationJob
    episodes: Annotated[list[Episode], Field(min_length=1, max_length=256)]

    @model_validator(mode="after")
    def bound_episodes(self) -> Self:
        identities: set[str] = set()
        episodes: set[str] = set()
        for host in self.host_epochs:
            canonical_ip(host)
        for episode in self.episodes:
            if self.host_epochs.get(episode.host) != episode.host_epoch:
                raise ValueError("host epoch mismatch")
            if episode.sensor_id not in self.job.sensor_ids:
                raise ValueError("episode sensor outside job scope")
            body = episode.model_dump(
                mode="json",
                exclude={"episode_id", "label", "oracle", "oracle_reference", "control_group"},
            )
            identity = canonical_digest(body)
            if identity in identities or episode.episode_id in episodes:
                raise ValueError("duplicate episode")
            identities.add(identity)
            episodes.add(episode.episode_id)
        return self


class EvaluationManifest(ClosedModel):
    schema_version: Literal["c2-evaluation-v1"]
    experiment: ExperimentContract
    corpus_id: Identifier
    provenance: Literal["SYNTHETIC", "PUBLIC_LABELED", "OPERATIONAL_LABELED", "UNLABELED"]
    source_description: Text
    license: Text
    privacy: Literal["SANITIZED", "LOCAL_RESTRICTED"]
    cases: Annotated[list[EvaluationCase], Field(min_length=1, max_length=16)]

    @model_validator(mode="after")
    def independent_splits(self) -> Self:
        groups: dict[tuple[str, str], str] = {}
        seen: set[str] = set()
        for case in self.cases:
            if case.case_id in seen:
                raise ValueError("duplicate case")
            seen.add(case.case_id)
            validate_oracles(self.provenance, case)
            for group in split_groups(case):
                if group[0] == "observations" and group in groups and groups[group] == case.split:
                    raise ValueError("duplicate observations are not independent cases")
                if groups.setdefault(group, case.split) != case.split:
                    raise ValueError("group leakage across splits")
        if sum(len(case.job.flow_records) for case in self.cases) > 8192:
            raise ValueError("total flow limit exceeded")
        return self


def validate_oracles(provenance: str, case: EvaluationCase) -> None:
    for episode in case.episodes:
        synthetic = episode.oracle == "SYNTHETIC_SCENARIO"
        if synthetic and provenance != "SYNTHETIC":
            raise ValueError("synthetic oracle cannot establish real-world labels")
        if provenance == "UNLABELED" and episode.label != "UNKNOWN":
            raise ValueError("unlabeled corpus cannot assert confirmed labels")


def observation_identity(row: EvaluationFlowRecord) -> dict[str, Any]:
    # Identity only: detector_input retains supplied fields, and source_sha256
    # still binds the original job. Optional defaults match downstream Flow;
    # unknown (None) remains distinct from observed zero or an empty SYN list.
    # Required shadow measurements have already passed presence validation.
    result = row.model_dump(mode="json")
    result["timestamp"] = row.timestamp.astimezone(UTC).isoformat()
    return result


def split_groups(case: EvaluationCase) -> list[tuple[str, str]]:
    # Input observations, not detector parameters, identify repeated source data.
    observations = [observation_identity(row) for row in case.job.flow_records]
    observations = sorted(observations, key=canonical_digest)
    return [
        ("campaign", case.campaign_id),
        ("source", case.source_group),
        ("observations", canonical_digest(observations)),
        *(("host_epoch", f"{host}:{epoch}") for host, epoch in case.host_epochs.items()),
    ]


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def reject_holdout(raw: Any) -> None:
    if not isinstance(raw, dict) or not isinstance(raw.get("cases"), list):
        return  # The closed model reports malformed envelopes below.
    if any(
        isinstance(case, dict) and case.get("split") == "FINAL_HOLDOUT" for case in raw["cases"]
    ):
        raise ValueError("final holdout cannot be loaded by the development evaluator")


def load_manifest(data: bytes) -> EvaluationManifest:
    if len(data) > MAX_MANIFEST_BYTES:
        raise ValueError("manifest byte limit exceeded")
    try:
        raw = json.loads(data, object_pairs_hook=unique_object)
        reject_holdout(raw)
        manifest = EvaluationManifest.model_validate_json(data, strict=True)
    except (RecursionError, UnicodeError) as exc:
        raise ValueError("invalid manifest encoding or depth") from exc
    for stored, case in zip(raw["cases"], manifest.cases, strict=True):
        if canonical_digest(stored["job"]) != case.source_sha256:
            raise ValueError("source digest mismatch")
    return manifest
