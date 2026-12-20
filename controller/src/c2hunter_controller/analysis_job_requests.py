"""Request identities, normal references and immutable admission snapshots."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from .api_errors import ApiError
from .schemas import AnalysisJobCreate, DDoSNormalReference, PcapAnalysisJobCreate

JobProjector = Callable[[dict[str, Any]], dict[str, Any]]


class AdmissionReader(Protocol):
    def get_job_by_idempotency(self, key: str) -> dict[str, Any] | None: ...
    def read_ddos_reference(self, job_id: str, dataset_id: str) -> dict[str, Any]: ...


class BuildJob(Protocol):
    def __call__(
        self,
        payload: AnalysisJobCreate,
        /,
        *,
        parent_job_id: str | None = None,
        dataset_id: str | None = None,
    ) -> dict[str, Any]: ...


@dataclass(frozen=True)
class JobAdmission:
    build_job: BuildJob
    reserve_analysis: Callable[[dict[str, Any]], tuple[dict[str, Any], bool]]
    payload_signature_snapshot: Callable[[], list[dict[str, Any]]]
    allowlist_snapshot: Callable[[], list[dict[str, Any]]]
    clock: Callable[[], datetime]

    def attach_snapshots(
        self,
        job: dict[str, Any],
        reference: dict[str, Any] | None,
        *,
        binding: str | None = None,
        scope_growth: int = 0,
    ) -> None:
        from .policy_publication import pin_policy_signatures

        if binding is not None:
            job[_binding_key(job)] = binding
        bind_ddos_reference(job, reference)
        job["payload_signatures"] = self.payload_signature_snapshot()
        pin_policy_signatures(job)
        job["allowlist"] = self.allowlist_snapshot()
        _check_service_snapshot(job, scope_growth)


def _check_service_snapshot(job: dict[str, Any], scope_growth: int) -> None:
    from c2hunter_analysis.policy_trace import VERSION, validate_policy_snapshot

    if job.get("analysis", {}).get("c2_policy_version") == VERSION:
        try:
            validate_policy_snapshot(job, scope_growth=scope_growth)
        except ValueError:
            raise ApiError(
                409, "C2_POLICY_SNAPSHOT_INVALID", "Unsupported saved C2 policy snapshot"
            ) from None


def _binding_key(job: dict[str, Any]) -> str:
    if job.get("analysis", {}).get("c2_policy_version") == "service-v1":
        return "c2_policy_binding"
    return "ddos_request_binding"


def check_reference_replay(saved: dict[str, Any], snapshot: dict[str, Any] | None) -> None:
    from c2hunter_analysis.ddos_signatures import load_reference

    previous = load_reference(saved)

    def selection(value: dict[str, Any] | None) -> Any:
        return (value["reference"]["job_id"], value["reference"]["dataset_id"]) if value else None

    if selection(previous) != selection(snapshot):
        raise ApiError(
            409, "DDOS_REFERENCE_IDEMPOTENCY_CONFLICT", "동일 요청 키의 정상 참조가 다릅니다"
        )


def job_request_intent(
    payload: AnalysisJobCreate | PcapAnalysisJobCreate, *, inherit_detector_weights: bool
) -> dict[str, Any]:
    intent = payload.model_dump(mode="json")
    # None denotes selection of the configured default, not its mutable value.
    # Explicit maps have already passed AnalysisParameters normalization.
    if inherit_detector_weights:
        intent["analysis"]["detector_weights"] = None
    # Preserve pre-option DDoS identities without changing the saved analysis settings.
    if (
        payload.analysis.module == "ddos_attack"
        and payload.analysis.single_host_detection_enabled is False
    ):
        intent["analysis"].pop("single_host_detection_enabled")
    return intent


def request_binding(route: str, intent: dict[str, Any]) -> str:
    from c2hunter_analysis.ddos_signatures import digest

    return digest({"route": route, "request": intent})


_BINDING_JSON = json.JSONEncoder(sort_keys=True, separators=(",", ":"), allow_nan=False)
_TEXT_CHUNK = 4096
_MAX_FLAG_KEYS = 65_536


def _binding_chunks(value: Any) -> Iterator[bytes]:
    """Compact request_binding bytes for validated, string-keyed JSON values."""
    if isinstance(value, dict):
        yield b"{"
        for index, key in enumerate(sorted(value)):
            if index:
                yield b","
            yield _BINDING_JSON.encode(key).encode("ascii")
            yield b":"
            yield from _binding_chunks(value[key])
        yield b"}"
    elif isinstance(value, list):
        yield b"["
        for index, item in enumerate(value):
            if index:
                yield b","
            yield from _binding_chunks(item)
        yield b"]"
    elif isinstance(value, str) and len(value) > _TEXT_CHUNK:
        # JSONEncoder.iterencode still allocates a whole escaped string. Escape
        # code-point slices independently, keeping just one pair of quotes.
        yield b'"'
        for start in range(0, len(value), _TEXT_CHUNK):
            yield _BINDING_JSON.encode(value[start : start + _TEXT_CHUNK])[1:-1].encode("ascii")
        yield b'"'
    else:
        yield _BINDING_JSON.encode(value).encode("ascii")


def _flow_chunks(data: dict[str, Any]) -> Iterator[bytes]:
    # Use the native encoder for typical rows. Apart from the flag map and
    # top-level strings, FlowRecord only admits fixed-size nested structures.
    flags = data["tcp_flags"]
    if (not flags or len(flags) <= 16) and sum(
        len(v) for v in data.values() if isinstance(v, str)
    ) <= _TEXT_CHUNK:
        yield _BINDING_JSON.encode(data).encode("ascii")
    else:
        yield from _binding_chunks(data)


def _flow_digest(payload: AnalysisJobCreate) -> str:
    rows = hashlib.sha256()
    for row in payload.flow_records:
        # The only open-key map in a validated flow. Bound the sort before
        # materializing any copy; no prefix can represent the original request.
        if row.tcp_flags and len(row.tcp_flags) > _MAX_FLAG_KEYS:
            raise ApiError(422, "C2_POLICY_BINDING_LIMIT", "Too many inline TCP flag keys")
        data = row.model_dump(mode="json", exclude={"tcp_flags"})
        data["tcp_flags"] = row.tcp_flags
        for chunk in _flow_chunks(data):
            rows.update(chunk)
        rows.update(b"\n")
    return rows.hexdigest()


def service_binding(route: str, payload: AnalysisJobCreate | PcapAnalysisJobCreate) -> str | None:
    """Bind opt-in requests before resolving presets, without copying the flow list."""
    if payload.analysis.c2_policy_version != "service-v1":
        return None
    # Borrow primitive collections. Dumping the whole request first would copy
    # each list before the streaming encoder got to see its first element.
    ports = "non_well_known_port_exclusions"
    intent = payload.model_dump(
        mode="json",
        exclude={
            "flow_records": True,
            "sensor_ids": True,
            "capture": {"directions", "protocols"},
            "analysis": {ports},
        },
    )
    intent["analysis"][ports] = payload.analysis.non_well_known_port_exclusions
    if "detector_weights" not in payload.analysis.model_fields_set:
        intent["analysis"]["detector_weights"] = None
    if isinstance(payload, AnalysisJobCreate):
        intent["sensor_ids"] = payload.sensor_ids
        intent["capture"]["directions"] = payload.capture.directions
        intent["capture"]["protocols"] = payload.capture.protocols
        intent["flow_records_sha256"] = _flow_digest(payload)
    digest = hashlib.sha256()
    for chunk in _binding_chunks({"route": route, "request": intent}):
        digest.update(chunk)
    return digest.hexdigest()


def check_request_replay(
    saved: dict[str, Any],
    binding: str | None,
    selection: DDoSNormalReference | None,
    *,
    target_ip: str | None = None,
    inherit_reference: bool = False,
    reanalysis_binding: str | None = None,
    explicit_traffic_selection: bool = False,
) -> None:
    if reanalysis_binding is None and saved.get("analysis", {}).get("target_ip") != target_ip:
        raise ApiError(409, "C2_TARGET_IDEMPOTENCY_CONFLICT", "The analysis target IP differs")
    if explicit_traffic_selection and saved.get("reanalysis_request_binding") is None:
        raise ApiError(
            409,
            "REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT",
            "A legacy request cannot adopt an explicit input selection",
        )
    if saved.get("reanalysis_request_binding") is not None:
        if saved["reanalysis_request_binding"] != reanalysis_binding:
            raise ApiError(
                409,
                "REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT",
                "The reanalysis request intent differs",
            )
        return
    from c2hunter_analysis.ddos_signatures import load_reference

    previous = load_reference(saved)
    selected = selection.model_dump(mode="json") if selection is not None else None
    expected = (
        {key: previous["reference"][key] for key in ("job_id", "dataset_id")}
        if previous is not None
        else None
    )
    if not inherit_reference and selected != expected:
        raise ApiError(
            409, "DDOS_REFERENCE_IDEMPOTENCY_CONFLICT", "동일 요청 키의 정상 참조가 다릅니다"
        )
    if saved.get("ddos_request_binding") is not None and saved["ddos_request_binding"] != binding:
        raise ApiError(
            409, "DDOS_REQUEST_IDEMPOTENCY_CONFLICT", "동일 요청 키의 분석 요청이 다릅니다"
        )


@dataclass(frozen=True)
class RequestIdentity:
    """Use the same conflict precedence at preflight and after losing a reservation."""

    binding: str | None
    selection: DDoSNormalReference | None
    target_ip: str | None = None
    inherit_reference: bool = False
    reanalysis_binding: str | None = None
    explicit_traffic_selection: bool = False
    service_policy: bool = False

    def replay(self, repo: AdmissionReader, key: str | None) -> dict[str, Any] | None:
        if key is None:
            return None
        return self.replay_saved(repo.get_job_by_idempotency(key))

    def replay_saved(self, saved: dict[str, Any] | None) -> dict[str, Any] | None:
        """Only an existing request binding or target can authorize an early return."""
        if saved is not None and self._requires_check(saved):
            self._check(saved)
            return saved
        return None

    def _requires_check(self, saved: dict[str, Any]) -> bool:
        return (
            saved.get("reanalysis_request_binding") is not None
            or self.service_policy
            or "c2_policy_binding" in saved
            or "c2_policy_version" in saved.get("analysis", {})
            or self.explicit_traffic_selection
            or self.target_ip is not None
            or saved.get("analysis", {}).get("target_ip") is not None
            or (self.binding is not None and saved.get("ddos_request_binding") is not None)
        )

    def _check(self, saved: dict[str, Any]) -> None:
        check_request_replay(
            saved,
            self.binding,
            self.selection,
            target_ip=self.target_ip,
            inherit_reference=self.inherit_reference,
            reanalysis_binding=self.reanalysis_binding,
            explicit_traffic_selection=self.explicit_traffic_selection,
        )
        self._check_policy(saved)

    def _check_policy(self, saved: dict[str, Any]) -> None:
        if self.reanalysis_binding is not None and saved.get("reanalysis_request_binding"):
            return  # Explicit overrides and inheritance were bound to this parent above.
        version = saved.get("analysis", {}).get("c2_policy_version", "legacy")
        if self.service_policy or version != "legacy" or "c2_policy_binding" in saved:
            if (
                not self.service_policy
                or version != "service-v1"
                or self.binding is None
                or saved.get("c2_policy_binding") != self.binding
            ):
                raise ApiError(409, "C2_POLICY_IDEMPOTENCY_CONFLICT", "C2 request differs")

    def check_winner(self, saved: dict[str, Any], reference: dict[str, Any] | None) -> None:
        self._check(saved)
        check_reference_replay(saved, reference)


def bind_ddos_reference(job: dict[str, Any], snapshot: dict[str, Any] | None) -> None:
    from c2hunter_analysis.ddos_signatures import digest, reference_sample

    if snapshot is not None:
        reference_sample(snapshot)
        job["ddos_reference_snapshot"] = snapshot
        job["ddos_reference_binding"] = digest(snapshot)


def selected_ddos_reference(
    repo: AdmissionReader,
    selection: DDoSNormalReference | None,
    actor: Callable[[], str],
    clock: Callable[[], datetime],
    source: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    from .ddos_reference import ReferenceError

    if selection is None:
        return None
    if source is not None and (
        selection.job_id == source["id"] or selection.dataset_id == source["dataset_id"]
    ):
        raise ApiError(422, "DDOS_REFERENCE_SAME_DATASET", "별도 정상 참조 데이터셋이 필요합니다")
    try:
        admitted = repo.read_ddos_reference(selection.job_id, selection.dataset_id)
    except ReferenceError as exc:
        raise ApiError(422, str(exc), "정상 참조 근거를 사용할 수 없습니다") from exc
    return {
        "version": "ddos-normal-reference-v1",
        "reference": {
            "job_id": selection.job_id,
            "dataset_id": selection.dataset_id,
            "content_digest": admitted["content_digest"],
            "record_count": len(admitted["records"]),
            "coverage_limited": admitted["coverage_limited"],
            "selected_by": actor(),
            "selected_at": clock().isoformat(),
        },
        "records": admitted["records"],
    }
