"""Request identities, normal references and immutable admission snapshots."""

from __future__ import annotations

from collections.abc import Callable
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
        self, job: dict[str, Any], reference: dict[str, Any] | None, *, binding: str | None = None
    ) -> None:
        if binding is not None:
            job["ddos_request_binding"] = binding
        bind_ddos_reference(job, reference)
        job["payload_signatures"] = self.payload_signature_snapshot()
        job["allowlist"] = self.allowlist_snapshot()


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

    def replay(self, repo: AdmissionReader, key: str | None) -> dict[str, Any] | None:
        if key is None:
            return None
        return self.replay_saved(repo.get_job_by_idempotency(key))

    def replay_saved(self, saved: dict[str, Any] | None) -> dict[str, Any] | None:
        """Only an existing request binding or target can authorize an early return."""
        if saved is not None and (
            saved.get("reanalysis_request_binding") is not None
            or self.explicit_traffic_selection
            or self.target_ip is not None
            or saved.get("analysis", {}).get("target_ip") is not None
            or (self.binding is not None and saved.get("ddos_request_binding") is not None)
        ):
            self._check(saved)
            return saved
        return None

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
