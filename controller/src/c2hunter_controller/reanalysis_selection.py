"""Raw-preserving C2 reanalysis input selection, separate from source coverage."""

from collections.abc import Callable
from copy import deepcopy
from typing import Any, Literal

from pydantic import Field, ValidationError, field_validator

from .api_errors import ApiError
from .flow_review import compile_packet_filter_groups, matches_compiled_packet_groups
from .schemas import ReanalysisFlowFilter, ReanalysisTrafficSelection, reanalysis_token_within_limit

VERSION = "reanalysis-traffic-selection-v1"
MAX_SELECTION_COUNT = 9_007_199_254_740_991


class SavedTrafficSelection(ReanalysisTrafficSelection):
    version: Literal["reanalysis-traffic-selection-v1"]
    source_job_id: str = Field(min_length=1, max_length=512, strict=True)
    source_dataset_id: str = Field(min_length=1, max_length=512, strict=True)
    include_filters: list[ReanalysisFlowFilter] = Field(max_length=20)
    exclude_filters: list[ReanalysisFlowFilter] = Field(max_length=20)
    source_flow_count: int = Field(ge=0, le=MAX_SELECTION_COUNT, strict=True)
    selected_flow_count: int = Field(ge=0, le=MAX_SELECTION_COUNT, strict=True)
    source_packet_count: int = Field(ge=0, le=MAX_SELECTION_COUNT, strict=True)
    selected_packet_count: int = Field(ge=0, le=MAX_SELECTION_COUNT, strict=True)

    @field_validator("source_job_id", "source_dataset_id")
    @classmethod
    def bounded_identity(cls, value: str) -> str:
        if not reanalysis_token_within_limit(value, 512):
            raise ValueError("source identity must fit 512 UTF-16 units")
        return value


def source_unavailable() -> ApiError:
    return ApiError(
        409,
        "REANALYSIS_SELECTION_SOURCE_UNAVAILABLE",
        "The original retained source is unavailable",
    )


def snapshot_counts(job: dict[str, Any]) -> tuple[int, int]:
    rows = job.get("flow_records")
    if not isinstance(rows, list) or len(rows) > MAX_SELECTION_COUNT:
        raise source_unavailable()
    packets = 0
    for row in rows:
        if not isinstance(row, dict):
            raise source_unavailable()
        count = row.get("packet_count")
        if type(count) is not int or count < 1:
            raise source_unavailable()
        packets += count
        if packets > MAX_SELECTION_COUNT:
            raise source_unavailable()
    return len(rows), packets


def saved_selection(parent: dict[str, Any]) -> dict[str, Any] | None:
    if "traffic_selection" not in parent:
        return None
    raw = parent["traffic_selection"]
    try:
        scope = SavedTrafficSelection.model_validate(raw)
    except ValidationError as exc:
        raise source_unavailable() from exc
    normalized = scope.model_dump(mode="json", exclude_none=True)
    flows, packets = snapshot_counts(parent)
    if (
        normalized != raw
        or parent.get("analysis", {}).get("module", "c2") != "c2"
        or scope.source_dataset_id != parent.get("dataset_id")
        or scope.source_job_id == parent.get("id")
        or scope.source_job_id.strip() != scope.source_job_id
        or scope.selected_flow_count != flows
        or scope.selected_packet_count != packets
        or scope.selected_flow_count > scope.source_flow_count
        or scope.selected_packet_count > scope.source_packet_count
    ):
        raise source_unavailable()
    return normalized


def prepare_reanalysis_traffic(
    parent: dict[str, Any],
    selection: ReanalysisTrafficSelection | None,
    get_job: Callable[[str], dict[str, Any] | None],
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    previous = saved_selection(parent)
    if previous is not None and parent.get("status") not in {"COMPLETED", "PARTIALLY_COMPLETED"}:
        raise ApiError(
            409, "REANALYSIS_SELECTION_SOURCE_NOT_FINAL", "The retained source is not final"
        )
    if selection is None:
        return parent["flow_records"], deepcopy(previous)
    source = parent
    if previous is not None:
        retained = get_job(previous["source_job_id"])
        if (
            retained is None
            or retained.get("id") != previous["source_job_id"]
            or retained.get("dataset_id") != parent["dataset_id"]
            or not isinstance(retained.get("analysis"), dict)
            or retained["analysis"].get("module", "c2") != "c2"
            or "traffic_selection" in retained
            or snapshot_counts(retained)
            != (previous["source_flow_count"], previous["source_packet_count"])
        ):
            raise source_unavailable()
        source = retained
    return select_traffic(source, selection)


def select_traffic(
    source: dict[str, Any], selection: ReanalysisTrafficSelection
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if source.get("analysis", {}).get("module", "c2") != "c2":
        raise ApiError(
            422,
            "INVALID_REANALYSIS_TRAFFIC_SELECTION",
            "Traffic selection is available only for C2",
        )
    if source.get("status") not in {"COMPLETED", "PARTIALLY_COMPLETED"}:
        raise ApiError(
            409, "REANALYSIS_SELECTION_SOURCE_NOT_FINAL", "The retained source is not final"
        )
    source_flows, source_packets = snapshot_counts(source)
    for field in ("id", "dataset_id"):
        token = source.get(field)
        if not isinstance(token, str) or not reanalysis_token_within_limit(token, 512):
            raise source_unavailable()
    groups = selection.model_dump(mode="json", exclude_none=True)
    includes, excludes = compile_packet_filter_groups(
        groups["include_filters"], groups["exclude_filters"]
    )
    records = source["flow_records"]
    selected = [
        record
        for record in records
        if matches_compiled_packet_groups(
            record,
            internal_networks=source["internal_networks"],
            include_filters=includes,
            exclude_filters=excludes,
        )
    ]
    if not selected:
        raise ApiError(
            422, "REANALYSIS_NO_MATCHING_TRAFFIC", "No retained traffic matches the selection"
        )
    return deepcopy(selected), {
        "version": VERSION,
        "source_job_id": source["id"],
        "source_dataset_id": source["dataset_id"],
        **groups,
        "source_flow_count": source_flows,
        "selected_flow_count": len(selected),
        "source_packet_count": source_packets,
        "selected_packet_count": sum(record["packet_count"] for record in selected),
    }
