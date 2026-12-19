"""Read one retained reanalysis input under the capture publisher's job fence."""

from copy import deepcopy
from typing import Any

from c2hunter_analysis.protocol_observations import VERSION, summarize_records

from ._capture_delivery_rows import transaction
from .api_errors import ApiError
from .capture_delivery_store import live_sensor_source
from .jobs import TERMINAL, JobState
from .observation_publication import admit_observations
from .repository_ports import JobReader

Row = dict[str, Any]


def _parts_match(source: Row) -> bool:
    records = source.get("flow_records")
    if (
        not isinstance(records, list)
        or type(source.get("flow_count")) is not int
        or len(records) != source["flow_count"]
        or type(source.get("packet_count")) is not int
    ):
        return False
    packets = 0
    for record in records:
        if not isinstance(record, dict) or type(record.get("packet_count")) is not int:
            return False
        packets += record["packet_count"]
    return bool(packets == source["packet_count"])


def _frozen_delivery(source: Row, delivery: Row, head: Row | None) -> bool:
    if (
        delivery.get("dataset_id") != source["dataset_id"]
        or delivery.get("version") != "capture-delivery-v1"
        or delivery.get("scope") != "FLOW_DATASET"
    ):
        return False
    if head is None:
        return delivery.get("status") == "UNCONFIRMED" and "revision" not in delivery
    revision = delivery.get("revision")
    return (
        type(revision) is int
        and type(head.get("frozen_revision")) is int
        and revision == head["frozen_revision"]
        and type(head.get("revision")) is int
        and 0 <= revision <= head["revision"]
        and head.get("capture_id") == source["id"]
        and isinstance(head.get("original_dataset_id"), str)
        and source["dataset_id"] != head.get("original_dataset_id")
        and delivery.get("status") in ("COMPLETE", "PARTIAL", "UNCONFIRMED")
    )


def _published(source: Row, head: Row | None) -> bool:
    status = source.get("status")
    if (
        not live_sensor_source(source)
        or not isinstance(source.get("dataset_id"), str)
        or not source["dataset_id"]
        or status not in TERMINAL | {JobState.ANALYZING}
    ):
        return False
    if "capture_delivery" not in source:
        # Inline and pre-delivery terminal datasets can retain uncapped raw rows.
        # A cancellation before ingestion, however, never froze a dataset.
        if head is not None or status not in TERMINAL:
            return False
        if status in {JobState.COMPLETED, JobState.PARTIALLY_COMPLETED}:
            return True
        return any(
            isinstance(step, dict) and step.get("to_status") == JobState.ANALYZING
            for step in source.get("transitions", [])
        )
    delivery = source["capture_delivery"]
    return (
        isinstance(delivery, dict)
        and _frozen_delivery(source, delivery, head)
        and _parts_match(source)
    )


def _invalid_observations() -> ApiError:
    return ApiError(409, "REANALYSIS_SOURCE_INVALID", "Invalid retained C2 observations")


def _forbidden_kind(source: Row) -> str:
    origin = source.get("source_type")
    mode = source.get("mode")
    if origin == "SENSOR_CAPTURE" and mode in ("LIVE", "REANALYSIS"):
        return "packet"
    if origin == "PCAP_UPLOAD" and mode in ("PCAP_UPLOAD", "REANALYSIS"):
        return "aggregate"
    raise _invalid_observations()


def _check_observations(source: Row) -> None:
    # Recompute from the already hydrated parts, before any row can be filtered out.
    records = source.get("flow_records")
    if "c2_observation_version" not in source:
        if "expected_c2_observations" in source or (
            isinstance(records, list)
            and any(isinstance(row, dict) and "c2_observation" in row for row in records)
        ):
            raise _invalid_observations()
        return

    forbidden = _forbidden_kind(source)
    if (
        source["c2_observation_version"] != VERSION
        or not isinstance(source.get("analysis"), dict)
        or source["analysis"].get("module", "c2") != "c2"
        or not _parts_match(source)
    ):
        raise _invalid_observations()
    try:
        summary = summarize_records(source["flow_records"])
        if summary is not None and summary[forbidden]:
            raise _invalid_observations()
        admit_observations(source, {"c2_observations": summary} if summary is not None else {})
    except (TypeError, ValueError):
        raise _invalid_observations() from None


def retained_selection(repo: JobReader, job_id: str, parent: Row) -> Row | None:
    root = retained_job(repo, job_id)
    if root is not None and (
        root.get("c2_observation_version") != parent.get("c2_observation_version")
        or ("c2_observation_version" in root and root["source_type"] != parent["source_type"])
    ):
        raise _invalid_observations()
    return root


def retained_job(repo: JobReader, job_id: str, *, refresh: bool = False) -> Row | None:
    # get_job hydrates SQL parts in separate statements. Hold BEGIN IMMEDIATE or
    # the PG job row lock through hydration, but never across external flow I/O.
    with transaction(repo, job_id) as rows:
        if rows.job is None:
            return None
        source = repo.get_job(job_id)
        head = deepcopy(rows.get("capture")) if rows.job.get("mode") == "LIVE" else None
    if source is None:
        return None
    if source.get("mode") == "LIVE" and (
        source.get("id") != job_id or not _published(source, head)
    ):
        code = "LIVE_REFRESH_UNAVAILABLE" if refresh else "REANALYSIS_SOURCE_NOT_READY"
        raise ApiError(409, code, "No coherent published LIVE snapshot")
    _check_observations(source)
    return source
