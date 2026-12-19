"""Bind the optional C2 dataset summary to controller-owned snapshot metadata."""

from typing import Any

VERSION = "c2-observation-v1"
_RESERVED = frozenset(
    {"c2_observation", "c2_observation_version", "expected_c2_observations", "c2_observations"}
)
_CONTAINER = dict | list | tuple
_MAX_CANDIDATE_DEPTH = 128


def candidate_fields(
    candidate: dict[str, Any], *, reject: bool, _parents: tuple[int, ...] = ()
) -> dict[str, Any]:
    """Reject misplaced observation keys on write; redact old rows before public coercions.

    Keep the open candidate contract and shallow identity of every unchanged branch.
    Validation never needs to copy a candidate or serialize its evidence.
    """
    result = candidate
    if not _RESERVED.isdisjoint(candidate):
        if reject:
            raise ValueError("invalid C2 candidates")
        result = {key: value for key, value in candidate.items() if key not in _RESERVED}
    parents = (*_parents, id(candidate))
    for key, value in result.items():
        clean = _candidate_value(value, reject, parents)
        if clean is not value:
            if result is candidate:
                result = candidate.copy()
            result[key] = clean
    return result


def _candidate_value(value: Any, reject: bool, parents: tuple[int, ...]) -> Any:
    if not isinstance(value, _CONTAINER):
        return value
    # Fail closed on an uninspectable branch, including cycles in local worker results.
    if len(parents) >= _MAX_CANDIDATE_DEPTH or id(value) in parents:
        if reject:
            raise ValueError("invalid C2 candidates")
        return None
    if isinstance(value, dict):
        return candidate_fields(value, reject=reject, _parents=parents)
    parents = (*parents, id(value))
    items = None
    for index, item in enumerate(value):
        clean = _candidate_value(item, reject, parents)
        if clean is not item:
            if items is None:
                items = list(value)
            items[index] = clean
    if items is None:
        return value
    return tuple(items) if isinstance(value, tuple) else items


def pin_live_observations(job: dict[str, Any], *, enabled: bool) -> None:
    """Only called for a fresh, non-inline LIVE proposal, before reservation."""
    if (
        enabled
        and job.get("mode") == "LIVE"
        and job.get("source_type") == "SENSOR_CAPTURE"
        and job.get("status") == "CREATED"
        and not job.get("flow_records")
        and job["analysis"].get("module", "c2") == "c2"
    ):
        job["c2_observation_version"] = VERSION


def freeze_observations(job: dict[str, Any]) -> None:
    """Reduce the actual retained rows after quota and selection, never a parent total."""
    job.pop("c2_observations", None)
    job.pop("expected_c2_observations", None)
    pinned = "c2_observation_version" in job
    if pinned and (
        job["c2_observation_version"] != VERSION or job["analysis"].get("module", "c2") != "c2"
    ):
        raise ValueError("invalid observation policy")
    records = job["flow_records"]
    if not any("c2_observation" in record for record in records):
        return
    if not pinned:
        raise ValueError("observations require a pinned C2 dataset")

    from c2hunter_analysis.protocol_observations import summarize_records

    expected = summarize_records(records)
    if expected is None:
        raise ValueError("missing observation summary")
    job["expected_c2_observations"] = expected


def publish_inline_observations(job: dict[str, Any]) -> None:
    # Inline execution can apply a final packet cut. Reduce those rows, not the
    # source job's totals or the detector's target-filtered subset.
    freeze_observations(job)
    if "expected_c2_observations" in job:
        job["c2_observations"] = job["expected_c2_observations"].copy()


def private_observation_keys(job: dict[str, Any]) -> set[str]:
    hidden = {"expected_c2_observations", "c2_observation_version"}
    if "c2_observations" in job and (
        job.get("status") != "COMPLETED" or job.get("analysis", {}).get("module", "c2") != "c2"
    ):
        hidden.add("c2_observations")
    return hidden


def _matches_snapshot(job: dict[str, Any], expected: dict[str, Any]) -> bool:
    return (
        job.get("analysis", {}).get("module", "c2") == "c2"
        and job.get("c2_observation_version") == VERSION
        and expected.get("version") == VERSION
        and type(job.get("flow_count")) is int
        and type(job.get("packet_count")) is int
        and 0 < job["flow_count"] <= job["packet_count"]
        and expected.get("rows") == job["flow_count"]
        and type(expected.get("payload_packets")) is int
        and expected["payload_packets"] <= job["packet_count"]
    )


def admit_observations(job: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    """Check the worker against frozen counters without hydrating the dataset."""
    if type(result) is not dict:
        raise ValueError("invalid worker result")
    if "expected_c2_observations" not in job and "c2_observations" not in result:
        return {}
    expected = job.get("expected_c2_observations")
    summary = result.get("c2_observations")
    if (
        type(expected) is not dict
        or type(summary) is not dict
        or len(summary) != len(expected)
        or not _matches_snapshot(job, expected)
    ):
        raise ValueError("invalid C2 observations")
    # The controller's own reducer defines the closed flat shape and all rollups.
    # Dict equality alone would admit booleans and integral JSON floats as counts.
    for key, value in expected.items():
        scalar = str if key == "version" else int
        if (
            type(value) is not scalar
            or type(summary.get(key)) is not scalar
            or summary[key] != value
        ):
            raise ValueError("inconsistent C2 observations")
    return {"c2_observations": expected.copy()}
