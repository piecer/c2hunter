"""Bind C2 dataset summaries and keep private diagnostics out of public results."""

from datetime import datetime
from itertools import islice
from typing import Any

from c2hunter_analysis.policy_trace import VERSION as POLICY_VERSION
from c2hunter_analysis.policy_trace import peer_key

VERSION = "c2-observation-v1"
_RESERVED = frozenset(
    {
        "c2_observation",
        "c2_observation_version",
        "expected_c2_observations",
        "c2_observations",
        "c2_policy_binding",
        "c2_policy_signature_digest",
        "c2_policy_selection_digest",
        "_c2_policy_warnings",
        "c2_policy_trace",
        "c2_policy_coverage",
    }
)
_PRIVATE_JOB = _RESERVED - {"c2_observations", "c2_policy_coverage"}
_OWNED = frozenset({"c2_policy_trace", "c2_observations"})
_TRACE_COUNTS = frozenset({"scored_count", "eligible_count", "selected_count"})
_TRACE_FIELDS = _TRACE_COUNTS | {"version", "binding", "warnings", "peers"}
_SCALAR = str | int | float
_CONTAINER = dict | list | tuple
_MAX_CANDIDATE_DEPTH = 128
# Charge container slots up front, without serializing metadata or walking raw flows.
# Copy-on-write storage is separate: never duplicate a whole large dirty report.
_MAX_FIELD_VISITS = 1 << 22
_MAX_REDACTION_SLOTS = 1 << 15
_OMIT = object()


def is_policy_trace(value: dict[str, Any]) -> bool:
    """Recognize displaced reports even when damaged or extended, not just valid ones."""
    if "peers" not in value and "binding" not in value:
        return False
    peers = value.get("peers")
    if _TRACE_COUNTS <= value.keys() or ("binding" in value and isinstance(peers, dict)):
        return True
    # A peer count in an ordinary factor isn't a private map.
    return value.get("version") == POLICY_VERSION and not isinstance(peers, int)


def _peer_decision(key: str, value: Any) -> bool:
    """Distinguish a detached private IP-to-decision map from ordinary factors."""
    # POLICY_FILTERED is encoded as null, even when no peer survived scoring.
    if value is None:
        # Skip ordinary nullable fields. An IP's first component is at most four digits.
        prefix = key[:5] if type(key) is str else ""
        if "." not in prefix and ":" not in prefix:
            return False
    else:
        if not isinstance(value, dict) or "selected" not in value:
            return False
        if "score" not in value or value.get("kind") not in ("C2", "COMMUNICATION_STATUS"):
            return False
    try:
        peer_key(key)
    except ValueError:
        return False
    return True


def check_result_fields(payload: object, *, c2: bool) -> None:
    """Only C2 owns these roots; their dedicated validators inspect them separately."""
    if c2 and not isinstance(payload, dict):
        raise ValueError("invalid C2 result")
    _Projection(reject=True).visit(payload, (), owned=_OWNED if c2 else frozenset())


def public_job_fields(job: dict[str, Any]) -> dict[str, Any]:
    return candidate_fields(job, reject=False, _reserved=_PRIVATE_JOB)


def _identity(row: dict[str, Any]) -> dict[str, Any]:
    # A damaged root must not erase the keys needed to assemble the rest of a page.
    keys = ("id", "job_id", "candidate_ip", "candidate_kind", "severity", "status")
    result = {key: row[key] for key in keys if type(row.get(key)) is str}
    if type(row.get("score")) is int:
        result["score"] = row["score"]
    return result


def candidate_fields(
    candidate: dict[str, Any],
    *,
    reject: bool,
    _reserved: frozenset[str] = _RESERVED,
) -> dict[str, Any]:
    """Reject misplaced C2 keys on write; redact old rows before public coercions.

    Only the public job root can retain its admitted summaries, never a nested branch.
    Validation never needs to copy a candidate or serialize its evidence.
    """
    try:
        result = _Projection(reject=reject).visit(candidate, (), reserved=_reserved)
    except _UnsafeBranch:
        if reject:
            raise
        return _identity(candidate)
    return result if isinstance(result, dict) else _identity(candidate)


class _UnsafeBranch(ValueError):
    """No partial copy of an uninspectable public field may escape."""


class _Projection:
    """One work budget per worker result or public row, including repeated aliases."""

    def __init__(self, *, reject: bool) -> None:
        self.reject = reject
        self.remaining = _MAX_FIELD_VISITS
        self.copy_slots = _MAX_REDACTION_SLOTS

    def _omit(self) -> object:
        if self.reject:
            raise ValueError("invalid C2 candidates")
        return _OMIT

    def _charge_copy(self, size: int) -> None:
        if size > self.copy_slots:
            raise _UnsafeBranch("invalid C2 candidates")
        self.copy_slots -= size

    def visit(
        self,
        value: Any,
        parents: tuple[int, ...],
        *,
        reserved: frozenset[str] = _RESERVED,
        owned: frozenset[str] = frozenset(),
    ) -> Any:
        if value is None or isinstance(value, _SCALAR):
            return value
        if (
            not isinstance(value, _CONTAINER)
            or len(parents) >= _MAX_CANDIDATE_DEPTH
            or id(value) in parents
            or len(value) > self.remaining
        ):
            raise _UnsafeBranch("invalid C2 candidates")
        self.remaining -= len(value)
        parents = (*parents, id(value))
        if isinstance(value, dict):
            return self._report(value, parents, reserved, owned)
        return self._sequence(value, parents)

    def _child(
        self, key: str, value: Any, parents: tuple[int, ...], reserved: frozenset[str]
    ) -> Any:
        # Inline Candidate and Evidence keep native timestamps until serialization.
        if type(value) is datetime and key in ("first_seen", "last_seen"):
            return value
        try:
            clean = self._omit() if key in reserved else self.visit(value, parents)
        except _UnsafeBranch:
            if self.reject or len(parents) != 1:
                raise
            return _OMIT
        if key == "metrics" and clean is not value and not isinstance(clean, dict):
            return {}
        return clean

    def _report(
        self,
        source: dict[str, Any],
        parents: tuple[int, ...],
        reserved: frozenset[str],
        owned: frozenset[str],
    ) -> Any:
        if len(parents) == 1 and not self.reject:
            self._charge_copy(len(source))  # Keep room to remove a failed child.
            if is_policy_trace(source):
                reserved = reserved | _TRACE_FIELDS
        elif is_policy_trace(source):
            return self._omit()
        return self._mapping(source, parents, reserved, owned)

    def _mapping(
        self,
        source: dict[str, Any],
        parents: tuple[int, ...],
        reserved: frozenset[str],
        owned: frozenset[str],
    ) -> Any:
        result = source
        for key, value in source.items():
            if key in owned:
                continue
            if _peer_decision(key, value):
                return self._omit()  # Omit the map, including null (filtered) peers.
            clean = self._child(key, value, parents, reserved)
            if clean is value:
                continue
            if result is source:
                if len(parents) != 1:
                    self._charge_copy(len(source))
                result = source.copy()
            if clean is _OMIT:
                del result[key]
            else:
                result[key] = clean
        return result

    def _sequence(self, value: list[Any] | tuple[Any, ...], parents: tuple[int, ...]) -> Any:
        items = None
        for index, item in enumerate(value):
            clean = self.visit(item, parents)
            if items is None and clean is not item:
                self._charge_copy(len(value))
                items = list(islice(value, index))
            if items is not None and clean is not _OMIT:
                items.append(clean)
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
