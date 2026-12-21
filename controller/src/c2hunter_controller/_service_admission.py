"""Read-only admission of pre-acquired history. Never approve, fetch or score a job here."""

import hashlib
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import timedelta
from itertools import pairwise
from time import monotonic_ns

from c2hunter_analysis import behavior_baseline as b
from c2hunter_analysis._protocol_policy import review_rules
from c2hunter_analysis._service_types import VERSION as VERSION
from c2hunter_analysis.domain import AllowlistEntry

from . import historical_ai as dto
from . import historical_baseline as h
from . import historical_generation as g
from .historical_ai_builder import _checked_reference
from .historical_read import HistoricalReadSnapshot
from .historical_source import SourceProjection, source_build_input, target_vetoes

MAX_ROWS = 4096
MAX_WINDOWS = 128
MAX_BYTES = 4 * 1024 * 1024
MAX_TIME_NS = 5_000_000_000

# Only validated scalar inputs to qualified_candidate_groups, never score contributions.
_TCP_QUALIFICATION = frozenset(
    {
        "tcp_session_gating_enabled",
        "tcp_allow_legacy_without_flags",
        "tcp_require_established_outbound",
        "tcp_scan_suppression_enabled",
        "tcp_scan_min_targets",
        "tcp_scan_probe_max_packets",
        "tcp_scan_probe_ratio",
        "tcp_syn_retry_detection_enabled",
        "tcp_syn_retry_min_intervals",
        "tcp_syn_retry_min_interval_ms",
        "tcp_syn_retry_max_interval_ms",
        "tcp_syn_retry_max_interval_multiple",
        "tcp_syn_retry_absolute_tolerance_ms",
        "tcp_syn_retry_tolerance_ratio",
    }
)


class _Refusal(ValueError):
    pass


def check_time(deadline: int) -> None:
    if monotonic_ns() >= deadline:
        raise _Refusal("SERVICE_TIMEOUT")


def _limit(ok: bool) -> None:
    if not ok:
        raise _Refusal("SERVICE_LIMIT")


@dataclass(frozen=True, slots=True, repr=False)
class BoundJob:
    request: b.BaselineBuildInput
    windows: tuple[b.BehaviorWindow, ...]
    entries: tuple[AllowlistEntry, ...]
    pcap_upload: bool
    capture: bytes | None = None
    tcp_parameters: tuple[tuple[str, object], ...] = ()


@dataclass(frozen=True, slots=True, repr=False)
class Admission:
    target: BoundJob | None
    history: tuple[BoundJob, ...]
    baseline_statuses: tuple[tuple[str, int], ...]
    warnings: tuple[str, ...]
    rows: int = 0
    windows: int = 0
    input_bytes: int = 0
    deadline: int = field(default=0, compare=False)


def _require(ok: bool) -> None:
    if not ok:
        raise ValueError("SERVICE_BINDING")


class _Budget:
    """Meter already acquired immutable values before deriving more objects."""

    def __init__(self, captures: tuple[bytes, ...]) -> None:
        self.deadline = monotonic_ns() + MAX_TIME_NS
        self.bytes = dto._CanonicalBudget(MAX_BYTES)
        self.rows = self.windows = 0
        self.captures: dict[str, bytes] = {}
        _limit(type(captures) is tuple and len(captures) <= 17)
        for capture in captures:
            _limit(type(capture) is bytes and 0 < len(capture) <= 1 << 20)
            self.bytes.add(len(capture))
            digest = hashlib.sha256(capture).hexdigest()
            _require(digest not in self.captures)
            self.captures[digest] = capture

    def source(self, source: SourceProjection, binding: str) -> None:
        check_time(self.deadline)
        _require(type(source) is SourceProjection and type(source.strict_flows) is tuple)
        _require(type(source.original) is h.OriginalJobProjection)
        _require(type(source.original.flow_records) is tuple)
        self.rows += len(source.strict_flows)
        _limit(self.rows <= MAX_ROWS)
        _require(len(source.strict_flows) == len(source.original.flow_records))
        # Count the compact source object, including keys and framing. The
        # validated strict_flows are a derived view of the very same rows.
        fields = h.SourceBindingProjection.model_fields
        self.bytes.visit({name: getattr(source, name) for name in fields})
        self.bytes.visit(binding)

    def inputs(
        self, value: dto.HistoricalAdmissionInput, refs: tuple[HistoricalReadSnapshot, ...]
    ) -> None:
        _limit(type(refs) is tuple and len(refs) <= 16)
        _limit(type(value.candidates) is tuple and len(value.candidates) <= 2048)
        self.source(value.target, value.target_source_binding_sha256)
        self.bytes.visit(value.candidates)
        for item in refs:
            _require(type(item) is HistoricalReadSnapshot and item.candidates == ())
            self.source(item.source, item.source_binding_sha256)

    def bind(
        self, request: b.BaselineBuildInput, built: b.BaselineBuildResult, source: SourceProjection
    ) -> BoundJob:
        check_time(self.deadline)
        self.windows += built.raw_profile_count
        _limit(self.windows <= MAX_WINDOWS)
        captured = None
        if source.root_content_sha256 is not None:
            captured = self.captures.pop(source.root_content_sha256, None)
        if captured is not None:
            _require(request.scope.kind == "EVALUATION" and source.origin == "PCAP_UPLOAD")
        tcp_parameters = tuple(
            pair for pair in source.original.analysis.entries if pair[0] in _TCP_QUALIFICATION
        )
        return BoundJob(
            request,
            _eligible(built),
            _policy(source),
            pcap_upload=source.origin == "PCAP_UPLOAD",
            capture=captured,
            tcp_parameters=tcp_parameters,
        )


def _policy(source: SourceProjection) -> tuple[AllowlistEntry, ...]:
    saved = source.original.allowlist
    if not isinstance(saved, h.Present):
        raise ValueError("SERVICE_BINDING")
    entries = []
    for cell in saved.value:
        raw = h._mapping(h.thaw_original_json(cell))
        raw["type"] = raw["type"].upper()
        if raw.get("expires_at") is not None:
            raw["expires_at"] = h._utc(raw["expires_at"])
        entries.append(AllowlistEntry(**raw))
    return review_rules(
        source.actual_sensor_id, source.internal_networks, tuple(entries), source.event_end, None
    ).active


def _eligible(built: b.BaselineBuildResult) -> tuple[b.BehaviorWindow, ...]:
    return tuple(
        p.window for p in built.profiles if p.eligible_for_reference and p.window is not None
    )


def _clock_fits(source: SourceProjection, review: h.QualityReview) -> bool:
    offset = h.stored_clock_offset_ms(source.quality)
    return offset is None or abs(offset) <= review.clock_offset_bound_ms


def _approved(
    snapshot: HistoricalReadSnapshot,
    receipt: g.SourceReceipt,
    scope: h.ScopeConfig,
    budget: _Budget,
) -> BoundJob:
    source = snapshot.source
    # The observation fingerprint alone omits domain and exact payload size. Require
    # the full APPROVAL binding, never substitute the comparison or feature digest.
    binding = h.source_binding_sha256(source.source_binding(), purpose="APPROVAL")
    _require(snapshot.source_binding_sha256 == receipt.source_binding_sha256 == binding)
    _require(source.original.status == "COMPLETED" and not source.quality.known_partial)
    _require(not source.quality.clock_uncertain and receipt.event_end <= receipt.approved_at)
    _require(_clock_fits(source, receipt.quality_review))
    _require(receipt.root_job_id == source.root_job_id and receipt.origin == source.origin)
    _require(receipt.root_content_sha256 == source.root_content_sha256)
    _require(receipt.ancestry_job_ids == tuple(n.id for n in source.lineage))
    _require(receipt.root_identity == source.root_identity)
    _require(receipt.dataset_id == source.original.dataset_id)
    _require(receipt.actual_sensor_id == source.actual_sensor_id)
    _require(receipt.observation_sha256 == source.observation_sha256)
    _require(receipt.feature_observation_sha256 == source.feature_observation_sha256)
    request = source_build_input(
        source,
        scope=scope,
        quality_review=receipt.quality_review,
        source_receipt_id=receipt.source_receipt_id,
    )
    return budget.bind(request, b.build_behavior_windows(request), source)


def _exclusion(receipt: g.SourceReceipt, target: SourceProjection, clock_ms: int) -> str | None:
    if (
        receipt.root_identity == target.root_identity
        or receipt.dataset_id == target.original.dataset_id
        or receipt.feature_observation_sha256 == target.feature_observation_sha256
        or any(node.id in receipt.ancestry_job_ids for node in target.lineage)
    ):
        return "TARGET_SOURCE_EXCLUDED"
    if receipt.event_end >= target.event_start:
        return "FUTURE_OR_OVERLAPPING_WINDOWS_EXCLUDED"
    uncertainty = timedelta(milliseconds=clock_ms + receipt.quality_review.clock_offset_bound_ms)
    if target.event_start - receipt.event_end <= uncertainty:
        return "CLOCK_BOUND_OVERLAP"
    return None


def _independent(receipts: tuple[g.SourceReceipt, ...]) -> None:
    # Different job/root IDs can still name the same stored dataset. The
    # generation orders timestamps; here also require disjoint clock bounds.
    _require(len({r.dataset_id for r in receipts}) == len(receipts))
    ancestry: set[str] = set()
    for receipt in receipts:
        _require(ancestry.isdisjoint(receipt.ancestry_job_ids))
        ancestry.update(receipt.ancestry_job_ids)
    for left, right in pairwise(receipts):
        uncertainty = (
            left.quality_review.clock_offset_bound_ms + right.quality_review.clock_offset_bound_ms
        )
        _require(right.event_start - left.event_end > timedelta(milliseconds=uncertainty))


def _history(
    refs: tuple[HistoricalReadSnapshot, ...],
    document: g.GenerationDocument | None,
    scope: h.ScopeConfig,
    target: SourceProjection,
    clock_ms: int | None,
    warnings: set[str],
    budget: _Budget,
) -> tuple[BoundJob, ...]:
    receipts = document.sources if document else ()
    _require(len(receipts) == len(refs))
    if document is None:
        if clock_ms is not None:
            warnings.add("NO_ACTIVE_REFERENCE")
        return ()
    _independent(receipts)
    by_id = {}
    for item in refs:
        check_time(budget.deadline)
        checked = g._checked(HistoricalReadSnapshot, item)
        by_id[checked.source.original.id] = checked
    _require(len(by_id) == len(refs))
    retained = []
    for r in receipts:
        job = _approved(by_id.pop(r.source_job_id), r, scope, budget)
        saved = {w for w in document.windows if w.source_receipt_id == r.source_receipt_id}
        _require(set(job.windows) == saved)
        if clock_ms is None:
            # A veto permits validation only, never a clock comparison or retention.
            continue
        if reason := _exclusion(r, target, clock_ms):
            warnings.add(reason)
        else:
            retained.append(job)
    return tuple(retained)


def _target(value: dto.HistoricalAdmissionInput) -> HistoricalReadSnapshot:
    snapshot = HistoricalReadSnapshot(
        source=value.target,
        candidates=value.candidates,
        source_binding_sha256=value.target_source_binding_sha256,
    )
    checked = g._checked(HistoricalReadSnapshot, snapshot)
    digest = h.source_binding_sha256(
        checked.source.source_binding(), purpose="COMPARISON", candidates=checked.candidates
    )
    _require(digest == checked.source_binding_sha256)
    return checked


def _comparison(
    source: SourceProjection,
    request: b.BaselineBuildInput,
    built: b.BaselineBuildResult,
    vetoes: tuple[b.ReasonCode, ...],
    reference: b.BaselineReference | None,
) -> tuple[tuple[str, int], ...]:
    baseline = b.compare_behavior_windows(
        target=built,
        reference=reference,
        scope=request.scope,
        target_observation=b.ObservationIdentity(
            source.root_identity, source.original.dataset_id, source.feature_observation_sha256
        ),
        target_event_start=source.event_start,
        target_event_end=source.event_end,
        target_vetoes=vetoes,
    )
    return tuple(sorted(Counter(item.status for item in baseline.comparisons).items()))


def _admit(
    value: dto.HistoricalAdmissionInput, refs: tuple[HistoricalReadSnapshot, ...], budget: _Budget
) -> Admission:
    _require(type(value) is dto.HistoricalAdmissionInput)
    dto.check_closed_model(value)
    budget.inputs(value, refs)
    admission = dto.checked_request(value.request)
    scope = g._checked(g.ScopeView, value.scope)
    budget.bytes.visit(admission)
    budget.bytes.visit(scope)
    if scope.active is not None:
        budget.bytes.add(scope.active.byte_size)
    document = value.generation
    if document is not None:
        _limit(len(document.windows) <= MAX_WINDOWS)
        document = g._checked(g.GenerationDocument, document)
    pin, _ = _checked_reference(admission, scope, document)
    reference = g.generation_reference(document, scope=scope.config) if document else None
    check_time(budget.deadline)
    target = _target(value)
    source = target.source
    _require(source.original.id == admission.analysis_job_id)
    _require(source.event_end <= admission.admitted_at)
    _require(pin.target_source_binding_sha256 == target.source_binding_sha256)
    request = source_build_input(
        source, scope=scope.config, quality_review=pin.quality_review, source_receipt_id=None
    )
    built = b.build_behavior_windows(request)
    vetoes = target_vetoes(source, quality_review=pin.quality_review)
    if pin.quality_review is not None and not _clock_fits(source, pin.quality_review):
        vetoes = tuple(sorted({*vetoes, "SOURCE_CLOCK_UNCERTAIN"}))
    warnings: set[str] = {*b.BASE_LIMITATIONS, *vetoes, "PRODUCER_COMPLETENESS_UNKNOWN"}
    clock = (
        None if vetoes or pin.quality_review is None else pin.quality_review.clock_offset_bound_ms
    )
    bound = budget.bind(request, built, source)
    history = _history(refs, document, scope.config, source, clock, warnings, budget)
    _require(not budget.captures)
    if clock is None:
        statuses = _comparison(source, request, built, vetoes, reference)
        return Admission(None, (), statuses, tuple(sorted(warnings)))
    if reference is not None:
        ids = {job.request.source_receipt_id for job in history}
        reference = b.BaselineReference(
            tuple(w for w in reference.windows if w.window.source_receipt_id in ids)
        )
    statuses = _comparison(source, request, built, vetoes, reference)
    if "STALE" in dict(statuses):
        warnings.add("STALE_REFERENCE")
    return Admission(bound, history, statuses, tuple(sorted(warnings)))


def admit(
    value: dto.HistoricalAdmissionInput,
    refs: tuple[HistoricalReadSnapshot, ...],
    *,
    version: str,
    captures: tuple[bytes, ...] = (),
) -> Admission:
    if type(version) is not str or version != VERSION:
        raise ValueError("SERVICE_VERSION")
    try:
        budget = _Budget(captures)
        result = _admit(value, refs, budget)
        check_time(budget.deadline)
        return replace(
            result,
            rows=budget.rows,
            windows=budget.windows,
            input_bytes=budget.bytes.size,
            deadline=budget.deadline,
        )
    except _Refusal:
        raise
    except (dto.HistoricalAIError, b.BaselineInputError) as error:
        if error.code.endswith("_LIMIT"):
            raise ValueError("SERVICE_LIMIT") from None
        raise ValueError("SERVICE_BINDING") from None
    except (AttributeError, KeyError, ValueError, TypeError, OverflowError, RecursionError):
        raise ValueError("SERVICE_BINDING") from None
