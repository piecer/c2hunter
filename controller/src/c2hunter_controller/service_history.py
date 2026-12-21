"""Explicit comparison of authorized snapshots, not an AI run or an approval path."""

from dataclasses import dataclass, replace

from c2hunter_analysis._service_dns import capture_observations
from c2hunter_analysis._service_types import VERSION, CaptureFacts, Period
from c2hunter_analysis.service_relations import service_period
from c2hunter_analysis.service_windows import Change, compare_periods

from ._service_admission import BoundJob, admit, check_time
from .historical_ai import HistoricalAdmissionInput
from .historical_read import HistoricalReadSnapshot


@dataclass(frozen=True, slots=True, repr=False)
class ServiceHistory:
    """Internal values only. No payload, original capture, policy or scores retained."""

    changes: tuple[Change, ...]
    baseline_statuses: tuple[tuple[str, int], ...]
    warnings: tuple[str, ...]
    rows: int
    windows: int
    input_bytes: int
    dns_matches: int
    version: str = VERSION
    diagnostic_only: bool = True


def _period(job: BoundJob, deadline: int) -> Period:
    check_time(deadline)
    request = job.request
    facts = CaptureFacts()
    if job.capture is not None:
        request, facts = capture_observations(job.capture, request)
    elif job.pcap_upload:
        # The packet-local producer can emit a partial Host. Retain all rows for
        # qualification, limits and warnings, but never use those names alone.
        rows = tuple(replace(row, domain=None) if row.domain else row for row in request.flows)
        request = replace(request, flows=rows)
    check_time(deadline)
    period = service_period(
        request,
        windows=job.windows,
        entries=job.entries,
        leases=facts.leases,
        ambiguous_http_ordinals=facts.ambiguous_http_ordinals,
        tcp_parameters=job.tcp_parameters,
    )
    if job.pcap_upload and job.capture is None:
        return replace(period, warnings=tuple(sorted((*period.warnings, "PCAP_NAMES_UNVERIFIED"))))
    return period


def compare_service_history(
    value: HistoricalAdmissionInput,
    references: tuple[HistoricalReadSnapshot, ...],
    *,
    version: str,
    captures: tuple[bytes, ...] = (),
) -> ServiceHistory:
    """Compare one COMPARISON target against all APPROVAL sources of its pinned generation.

    Caller owns authorization, acquisition and the consistent read fence. These are
    immutable inputs from the existing readers, not serialized client assertions.
    No reads, updates, AI selection, live detection or retrospective score changes.
    """
    bound = admit(value, references, version=version, captures=captures)
    warnings = set(bound.warnings)
    changes: tuple[Change, ...] = ()
    matched = 0
    if bound.target is not None:
        target = _period(bound.target, bound.deadline)
        history = tuple(_period(job, bound.deadline) for job in bound.history)
        for period in (*history, target):
            warnings.update(period.warnings)
            for series in period.series:
                warnings.update(series.warnings)
        check_time(bound.deadline)
        changes = compare_periods(target, history)
        for change in changes:
            warnings.update(change.warnings)
            matched += change.actual.dns_count + sum(s.dns_count for s in change.reference)
        if not matched:
            warnings.add("NO_CORROBORATING_DNS")
    check_time(bound.deadline)
    return ServiceHistory(
        changes,
        bound.baseline_statuses,
        tuple(sorted(warnings)),
        bound.rows,
        bound.windows,
        bound.input_bytes,
        matched,
    )
