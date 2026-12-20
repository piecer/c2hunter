"""Version and expiry semantics shared by both C2 execution adapters."""

from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from .domain import AllowlistEntry, AnalysisContext, Candidate, Evidence
from .service_scoring import capture_service_evidence, evidence_addresses, score_service_candidates


def policy_instant(job: Mapping[str, Any]) -> datetime | None:
    """Legacy callers still sample their original clocks. New jobs use admission time."""
    analysis = job.get("analysis", {})
    version = analysis.get("c2_policy_version", "legacy")
    if version == "legacy":
        return None
    if version != "service-v1" or analysis.get("module", "c2") != "c2":
        raise ValueError("unsupported C2 policy")
    window = analysis.get("command_correlation_window_seconds", 10)
    if type(window) is not int or not 1 <= window <= 30:
        raise ValueError("invalid C2 policy window")
    raw = job.get("created_at")
    try:
        instant = datetime.fromisoformat(raw) if isinstance(raw, str) else raw
        if isinstance(instant, datetime) and instant.utcoffset() is not None:
            return instant.astimezone(UTC)
    except (ValueError, OverflowError):
        pass
    raise ValueError("invalid C2 policy instant")


def service_scores(
    context: AnalysisContext,
    detect: Callable[[], list[Evidence]],
    entries: list[AllowlistEntry],
    instant: datetime,
    minimum_samples: int,
) -> tuple[list[Evidence], list[Candidate], set[str]]:
    """Preserve the gated evidence and the real policy result from one detector run."""
    warnings: set[str] = set()
    with capture_service_evidence(context, entries, instant):
        evidence = detect()
        scored = score_service_candidates(
            context,
            evidence,
            allowlist=entries,
            minimum_samples=minimum_samples,
            now=instant,
            warnings=warnings,
        )
        addresses = evidence_addresses(context)
        if addresses is not None:
            evidence = addresses.trace_gate(evidence)
    return evidence, scored, warnings
