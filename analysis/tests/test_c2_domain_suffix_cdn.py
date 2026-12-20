"""A shared destination needs complete domain evidence for a CDN penalty."""

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

import pytest

from c2hunter_analysis.detectors import CommonDestinationDetector, run_detectors
from c2hunter_analysis.domain import AnalysisContext, Candidate, Flow
from c2hunter_analysis.scoring import score_candidates

NOW = datetime(2026, 1, 1, tzinfo=UTC)
PEER = "203.0.113.9"


def _candidate(
    domains: Sequence[str | None], suffixes: object, *, infrastructure: bool = False
) -> Candidate:
    flows = [
        Flow("s1", NOW, f"10.0.0.{i}", PEER, 50000, 443, "UDP", "OUTBOUND", domain=domain)
        for i, domain in enumerate(domains, start=1)
    ]
    context = AnalysisContext(
        "synthetic",
        NOW,
        NOW + timedelta(seconds=1),
        flows,
        parameters={
            "cdn_domain_suffixes": suffixes,
            "trusted_infrastructure_ips": [PEER] if infrastructure else [],
        },
    )
    evidence = run_detectors(context, detectors=(CommonDestinationDetector(),))
    (candidate,) = score_candidates(evidence, now=NOW)
    return candidate


@pytest.mark.parametrize(
    "other",
    [
        None,
        "",
        "other.test",
        "notcdn.test",
        "a..cdn.test",
        ".cdn.test",
        "a.cdn.test..",
        "a .cdn.test",
        "xn--a.cdn.test",
        "faß.cdn.test",
        "x" * 64 + ".cdn.test",
    ],
)
def test_cdn_penalty_requires_every_contributing_row(other: str | None) -> None:
    candidate = _candidate(["cdn.test", other, "a.CDN.test."], [".CDN.test."])
    metrics = candidate.evidence[0].metrics
    assert metrics["cdn_cloud"] is False
    assert "trusted_cdn_suffix" not in metrics
    assert candidate.score == 20
    assert not candidate.adjustments


@pytest.mark.parametrize(
    "suffixes", [["."], [""], ["..cdn.test"], ["cdn.test.."], [".test.."], [None], [False], "t"]
)
def test_malformed_cdn_policy_is_not_a_wildcard_or_coerced_label(suffixes: object) -> None:
    for name in ("a.cdn.test", "a.none", "a.false", "a.t"):
        candidate = _candidate([name] * 3, suffixes)
        assert candidate.score == 20
        assert "trusted_cdn_suffix" not in candidate.evidence[0].metrics


def test_cdn_uses_the_same_label_keys_for_every_observation_and_stable_policy_choice() -> None:
    domains = ["BÜCHER.cdn.test.", "xn--bcher-kva.CDN.test", "a.bücher.cdn.test"]
    policies = ["..test", "XN--BCHER-KVA.cdn.test", ".CDN.Test."]
    for values in (policies, policies[::-1]):
        candidate = _candidate(domains, values)
        metrics = candidate.evidence[0].metrics
        assert metrics["distinct_domains"] == 2
        assert metrics["trusted_cdn_suffix"] == "cdn.test"
        assert metrics["cdn_cloud"] is True
        assert candidate.score == 0
        assert [item.kind for item in candidate.adjustments] == ["CDN_CLOUD"]
    scoped = _candidate(domains, [".XN--BCHER-KVA.CDN.TEST."])
    assert scoped.evidence[0].metrics["trusted_cdn_suffix"] == "xn--bcher-kva.cdn.test"


def test_only_explicit_infrastructure_can_mark_missing_domains_as_cdn() -> None:
    unknown = [None, None, None]
    assert _candidate(unknown, ["cdn.test"]).score == 20
    known = _candidate(unknown, ["cdn.test"], infrastructure=True)
    assert known.score == 0
    assert known.evidence[0].metrics["distinct_domains"] == 0
    assert "trusted_cdn_suffix" not in known.evidence[0].metrics
