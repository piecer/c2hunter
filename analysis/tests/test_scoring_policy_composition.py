"""Full-output policy characterizations, pinned before splitting scoring stages."""

from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from c2hunter_analysis import scoring
from c2hunter_analysis.domain import AllowlistEntry, Candidate, Evidence, ScoreAdjustment

NOW = datetime(2026, 7, 20, tzinfo=UTC)
PEER = "203.0.113.9"
HOST = "10.0.0.1"
PROFILE = {
    "total_bytes": 12_000,
    "total_packets": 120,
    "max_tcp_session_bytes": 8_000,
    "max_tcp_session_packets": 80,
}
WEIGHTS = {
    "z-common": 0.5,
    "a-common": 2.0,
    "single_host_composite_beacon": 1.25,
    "analyst_payload_signature": 2.0,
}
WEIGHT_ADJUSTMENTS = (
    ScoreAdjustment(
        "DETECTOR_WEIGHT_ANALYST_PAYLOAD_SIGNATURE",
        60.0,
        "실행별 탐지 가중치 적용: analyst_payload_signature x2",
    ),
    ScoreAdjustment(
        "DETECTOR_WEIGHT_COMMON_DESTINATION",
        -2.5,
        "실행별 탐지 가중치 적용: a-common x2, z-common x0.5",
    ),
    ScoreAdjustment(
        "DETECTOR_WEIGHT_SINGLE_HOST_BEACON",
        8.75,
        "실행별 탐지 가중치 적용: single_host_composite_beacon x1.25",
    ),
)
POLICY_ADJUSTMENTS = (
    ScoreAdjustment("PUBLIC_DNS_NTP", -30, "공용 DNS/NTP 정책 일치"),
    ScoreAdjustment("CDN_CLOUD", -20, "CDN/cloud 정책 일치"),
)
ENDPOINT_ADJUSTMENT = ScoreAdjustment(
    "HIGH_VOLUME", -7, "대용량 endpoint 통신: bytes 12,000 >= 10,000, packets 120 >= 100"
)
TCP_EXPLANATION = (
    "대용량 TCP 세션으로 proxy/relay 가능성 우선: bytes 8,000 >= 5,000, packets 80 >= 50"
)


def _policy_evidence(mode: str = "STRUCTURAL") -> list[Evidence]:
    return [
        Evidence(
            PEER,
            kind,
            detector,
            "fixture-1",
            points,
            points,
            "policy fixture",
            hosts=(HOST,),
            sensors=("s2", "s1"),
            first_seen=NOW,
            last_seen=NOW + timedelta(seconds=30),
            metrics=metrics,
            confidence=0.7,
            warnings=("fixture_warning",),
        )
        for kind, detector, points, metrics in (
            (
                "COMMON_DESTINATION",
                "z-common",
                30,
                {"sample_count": 2, "public_dns_ntp": True, "cdn_cloud": True},
            ),
            ("COMMON_DESTINATION", "a-common", 10, {"sample_count": 1}),
            ("SINGLE_HOST_BEACON", "single_host_composite_beacon", 35, {"sample_count": 2}),
            (
                "ANALYST_PAYLOAD_SIGNATURE",
                "analyst_payload_signature",
                60,
                {"sample_count": 1, "match_mode": mode},
            ),
        )
    ]


def _operational(kind: str = "TCP_COMMUNICATION_ATTEMPT_PATTERN") -> Evidence:
    return Evidence(
        PEER,
        kind,
        "tcp_communication_attempt",
        "1.0.0",
        999,
        999,
        "operational metadata, never a scoring input",
        hosts=("10.0.0.2",),
        sensors=("s0",),
        first_seen=NOW - timedelta(seconds=1),
        last_seen=NOW + timedelta(seconds=60),
        metrics={
            "sample_count": 999,
            "public_dns_ntp": True,
            "cdn_cloud": True,
            "match_mode": "EXACT",
            "domain": "status.allowed.test",
        },
        confidence=0.0,
        warnings=("retry_analysis_incomplete",),
    )


@pytest.mark.parametrize("mode", ["STRUCTURAL", "EXACT"])
@pytest.mark.parametrize("enabled", [False, True, 1], ids=["off", "on", "truthy-not-bool"])
def test_ordered_policy_composition_preserves_complete_candidate(mode, enabled) -> None:
    items = [*_policy_evidence(mode), _operational()]
    before = deepcopy((items, PROFILE, WEIGHTS))
    actual = scoring.score_candidates(
        iter(items),
        now=NOW,
        minimum_samples=5,
        single_host_detection_enabled=enabled,
        detector_weights=WEIGHTS,
        traffic_profiles={PEER: PROFILE},
        high_volume_bytes_threshold=10_000,
        high_volume_packet_threshold=100,
        high_volume_penalty=7,
        high_volume_tcp_session_bytes_threshold=5_000,
        high_volume_tcp_session_packet_threshold=50,
        high_volume_tcp_session_score_cap=20,
    )
    if mode == "EXACT":
        adjustments = (*WEIGHT_ADJUSTMENTS, *POLICY_ADJUSTMENTS)
        score, severity = 100, "CRITICAL"
    else:
        host = (
            ScoreAdjustment(
                "SINGLE_HOST_HUNTING_MODE",
                0,
                "단일 호스트 기준 탐지: 복합 비콘 조건을 통과하여 단일 호스트 감점 제외",
            )
            if enabled is True
            else ScoreAdjustment("SINGLE_HOST", -10, "단일 내부 호스트 관찰")
        )
        adjustments = (
            *WEIGHT_ADJUSTMENTS,
            host,
            ScoreAdjustment("LOW_SAMPLE", -20, "분석 표본 부족"),
            *POLICY_ADJUSTMENTS,
            ENDPOINT_ADJUSTMENT,
            ScoreAdjustment(
                "HIGH_VOLUME_TCP_SESSION", -84.25 if enabled is True else -74.25, TCP_EXPLANATION
            ),
        )
        score, severity = 20, "LOW"
    assert actual == [
        Candidate(
            PEER,
            score,
            severity,
            tuple(items),
            adjustments,
            (HOST, "10.0.0.2"),
            ("s0", "s1", "s2"),
            NOW - timedelta(seconds=1),
            NOW + timedelta(seconds=60),
            "C2",
        )
    ]
    assert (items, PROFILE, WEIGHTS) == before


@pytest.mark.parametrize(
    "kind", ["TCP_COMMUNICATION_ATTEMPT_PATTERN", "TCP_COMMUNICATION_ATTEMPT_ANALYSIS_INCOMPLETE"]
)
def test_operational_only_keeps_metadata_without_policy_adjustments(kind) -> None:
    item = _operational(kind)
    assert scoring.score_candidates(
        [item],
        minimum_samples=1000,
        detector_weights={item.detector: 2.0},
        traffic_profiles={PEER: PROFILE},
        high_volume_bytes_threshold=1,
        high_volume_packet_threshold=1,
        high_volume_tcp_session_bytes_threshold=1,
        high_volume_tcp_session_packet_threshold=1,
        high_volume_tcp_session_score_cap=-1,
    ) == [
        Candidate(
            PEER,
            0,
            "LOW",
            (item,),
            (),
            item.hosts,
            item.sensors,
            item.first_seen,
            item.last_seen,
            "COMMUNICATION_STATUS",
        )
    ]


def test_operational_metrics_cannot_change_scoring_penalties_or_exemptions() -> None:
    item = replace(_policy_evidence()[0], metrics={"sample_count": 1})
    operational = _operational()
    assert scoring.score_candidates([item, operational], minimum_samples=5) == [
        Candidate(
            PEER,
            0,
            "LOW",
            (item, operational),
            (
                ScoreAdjustment("SINGLE_HOST", -20, "단일 내부 호스트 관찰"),
                ScoreAdjustment("LOW_SAMPLE", -20, "분석 표본 부족"),
            ),
            (HOST, "10.0.0.2"),
            ("s0", "s1", "s2"),
            operational.first_seen,
            operational.last_seen,
            "C2",
        )
    ]


def test_allowlist_uses_scoring_evidence_or_operational_fallback_at_fixed_time() -> None:
    item = replace(_policy_evidence()[0], metrics={"sample_count": 10})
    operational = _operational()
    domain = AllowlistEntry("DOMAIN_SUFFIX", "allowed.test", "operational-only domain")
    expected = Candidate(
        PEER,
        0,
        "LOW",
        (item, operational),
        (ScoreAdjustment("SINGLE_HOST", -20, "단일 내부 호스트 관찰"),),
        (HOST, "10.0.0.2"),
        ("s0", "s1", "s2"),
        operational.first_seen,
        operational.last_seen,
        "C2",
    )
    assert scoring.score_candidates([item, operational], allowlist=[domain], now=NOW) == [expected]
    assert scoring.score_candidates([operational], allowlist=[domain], now=NOW) == []
    active = AllowlistEntry("IP", PEER, "active", expires_at=NOW + timedelta(seconds=1))
    assert scoring.score_candidates([item, operational], allowlist=[active], now=NOW) == []
    expired = replace(active, expires_at=NOW)
    assert scoring.score_candidates([item, operational], allowlist=[expired], now=NOW) == [expected]


def test_weight_clamping_fractional_rounding_and_candidate_tie_order() -> None:
    items = [
        Evidence(peer, "COMMON_DESTINATION", "fractional", "1", 2.5, 2.5, "fractional")
        for peer in ("203.0.113.2", "203.0.113.10")
    ]
    low = Evidence("203.0.113.1", "PERIODIC_BEACON", "off", "1", 15, 15, "disabled")
    unknown = Evidence("203.0.113.3", "CUSTOM_UNKNOWN", "unknown", "1", 99, 99, "uncapped")
    negative = Evidence("203.0.113.3", "COMMON_DESTINATION", "negative", "1", -3, -3, "negative")
    assert scoring.score_candidates(
        [*items, low, unknown, negative],
        detector_weights={"fractional": 9, "off": -1, "unknown": 2, "negative": 2},
    ) == [
        *[
            Candidate(
                item.candidate_ip,
                5,
                "LOW",
                (item,),
                (
                    ScoreAdjustment(
                        "DETECTOR_WEIGHT_COMMON_DESTINATION",
                        2.5,
                        "실행별 탐지 가중치 적용: fractional x2",
                    ),
                ),
                (),
                (),
                None,
                None,
                "C2",
            )
            for item in reversed(items)
        ],
        Candidate(
            low.candidate_ip,
            0,
            "LOW",
            (low,),
            (
                ScoreAdjustment(
                    "DETECTOR_WEIGHT_PERIODIC_BEACON", -15, "실행별 탐지 가중치 적용: off x0"
                ),
            ),
            (),
            (),
            None,
            None,
            "C2",
        ),
        Candidate(
            unknown.candidate_ip, 0, "LOW", (unknown, negative), (), (), (), None, None, "C2"
        ),
    ]
    assert scoring.score_candidates([]) == []


def test_weighted_score_stage_keeps_fractional_audit_points_before_policy() -> None:
    baseline, adjustments = scoring._weighted_score(_policy_evidence(), WEIGHTS)

    assert baseline == 115
    assert adjustments == list(WEIGHT_ADJUSTMENTS)


@pytest.mark.parametrize("exact", [False, True])
def test_context_stage_keeps_policy_penalties_outside_exact_match_exemptions(exact) -> None:
    assert scoring._context_adjustments(
        _policy_evidence("EXACT" if exact else "STRUCTURAL"),
        minimum_samples=5,
        single_host_detection_enabled=False,
        exact_analyst_match=exact,
    ) == [
        *(
            []
            if exact
            else [
                ScoreAdjustment("SINGLE_HOST", -10, "단일 내부 호스트 관찰"),
                ScoreAdjustment("LOW_SAMPLE", -20, "분석 표본 부족"),
            ]
        ),
        *POLICY_ADJUSTMENTS,
    ]


@pytest.mark.parametrize("score, tcp_points", [(115, -74.25), (40.75, None), (40.5, None)])
def test_volume_stage_caps_only_after_prior_fractional_and_endpoint_adjustments(
    score, tcp_points
) -> None:
    prior = [
        *WEIGHT_ADJUSTMENTS,
        ScoreAdjustment("SINGLE_HOST", -10, "단일 내부 호스트 관찰"),
        ScoreAdjustment("LOW_SAMPLE", -20, "분석 표본 부족"),
        *POLICY_ADJUSTMENTS,
    ]
    adjustments = list(prior)
    scoring._apply_volume_adjustments(
        score,
        adjustments,
        scoring_items=_policy_evidence(),
        exact_analyst_match=False,
        profile=PROFILE,
        high_volume_bytes_threshold=10_000,
        high_volume_packet_threshold=100,
        high_volume_penalty=7,
        high_volume_tcp_session_bytes_threshold=5_000,
        high_volume_tcp_session_packet_threshold=50,
        high_volume_tcp_session_score_cap=20,
    )
    assert adjustments == [
        *prior,
        ENDPOINT_ADJUSTMENT,
        *(
            []
            if tcp_points is None
            else [ScoreAdjustment("HIGH_VOLUME_TCP_SESSION", tcp_points, TCP_EXPLANATION)]
        ),
    ]
