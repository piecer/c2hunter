from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal
from functools import lru_cache

from .domain import AllowlistEntry, Candidate, Evidence, ScoreAdjustment

CAPS = {
    "COMMON_DESTINATION": 20,
    "PERIODIC_BEACON": 15,
    "SYNCHRONIZED_COMMUNICATION": 15,
    "COMMAND_ATTACK_CORRELATION": 25,
    "MULTI_SENSOR_CONTEXT": 10,
    "PROTOCOL_PAYLOAD_SIMILARITY": 10,
    "LOW_VOLUME_PERSISTENCE_RARITY": 5,
    "SINGLE_HOST_BEACON": 35,
    "ANALYST_PAYLOAD_SIGNATURE": 80,
    "NON_WELL_KNOWN_PORT": 25,
    "ML_POPULATION_ANOMALY": 5,
    "TCP_SESSION_QUALITY": 15,
    "TCP_COMMUNICATION_ATTEMPT_PATTERN": 0,
    "TCP_COMMUNICATION_ATTEMPT_ANALYSIS_INCOMPLETE": 0,
}

OPERATIONAL_EVIDENCE_TYPES = frozenset(
    {
        "TCP_COMMUNICATION_ATTEMPT_PATTERN",
        "TCP_COMMUNICATION_ATTEMPT_ANALYSIS_INCOMPLETE",
    }
)

DETECTOR_NAMES = (
    "common_destination",
    "non_well_known_port",
    "periodic_beacon",
    "single_host_composite_beacon",
    "analyst_payload_signature",
    "synchronized_communication",
    "command_attack_correlation",
    "persistence_rarity",
    "protocol_similarity",
    "multi_sensor_context",
    "ml_population_anomaly",
    "tcp_session_quality",
)
DEFAULT_DETECTOR_WEIGHTS = {name: 1.0 for name in DETECTOR_NAMES}
MAX_DETECTOR_WEIGHT = 2.0
DEFAULT_SIGNATURE_WEIGHTS = {
    "exact_match_weight": 1.0,
    "payload_only_weight": 0.2,
    "simhash_weight": 0.75,
    "prefix_only_weight": 0.75,
}


def severity_for(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def is_payload_only(item: Evidence) -> bool:
    return (
        item.type == "ANALYST_PAYLOAD_SIGNATURE"
        and item.detector == "analyst_payload_signature"
        and item.metrics.get("match_mode") == "PAYLOAD_ONLY"
    )


def _payload_only_budget(items: Sequence[Evidence]) -> float:
    return max((item.contribution for item in items if is_payload_only(item)), default=0.0)


def scoring_contributions(items: Sequence[Evidence]) -> Iterator[tuple[Evidence, float]]:
    """Charge the highest weak weight once, not a sum or fractional per-ID scores."""
    budget = _payload_only_budget(items)
    for item in items:
        points = max(0, item.contribution)
        if is_payload_only(item):
            # One detector weight for this group. Guidance allocates display shares.
            points, budget = budget, 0.0
        yield item, points


def _type_weight_adjustment(
    kind: str, total: float | Decimal, weighted_total: float, weights: Mapping[str, float]
) -> ScoreAdjustment | None:
    cap = CAPS.get(kind, 0)
    baseline = min(cap, float(total))
    if isinstance(total, Decimal) and len(weights) == 1:
        # Apply the single signature detector weight after the cap, without a float ratio.
        weight = next(iter(weights.values()))
        weighted = float(min(total, Decimal(cap)) * Decimal(str(weight)))
    else:
        weight_ratio = weighted_total / float(total) if total else 1.0
        weighted = min(cap * MAX_DETECTOR_WEIGHT, baseline * weight_ratio)
    points = weighted - baseline
    if not points:
        return None
    configured = ", ".join(f"{name} x{weight:g}" for name, weight in sorted(weights.items()))
    return ScoreAdjustment(
        f"DETECTOR_WEIGHT_{kind}", points, f"실행별 탐지 가중치 적용: {configured}"
    )


def _weighted_score(
    scoring_items: Sequence[Evidence], detector_weights: Mapping[str, float] | None
) -> tuple[float, list[ScoreAdjustment]]:
    """Keep the capped baseline and ordered, unrounded weight audit separate."""
    by_type: dict[str, float] = defaultdict(float)
    weighted_by_type: dict[str, float] = defaultdict(float)
    weights_by_type: dict[str, dict[str, float]] = defaultdict(dict)
    signature_kind = "ANALYST_PAYLOAD_SIGNATURE"
    signature_total = Decimal(0)
    for item, contribution in scoring_contributions(scoring_items):
        weight = max(
            0.0,
            min(MAX_DETECTOR_WEIGHT, float((detector_weights or {}).get(item.detector, 1.0))),
        )
        weights_by_type[item.type][item.detector] = weight
        if item.type == signature_kind:
            # Preserve decimal half points regardless of registration order or weak duplicates.
            signature_total += Decimal(str(contribution))
            by_type[item.type] = float(signature_total)
        else:
            by_type[item.type] += contribution
        weighted_by_type[item.type] += contribution * weight
    score = sum(min(CAPS.get(kind, 0), value) for kind, value in by_type.items())
    adjustments: list[ScoreAdjustment] = []
    for kind in sorted(by_type):
        total = signature_total if kind == signature_kind else by_type[kind]
        adjustment = _type_weight_adjustment(
            kind, total, weighted_by_type[kind], weights_by_type[kind]
        )
        if adjustment is not None:
            adjustments.append(adjustment)
    return score, adjustments


def _host_keys(items: Sequence[Evidence], host_key: Callable[[str], str] | None) -> set[str]:
    # Compare service addresses at aggregation, not by copying every plugin's
    # potentially large host tuple. Literal labels remain the legacy default.
    if host_key is None:
        return {host for item in items for host in item.hosts}
    hosts: set[str] = set()
    previous: tuple[str, ...] = ()
    for item in items:
        # Validated copies can share the same immutable tuple, even if it is
        # wider than the spelling cache. Keep every evidence occurrence.
        if item.hosts is not previous:
            hosts.update(map(host_key, item.hosts))
            previous = item.hosts
    return hosts


def _context_adjustments(
    scoring_items: Sequence[Evidence],
    *,
    minimum_samples: int,
    single_host_detection_enabled: bool,
    exact_analyst_match: bool,
    host_key: Callable[[str], str] | None = None,
) -> list[ScoreAdjustment]:
    """Apply host/sample exemptions before infrastructure policy penalties."""
    scoring_hosts = _host_keys(scoring_items, host_key)
    adjustments: list[ScoreAdjustment] = []
    if scoring_items and len(scoring_hosts) == 1 and not exact_analyst_match:
        composite_beacon = any(item.type == "SINGLE_HOST_BEACON" for item in scoring_items)
        if single_host_detection_enabled is True and composite_beacon:
            adjustments.append(
                ScoreAdjustment(
                    "SINGLE_HOST_HUNTING_MODE",
                    0,
                    "단일 호스트 기준 탐지: 복합 비콘 조건을 통과하여 단일 호스트 감점 제외",
                )
            )
        else:
            points = -10 if composite_beacon else -20
            adjustments.append(ScoreAdjustment("SINGLE_HOST", points, "단일 내부 호스트 관찰"))
    sample_count = max(
        (int(item.metrics.get("sample_count", minimum_samples)) for item in scoring_items),
        default=0,
    )
    if scoring_items and sample_count < minimum_samples and not exact_analyst_match:
        adjustments.append(ScoreAdjustment("LOW_SAMPLE", -20, "분석 표본 부족"))
    if any(item.metrics.get("public_dns_ntp") for item in scoring_items):
        adjustments.append(ScoreAdjustment("PUBLIC_DNS_NTP", -30, "공용 DNS/NTP 정책 일치"))
    if any(item.metrics.get("cdn_cloud") for item in scoring_items):
        adjustments.append(ScoreAdjustment("CDN_CLOUD", -20, "CDN/cloud 정책 일치"))
    return adjustments


def _apply_volume_adjustments(
    score: float,
    adjustments: list[ScoreAdjustment],
    *,
    scoring_items: Sequence[Evidence],
    exact_analyst_match: bool,
    profile: Mapping[str, int | float],
    high_volume_bytes_threshold: int,
    high_volume_packet_threshold: int,
    high_volume_penalty: int,
    high_volume_tcp_session_bytes_threshold: int,
    high_volume_tcp_session_packet_threshold: int,
    high_volume_tcp_session_score_cap: int,
) -> None:
    """Append endpoint policy, then cap against the complete unrounded audit.

    Retain the original score + sum(all adjustments) evaluation order: folding
    prior points into a subtotal can change fractional floating-point results.
    """
    total_bytes = max(0, int(profile.get("total_bytes", 0) or 0))
    total_packets = max(0, int(profile.get("total_packets", 0) or 0))
    volume_reasons = []
    if high_volume_bytes_threshold > 0 and total_bytes >= high_volume_bytes_threshold:
        volume_reasons.append(f"bytes {total_bytes:,} >= {high_volume_bytes_threshold:,}")
    if high_volume_packet_threshold > 0 and total_packets >= high_volume_packet_threshold:
        volume_reasons.append(f"packets {total_packets:,} >= {high_volume_packet_threshold:,}")
    if scoring_items and volume_reasons and high_volume_penalty > 0 and not exact_analyst_match:
        adjustments.append(
            ScoreAdjustment(
                "HIGH_VOLUME",
                -abs(int(high_volume_penalty)),
                "대용량 endpoint 통신: " + ", ".join(volume_reasons),
            )
        )
    max_tcp_session_bytes = max(0, int(profile.get("max_tcp_session_bytes", 0) or 0))
    max_tcp_session_packets = max(0, int(profile.get("max_tcp_session_packets", 0) or 0))
    tcp_session_reasons = []
    if (
        high_volume_tcp_session_bytes_threshold > 0
        and max_tcp_session_bytes >= high_volume_tcp_session_bytes_threshold
    ):
        tcp_session_reasons.append(
            f"bytes {max_tcp_session_bytes:,} >= {high_volume_tcp_session_bytes_threshold:,}"
        )
    if (
        high_volume_tcp_session_packet_threshold > 0
        and max_tcp_session_packets >= high_volume_tcp_session_packet_threshold
    ):
        tcp_session_reasons.append(
            f"packets {max_tcp_session_packets:,} >= {high_volume_tcp_session_packet_threshold:,}"
        )
    adjusted_score = score + sum(item.points for item in adjustments)
    if (
        scoring_items
        and tcp_session_reasons
        and not exact_analyst_match
        and adjusted_score > high_volume_tcp_session_score_cap
    ):
        adjustments.append(
            ScoreAdjustment(
                "HIGH_VOLUME_TCP_SESSION",
                high_volume_tcp_session_score_cap - adjusted_score,
                "대용량 TCP 세션으로 proxy/relay 가능성 우선: " + ", ".join(tcp_session_reasons),
            )
        )


def score_candidates(
    evidence: Iterable[Evidence],
    *,
    allowlist: Sequence[AllowlistEntry] = (),
    minimum_samples: int = 1,
    single_host_detection_enabled: bool = False,
    traffic_profiles: Mapping[str, Mapping[str, int | float]] | None = None,
    high_volume_bytes_threshold: int = 50 * 1024 * 1024,
    high_volume_packet_threshold: int = 100_000,
    high_volume_penalty: int = 30,
    high_volume_tcp_session_bytes_threshold: int = 50 * 1024 * 1024,
    high_volume_tcp_session_packet_threshold: int = 100_000,
    high_volume_tcp_session_score_cap: int = 20,
    detector_weights: Mapping[str, float] | None = None,
    now: datetime | None = None,
    host_key: Callable[[str], str] | None = None,
) -> list[Candidate]:
    if host_key is not None:
        # Repeated spellings share parsing work for this call only. Eviction
        # never releases an address from the service's changed-key budget.
        host_key = lru_cache(maxsize=128)(host_key)
    grouped: dict[str, list[Evidence]] = defaultdict(list)
    for item in evidence:
        grouped[item.candidate_ip].append(item)
    instant = now or datetime.now(UTC)
    candidates: list[Candidate] = []
    for candidate_ip, items in grouped.items():
        scoring_items = [item for item in items if item.type not in OPERATIONAL_EVIDENCE_TYPES]
        allowlist_items = scoring_items or items
        if any(entry.matches(candidate_ip, allowlist_items, instant) for entry in allowlist):
            continue
        score, adjustments = _weighted_score(scoring_items, detector_weights)
        hosts = sorted(_host_keys(items, host_key))
        sensors = sorted({sensor for item in items for sensor in item.sensors})
        exact_analyst_match = any(
            item.type == "ANALYST_PAYLOAD_SIGNATURE" and item.metrics.get("match_mode") == "EXACT"
            for item in scoring_items
        )
        adjustments.extend(
            _context_adjustments(
                scoring_items,
                minimum_samples=minimum_samples,
                single_host_detection_enabled=single_host_detection_enabled,
                exact_analyst_match=exact_analyst_match,
                host_key=host_key,
            )
        )
        profile = (traffic_profiles or {}).get(candidate_ip, {})
        _apply_volume_adjustments(
            score,
            adjustments,
            scoring_items=scoring_items,
            exact_analyst_match=exact_analyst_match,
            profile=profile,
            high_volume_bytes_threshold=high_volume_bytes_threshold,
            high_volume_packet_threshold=high_volume_packet_threshold,
            high_volume_penalty=high_volume_penalty,
            high_volume_tcp_session_bytes_threshold=high_volume_tcp_session_bytes_threshold,
            high_volume_tcp_session_packet_threshold=high_volume_tcp_session_packet_threshold,
            high_volume_tcp_session_score_cap=high_volume_tcp_session_score_cap,
        )
        final = max(0, min(100, round(score + sum(item.points for item in adjustments))))
        times = [time for item in items for time in (item.first_seen, item.last_seen) if time]
        candidate_kind = "COMMUNICATION_STATUS" if not scoring_items else "C2"
        candidates.append(
            Candidate(
                candidate_ip,
                final,
                severity_for(final),
                tuple(items),
                tuple(adjustments),
                tuple(hosts),
                tuple(sensors),
                min(times) if times else None,
                max(times) if times else None,
                candidate_kind,
            )
        )
    return sorted(candidates, key=lambda item: (-item.score, item.candidate_ip))
